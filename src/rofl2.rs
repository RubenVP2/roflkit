//! Modern ROFL2 container parser (patch 14.11+), Zstandard decompressor, and synthetic builder.
//!
//! Layout of a ROFL2 file:
//! - `0..6`: magic `RIOT\x02\x00`
//! - `6..14`: 8-byte header field
//! - `14`: `version_len: u8`
//! - `15..15 + version_len`: UTF-8 game version string (e.g., `14.11.589.9418`)
//! - `15 + version_len .. payload_end`: contiguous sequence of ROFL2 chunk entries
//!   (17-byte header + Zstd-compressed or raw payload)
//! - `payload_end .. payload_end + 256`: 256-byte signature
//! - `eof - 4 - metadata_len .. eof - 4`: UTF-8 JSON metadata footer
//! - `eof - 4 .. eof`: `metadata_len: u32` (little-endian)

use crate::error::{Result, RoflError};
use crate::format::{
    SegmentKind, CHUNK_HEADER_LEN, MAX_METADATA_BYTES, ROFL2_MAGIC, SIGNATURE_LEN,
};
use crate::metadata::ReplayMetadata;
use crate::rofl1::SyntheticSegment;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};

/// Parsed ROFL2 file header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rofl2Header {
    /// Raw 8-byte header field at bytes `6..14`.
    pub header_flags: [u8; 8],
    /// Length-prefixed game version string read from the header.
    pub game_version: String,
    /// Byte offset where the ROFL2 chunk stream begins (`15 + version_len`).
    pub payload_start: u64,
}

/// 17-byte chunk/keyframe header inside a ROFL2 payload stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rofl2ChunkHeader {
    /// Chunk or keyframe ID.
    pub id: u32,
    /// Segment kind (`Chunk` = 1, `Keyframe` = 2, etc.).
    pub kind: SegmentKind,
    /// Associated chunk ID or secondary identifier.
    pub associated_id: u32,
    /// Expected uncompressed byte length.
    pub uncompressed_len: u32,
    /// Compressed Zstandard payload length (`0` indicates an uncompressed payload of `uncompressed_len` bytes).
    pub compressed_len: u32,
}

impl Rofl2ChunkHeader {
    /// Parse a 17-byte ROFL2 chunk header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < CHUNK_HEADER_LEN {
            return Err(RoflError::structure(
                "ROFL2 chunk header",
                format!("expected {CHUNK_HEADER_LEN} bytes, got {}", bytes.len()),
            ));
        }
        Ok(Self {
            id: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            kind: SegmentKind::from_byte(bytes[4]),
            associated_id: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
            uncompressed_len: u32::from_le_bytes(bytes[9..13].try_into().unwrap()),
            compressed_len: u32::from_le_bytes(bytes[13..17].try_into().unwrap()),
        })
    }

    /// Encode this chunk header into 17 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CHUNK_HEADER_LEN] {
        let mut out = [0u8; CHUNK_HEADER_LEN];
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4] = self.kind.to_byte();
        out[5..9].copy_from_slice(&self.associated_id.to_le_bytes());
        out[9..13].copy_from_slice(&self.uncompressed_len.to_le_bytes());
        out[13..17].copy_from_slice(&self.compressed_len.to_le_bytes());
        out
    }

    /// On-disk byte length of the payload following this header.
    #[must_use]
    pub fn on_disk_payload_len(&self) -> usize {
        if self.compressed_len > 0 {
            self.compressed_len as usize
        } else {
            self.uncompressed_len as usize
        }
    }

    /// Whether this chunk payload is Zstandard-compressed.
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        self.compressed_len > 0
    }
}

/// A single ROFL2 chunk entry (header + raw on-disk payload bytes).
#[derive(Debug, Clone)]
pub struct Rofl2Chunk {
    /// Parsed 17-byte chunk header.
    pub header: Rofl2ChunkHeader,
    /// Raw Zstd-compressed (if `compressed_len > 0`) or raw uncompressed bytes.
    pub data: Vec<u8>,
}

/// Parsed ROFL2 container.
#[derive(Debug, Clone)]
pub struct Rofl2Container {
    /// Parsed header with patch version and payload start offset.
    pub header: Rofl2Header,
    /// 256-byte signature preceding the footer metadata (if present).
    pub signature: Vec<u8>,
    /// Parsed trailing JSON metadata and participant stats.
    pub metadata: ReplayMetadata,
    /// Chunk/keyframe stream (populated only when opened in full mode).
    pub chunks: Vec<Rofl2Chunk>,
}

impl Rofl2Container {
    /// Parse only the header and trailing JSON metadata without touching the payload.
    pub fn from_reader_metadata<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<Self> {
        Self::parse_internal(reader, file_len, false)
    }

    /// Parse the entire ROFL2 container including all chunk headers and compressed payloads.
    pub fn from_reader_full<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<Self> {
        Self::parse_internal(reader, file_len, true)
    }

    fn parse_internal<R: Read + Seek>(
        reader: &mut R,
        file_len: u64,
        load_payload: bool,
    ) -> Result<Self> {
        if file_len < 24 {
            return Err(RoflError::FileTooSmall {
                actual: file_len,
                minimum: 24,
            });
        }

        reader.seek(SeekFrom::Start(0))?;
        let head_len = usize::try_from(file_len.min(64)).unwrap_or(64);
        let mut head = vec![0u8; head_len];
        reader.read_exact(&mut head)?;

        let magic: [u8; 6] = head[0..6].try_into().unwrap();
        if magic != ROFL2_MAGIC {
            return Err(RoflError::InvalidSignature(magic));
        }

        let header = parse_rofl2_header(&head)?;

        // Read trailing 4-byte metadata length
        reader.seek(SeekFrom::Start(file_len - 4))?;
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf)?;
        let metadata_len = u64::from(u32::from_le_bytes(len_buf));

        if metadata_len == 0 || metadata_len > MAX_METADATA_BYTES {
            return Err(RoflError::structure(
                "ROFL2 footer metadata length",
                format!(
                    "metadata length {metadata_len} is invalid (replays from patches 14.9-14.10 or corrupted files omit footer metadata)"
                ),
            ));
        }

        let metadata_start = file_len
            .checked_sub(4 + metadata_len)
            .filter(|&start| start >= header.payload_start)
            .ok_or_else(|| {
                RoflError::structure(
                    "ROFL2 footer metadata bounds",
                    format!(
                        "metadata length {metadata_len} exceeds available file bytes ({file_len})"
                    ),
                )
            })?;

        reader.seek(SeekFrom::Start(metadata_start))?;
        let mut meta_bytes = vec![0u8; metadata_len as usize];
        reader.read_exact(&mut meta_bytes)?;
        let metadata = ReplayMetadata::from_json_bytes(&meta_bytes, Some(&header.game_version))?;

        let (payload_end, signature) =
            if metadata_start >= header.payload_start + SIGNATURE_LEN as u64 {
                let sig_start = metadata_start - SIGNATURE_LEN as u64;
                reader.seek(SeekFrom::Start(sig_start))?;
                let mut sig = vec![0u8; SIGNATURE_LEN];
                reader.read_exact(&mut sig)?;
                (sig_start, sig)
            } else {
                (metadata_start, Vec::new())
            };

        let mut chunks = Vec::new();
        if load_payload && payload_end > header.payload_start {
            let payload_size = (payload_end - header.payload_start) as usize;
            reader.seek(SeekFrom::Start(header.payload_start))?;
            let mut payload = vec![0u8; payload_size];
            reader.read_exact(&mut payload)?;

            let mut pos = 0usize;
            while pos < payload.len() {
                if payload.len() - pos < CHUNK_HEADER_LEN {
                    // Stop cleanly if trailing padding is shorter than a chunk header.
                    if payload[pos..].iter().all(|&b| b == 0) {
                        break;
                    }
                    return Err(RoflError::structure(
                        "ROFL2 chunk stream",
                        format!(
                            "truncated chunk header at payload offset {pos} ({} bytes remaining)",
                            payload.len() - pos
                        ),
                    ));
                }

                let ch = Rofl2ChunkHeader::from_bytes(&payload[pos..pos + CHUNK_HEADER_LEN])?;
                // Stop if we hit a zero-filled synthetic padding region (e.g. minimal dummy ROFL2).
                if ch.id == 0 && ch.uncompressed_len == 0 && ch.compressed_len == 0 {
                    break;
                }
                pos += CHUNK_HEADER_LEN;

                let data_len = ch.on_disk_payload_len();
                let data_end = pos
                    .checked_add(data_len)
                    .filter(|&e| e <= payload.len())
                    .ok_or_else(|| {
                        RoflError::structure(
                            "ROFL2 chunk payload",
                            format!(
                                "chunk {} payload length {data_len} exceeds remaining {} bytes",
                                ch.id,
                                payload.len() - pos
                            ),
                        )
                    })?;

                chunks.push(Rofl2Chunk {
                    header: ch,
                    data: payload[pos..data_end].to_vec(),
                });
                pos = data_end;
            }
        }

        Ok(Self {
            header,
            signature,
            metadata,
            chunks,
        })
    }

    /// Decompress (Zstandard) or return the raw bytes of a single ROFL2 chunk by index.
    pub fn decompress_chunk(&self, index: usize) -> Result<Vec<u8>> {
        let chunk = self.chunks.get(index).ok_or_else(|| {
            RoflError::structure(
                "ROFL2 chunk index",
                format!("index {index} out of bounds (len={})", self.chunks.len()),
            )
        })?;

        if chunk.header.is_compressed() {
            zstd::stream::decode_all(chunk.data.as_slice()).map_err(|e| RoflError::Decompression {
                codec: "zstd",
                detail: e.to_string(),
            })
        } else {
            Ok(chunk.data.clone())
        }
    }
}

fn parse_rofl2_header(head: &[u8]) -> Result<Rofl2Header> {
    if head.len() < 16 {
        return Err(RoflError::FileTooSmall {
            actual: head.len() as u64,
            minimum: 16,
        });
    }
    let header_flags: [u8; 8] = head[6..14].try_into().unwrap();
    let ver_len = usize::from(head[14]);
    let (game_version, payload_start) = if (1..=40).contains(&ver_len) && 15 + ver_len <= head.len()
    {
        let ver = String::from_utf8_lossy(&head[15..15 + ver_len])
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_owned();
        (ver, (15 + ver_len) as u64)
    } else {
        let fallback_end = head.len().min(29);
        let ver = String::from_utf8_lossy(&head[15..fallback_end])
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_owned();
        (ver, fallback_end as u64)
    };

    Ok(Rofl2Header {
        header_flags,
        game_version,
        payload_start,
    })
}

/// Build a spec-compliant Zstandard-compressed ROFL2 replay binary.
///
/// Useful for unit tests, benchmarks, and offline integration testing without Riot files.
pub fn build_synthetic_rofl2(
    game_version: &str,
    metadata_json: &serde_json::Value,
    segments: &[SyntheticSegment],
) -> Result<Vec<u8>> {
    let ver_bytes = game_version.as_bytes();
    if ver_bytes.is_empty() || ver_bytes.len() > 40 {
        return Err(RoflError::structure(
            "ROFL2 game version",
            "game_version must be 1..=40 UTF-8 bytes",
        ));
    }

    let meta_bytes =
        serde_json::to_vec(metadata_json).map_err(|e| RoflError::InvalidMetadata(e.to_string()))?;

    let mut out = Vec::new();
    out.extend_from_slice(&ROFL2_MAGIC);
    out.extend_from_slice(&[0u8; 8]); // header_flags
    out.push(ver_bytes.len() as u8);
    out.extend_from_slice(ver_bytes);

    for seg in segments {
        let compressed = zstd::stream::encode_all(seg.raw_payload.as_slice(), 3).map_err(|e| {
            RoflError::Decompression {
                codec: "zstd",
                detail: format!("encode failed: {e}"),
            }
        })?;
        let ch = Rofl2ChunkHeader {
            id: seg.id,
            kind: seg.kind,
            associated_id: seg.next_chunk_id,
            uncompressed_len: seg.raw_payload.len() as u32,
            compressed_len: compressed.len() as u32,
        };
        out.extend_from_slice(&ch.to_bytes());
        out.extend_from_slice(&compressed);
    }

    out.extend_from_slice(&[0xA5; SIGNATURE_LEN]); // deterministic synthetic signature
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    Ok(out)
}
