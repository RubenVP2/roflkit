//! Classic ROFL1 container parser, Blowfish+Gzip decryptor, and synthetic builder (pre-14.9).

use crate::error::{Result, RoflError};
use crate::format::{
    SegmentKind, CHUNK_HEADER_LEN, MAX_METADATA_BYTES, ROFL1_HEADER_LEN, ROFL1_MAGIC, SIGNATURE_LEN,
};
use crate::metadata::ReplayMetadata;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use blowfish::Blowfish;
use cipher::generic_array::GenericArray;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom, Write};

/// Fixed 26-byte offset and length table at bytes `262..288` of a ROFL1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rofl1Lengths {
    /// Header size in bytes (288).
    pub header_length: u16,
    /// Declared total file size in bytes.
    pub file_length: u32,
    /// Byte offset to JSON metadata from start of file.
    pub metadata_offset: u32,
    /// Byte length of JSON metadata.
    pub metadata_length: u32,
    /// Byte offset to binary payload header from start of file.
    pub payload_header_offset: u32,
    /// Byte length of binary payload header.
    pub payload_header_length: u32,
    /// Byte offset to payload segment table from start of file.
    pub payload_offset: u32,
}

impl Rofl1Lengths {
    /// Parse the 26-byte length table.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 26 {
            return Err(RoflError::structure(
                "ROFL1 lengths",
                format!("expected 26 bytes, got {}", bytes.len()),
            ));
        }
        Ok(Self {
            header_length: u16::from_le_bytes([bytes[0], bytes[1]]),
            file_length: u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            metadata_offset: u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
            metadata_length: u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
            payload_header_offset: u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]),
            payload_header_length: u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]),
            payload_offset: u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]),
        })
    }

    /// Encode this length table back to 26 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 26] {
        let mut out = [0u8; 26];
        out[0..2].copy_from_slice(&self.header_length.to_le_bytes());
        out[2..6].copy_from_slice(&self.file_length.to_le_bytes());
        out[6..10].copy_from_slice(&self.metadata_offset.to_le_bytes());
        out[10..14].copy_from_slice(&self.metadata_length.to_le_bytes());
        out[14..18].copy_from_slice(&self.payload_header_offset.to_le_bytes());
        out[18..22].copy_from_slice(&self.payload_header_length.to_le_bytes());
        out[22..26].copy_from_slice(&self.payload_offset.to_le_bytes());
        out
    }
}

/// Binary payload header located immediately after JSON metadata in ROFL1 containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rofl1PayloadHeader {
    /// Numeric match/game ID (also used as the Blowfish key to decrypt `encryption_key`).
    pub game_id: u64,
    /// Match duration in milliseconds.
    pub game_length_ms: u32,
    /// Number of keyframe segments in the payload.
    pub keyframe_count: u32,
    /// Number of incremental chunk segments in the payload.
    pub chunk_count: u32,
    /// Final startup/loading chunk ID.
    pub end_startup_chunk_id: u32,
    /// First active gameplay chunk ID.
    pub start_game_chunk_id: u32,
    /// Keyframe interval in microseconds/milliseconds (engine-defined).
    pub keyframe_interval: u32,
    /// Base64-encoded, Blowfish-encrypted segment encryption key.
    pub encryption_key: String,
}

impl Rofl1PayloadHeader {
    /// Parse a ROFL1 payload header from its raw byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 34 {
            return Err(RoflError::structure(
                "ROFL1 payload header",
                format!("expected at least 34 bytes, got {}", bytes.len()),
            ));
        }
        let game_id = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let game_length_ms = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let keyframe_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let end_startup_chunk_id = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        let start_game_chunk_id = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let keyframe_interval = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        let key_len = usize::from(u16::from_le_bytes([bytes[32], bytes[33]]));

        if bytes.len() < 34 + key_len {
            return Err(RoflError::structure(
                "ROFL1 payload header",
                format!(
                    "declared encryption key length {key_len} exceeds header size {}",
                    bytes.len()
                ),
            ));
        }

        let encryption_key = std::str::from_utf8(&bytes[34..34 + key_len])
            .map_err(|e| RoflError::structure("ROFL1 encryption key", e.to_string()))?
            .to_owned();

        Ok(Self {
            game_id,
            game_length_ms,
            keyframe_count,
            chunk_count,
            end_startup_chunk_id,
            start_game_chunk_id,
            keyframe_interval,
            encryption_key,
        })
    }

    /// Total number of segments (`chunk_count + keyframe_count`).
    #[must_use]
    pub fn segment_count(&self) -> usize {
        (self.chunk_count as usize).saturating_add(self.keyframe_count as usize)
    }

    /// Derive the decrypted Blowfish key used to decrypt individual ROFL1 segments.
    pub fn decrypt_segment_key(&self) -> Result<Vec<u8>> {
        let encrypted_key = BASE64
            .decode(self.encryption_key.trim())
            .map_err(|e| RoflError::Decryption(format!("base64 decode of encryption key: {e}")))?;
        let game_id_key = self.game_id.to_string();
        blowfish_ecb_decrypt_depad(&encrypted_key, game_id_key.as_bytes())
    }
}

/// 17-byte segment directory entry inside a ROFL1 payload table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rofl1SegmentHeader {
    /// Segment ID (unique within its `kind`).
    pub id: u32,
    /// Segment type (`Chunk` = 1, `Keyframe` = 2).
    pub kind: SegmentKind,
    /// Encrypted byte length of the segment payload.
    pub length: u32,
    /// Associated next chunk ID (populated on keyframes; 0 on chunks).
    pub next_chunk_id: u32,
    /// Byte offset relative to the end of the segment header table.
    pub offset: u32,
}

impl Rofl1SegmentHeader {
    /// Parse a 17-byte ROFL1 segment header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < CHUNK_HEADER_LEN {
            return Err(RoflError::structure(
                "ROFL1 segment header",
                format!("expected {CHUNK_HEADER_LEN} bytes, got {}", bytes.len()),
            ));
        }
        Ok(Self {
            id: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            kind: SegmentKind::from_byte(bytes[4]),
            length: u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
            next_chunk_id: u32::from_le_bytes(bytes[9..13].try_into().unwrap()),
            offset: u32::from_le_bytes(bytes[13..17].try_into().unwrap()),
        })
    }

    /// Encode this segment header into 17 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CHUNK_HEADER_LEN] {
        let mut out = [0u8; CHUNK_HEADER_LEN];
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4] = self.kind.to_byte();
        out[5..9].copy_from_slice(&self.length.to_le_bytes());
        out[9..13].copy_from_slice(&self.next_chunk_id.to_le_bytes());
        out[13..17].copy_from_slice(&self.offset.to_le_bytes());
        out
    }
}

/// An encrypted ROFL1 segment (header + raw encrypted bytes).
#[derive(Debug, Clone)]
pub struct Rofl1Segment {
    /// Parsed 17-byte segment header.
    pub header: Rofl1SegmentHeader,
    /// Raw Blowfish-encrypted (and internally Gzip-compressed) segment bytes.
    pub encrypted_data: Vec<u8>,
}

/// Parsed ROFL1 container.
#[derive(Debug, Clone)]
pub struct Rofl1Container {
    /// 256-byte signature stored in the header.
    pub signature: Vec<u8>,
    /// Fixed offset/length directory from bytes `262..288`.
    pub lengths: Rofl1Lengths,
    /// Parsed JSON metadata and participant stats.
    pub metadata: ReplayMetadata,
    /// Binary payload header (match ID, counts, encrypted Blowfish key).
    pub payload_header: Rofl1PayloadHeader,
    /// Segment headers + encrypted bytes (populated only when opened in full mode).
    pub segments: Vec<Rofl1Segment>,
}

impl Rofl1Container {
    /// Parse only the header, JSON metadata, and payload header (skips payload segments).
    pub fn from_reader_metadata<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<Self> {
        Self::parse_internal(reader, file_len, false)
    }

    /// Parse the entire ROFL1 container including all encrypted segments.
    pub fn from_reader_full<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<Self> {
        Self::parse_internal(reader, file_len, true)
    }

    fn parse_internal<R: Read + Seek>(
        reader: &mut R,
        file_len: u64,
        load_payload: bool,
    ) -> Result<Self> {
        if file_len < ROFL1_HEADER_LEN as u64 {
            return Err(RoflError::FileTooSmall {
                actual: file_len,
                minimum: ROFL1_HEADER_LEN as u64,
            });
        }

        reader.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; ROFL1_HEADER_LEN];
        reader.read_exact(&mut header)?;

        let magic: [u8; 6] = header[0..6].try_into().unwrap();
        if magic != ROFL1_MAGIC {
            return Err(RoflError::InvalidSignature(magic));
        }

        let signature = header[6..6 + SIGNATURE_LEN].to_vec();
        let lengths = Rofl1Lengths::from_bytes(&header[262..288])?;

        validate_range(
            "ROFL1 metadata",
            u64::from(lengths.metadata_offset),
            u64::from(lengths.metadata_length),
            file_len,
            Some(MAX_METADATA_BYTES),
        )?;
        validate_range(
            "ROFL1 payload header",
            u64::from(lengths.payload_header_offset),
            u64::from(lengths.payload_header_length),
            file_len,
            Some(64 * 1024),
        )?;

        reader.seek(SeekFrom::Start(u64::from(lengths.metadata_offset)))?;
        let mut meta_bytes = vec![0u8; lengths.metadata_length as usize];
        reader.read_exact(&mut meta_bytes)?;
        let metadata = ReplayMetadata::from_json_bytes(&meta_bytes, None)?;

        reader.seek(SeekFrom::Start(u64::from(lengths.payload_header_offset)))?;
        let mut ph_bytes = vec![0u8; lengths.payload_header_length as usize];
        reader.read_exact(&mut ph_bytes)?;
        let payload_header = Rofl1PayloadHeader::from_bytes(&ph_bytes)?;

        let mut segments = Vec::new();
        if load_payload {
            let count = payload_header.segment_count();
            let table_bytes_len = (count as u64)
                .checked_mul(CHUNK_HEADER_LEN as u64)
                .ok_or_else(|| {
                    RoflError::structure("ROFL1 segment table", "segment count overflow")
                })?;
            let payload_offset = u64::from(lengths.payload_offset);
            validate_range(
                "ROFL1 segment table",
                payload_offset,
                table_bytes_len,
                file_len,
                None,
            )?;

            reader.seek(SeekFrom::Start(payload_offset))?;
            let mut table_buf = vec![0u8; table_bytes_len as usize];
            reader.read_exact(&mut table_buf)?;

            let mut seg_headers = Vec::with_capacity(count);
            for i in 0..count {
                let start = i * CHUNK_HEADER_LEN;
                seg_headers.push(Rofl1SegmentHeader::from_bytes(
                    &table_buf[start..start + CHUNK_HEADER_LEN],
                )?);
            }

            let data_base = payload_offset
                .checked_add(table_bytes_len)
                .ok_or_else(|| RoflError::structure("ROFL1 payload data", "offset overflow"))?;

            segments.reserve(count);
            for sh in seg_headers {
                let seg_start = data_base
                    .checked_add(u64::from(sh.offset))
                    .ok_or_else(|| RoflError::structure("ROFL1 segment", "offset overflow"))?;
                validate_range(
                    "ROFL1 segment payload",
                    seg_start,
                    u64::from(sh.length),
                    file_len,
                    None,
                )?;
                reader.seek(SeekFrom::Start(seg_start))?;
                let mut encrypted_data = vec![0u8; sh.length as usize];
                reader.read_exact(&mut encrypted_data)?;
                segments.push(Rofl1Segment {
                    header: sh,
                    encrypted_data,
                });
            }
        }

        Ok(Self {
            signature,
            lengths,
            metadata,
            payload_header,
            segments,
        })
    }

    /// Decrypt (Blowfish-ECB) and decompress (Gzip) a single segment by index.
    pub fn decompress_segment(&self, index: usize) -> Result<Vec<u8>> {
        let seg = self.segments.get(index).ok_or_else(|| {
            RoflError::structure(
                "ROFL1 segment index",
                format!("index {index} out of bounds (len={})", self.segments.len()),
            )
        })?;
        let key = self.payload_header.decrypt_segment_key()?;
        decrypt_and_gunzip(&seg.encrypted_data, &key)
    }

    /// Decrypt and decompress a segment using a pre-derived segment key (faster for batch loops).
    pub fn decompress_segment_with_key(&self, index: usize, segment_key: &[u8]) -> Result<Vec<u8>> {
        let seg = self.segments.get(index).ok_or_else(|| {
            RoflError::structure(
                "ROFL1 segment index",
                format!("index {index} out of bounds (len={})", self.segments.len()),
            )
        })?;
        decrypt_and_gunzip(&seg.encrypted_data, segment_key)
    }
}

/// Decrypt a Blowfish-ECB ciphertext and remove PKCS#5/7 padding (block size = 8 bytes).
pub fn blowfish_ecb_decrypt_depad(ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 8 != 0 {
        return Err(RoflError::Decryption(format!(
            "ciphertext length {} is not a non-zero multiple of 8",
            ciphertext.len()
        )));
    }
    let mut cipher: Blowfish = Blowfish::new_from_slice(key)
        .map_err(|e| RoflError::Decryption(format!("invalid Blowfish key length: {e}")))?;

    let mut plain = ciphertext.to_vec();
    for block in plain.chunks_exact_mut(8) {
        cipher.decrypt_block_mut(GenericArray::from_mut_slice(block));
    }

    let pad = *plain.last().unwrap() as usize;
    if pad == 0 || pad > 8 || pad > plain.len() {
        return Err(RoflError::Decryption(format!(
            "invalid PKCS padding byte 0x{pad:02x}"
        )));
    }
    plain.truncate(plain.len() - pad);
    Ok(plain)
}

/// Encrypt plaintext with Blowfish-ECB + PKCS#5/7 padding (used by synthetic builder & tests).
pub fn blowfish_ecb_encrypt_pad(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let mut cipher: Blowfish = Blowfish::new_from_slice(key)
        .map_err(|e| RoflError::Decryption(format!("invalid Blowfish key length: {e}")))?;

    let pad = 8 - (plaintext.len() % 8);
    let mut buf = Vec::with_capacity(plaintext.len() + pad);
    buf.extend_from_slice(plaintext);
    buf.resize(plaintext.len() + pad, pad as u8);

    for block in buf.chunks_exact_mut(8) {
        cipher.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    Ok(buf)
}

fn decrypt_and_gunzip(encrypted: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let gzipped = blowfish_ecb_decrypt_depad(encrypted, key)?;
    let mut decoder = GzDecoder::new(gzipped.as_slice());
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| RoflError::Decompression {
            codec: "gzip",
            detail: e.to_string(),
        })?;
    Ok(out)
}

fn validate_range(
    context: &'static str,
    offset: u64,
    length: u64,
    file_len: u64,
    max_len: Option<u64>,
) -> Result<()> {
    if let Some(limit) = max_len {
        if length > limit {
            return Err(RoflError::structure(
                context,
                format!("length {length} exceeds safety limit {limit}"),
            ));
        }
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| RoflError::structure(context, "offset + length overflow"))?;
    if end > file_len {
        return Err(RoflError::structure(
            context,
            format!("range {offset}..{end} exceeds file size {file_len}"),
        ));
    }
    Ok(())
}

/// Input segment descriptor for [`build_synthetic_rofl1`].
#[derive(Debug, Clone)]
pub struct SyntheticSegment {
    /// Segment ID.
    pub id: u32,
    /// Segment kind (`Chunk` or `Keyframe`).
    pub kind: SegmentKind,
    /// Associated next chunk ID (for keyframes).
    pub next_chunk_id: u32,
    /// Uncompressed raw packet-block bytes.
    pub raw_payload: Vec<u8>,
}

/// Build a spec-compliant Blowfish-encrypted, Gzip-compressed ROFL1 replay binary.
///
/// Useful for unit tests, benchmarks, and offline integration testing without Riot files.
pub fn build_synthetic_rofl1(
    game_id: u64,
    metadata_json: &serde_json::Value,
    segments: &[SyntheticSegment],
) -> Result<Vec<u8>> {
    let raw_segment_key = b"roflkit-test-key"; // 16-byte Blowfish key
    let encrypted_key_bytes =
        blowfish_ecb_encrypt_pad(raw_segment_key, game_id.to_string().as_bytes())?;
    let encryption_key_b64 = BASE64.encode(&encrypted_key_bytes);

    let meta_bytes =
        serde_json::to_vec(metadata_json).map_err(|e| RoflError::InvalidMetadata(e.to_string()))?;

    let chunk_count = segments
        .iter()
        .filter(|s| s.kind == SegmentKind::Chunk)
        .count() as u32;
    let keyframe_count = segments
        .iter()
        .filter(|s| s.kind == SegmentKind::Keyframe)
        .count() as u32;

    let game_length_ms = metadata_json
        .get("gameLength")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;

    let mut payload_header_bytes = Vec::with_capacity(34 + encryption_key_b64.len());
    payload_header_bytes.extend_from_slice(&game_id.to_le_bytes());
    payload_header_bytes.extend_from_slice(&game_length_ms.to_le_bytes());
    payload_header_bytes.extend_from_slice(&keyframe_count.to_le_bytes());
    payload_header_bytes.extend_from_slice(&chunk_count.to_le_bytes());
    payload_header_bytes.extend_from_slice(&1u32.to_le_bytes()); // end_startup_chunk_id
    payload_header_bytes.extend_from_slice(&1u32.to_le_bytes()); // start_game_chunk_id
    payload_header_bytes.extend_from_slice(&60_000u32.to_le_bytes()); // keyframe_interval
    payload_header_bytes.extend_from_slice(&(encryption_key_b64.len() as u16).to_le_bytes());
    payload_header_bytes.extend_from_slice(encryption_key_b64.as_bytes());

    let mut seg_headers_buf = Vec::with_capacity(segments.len() * CHUNK_HEADER_LEN);
    let mut seg_data_buf = Vec::new();

    for seg in segments {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&seg.raw_payload)?;
        let gzipped = gz.finish()?;
        let encrypted = blowfish_ecb_encrypt_pad(&gzipped, raw_segment_key)?;

        let sh = Rofl1SegmentHeader {
            id: seg.id,
            kind: seg.kind,
            length: encrypted.len() as u32,
            next_chunk_id: seg.next_chunk_id,
            offset: seg_data_buf.len() as u32,
        };
        seg_headers_buf.extend_from_slice(&sh.to_bytes());
        seg_data_buf.extend_from_slice(&encrypted);
    }

    let metadata_offset = ROFL1_HEADER_LEN as u32;
    let payload_header_offset = metadata_offset + meta_bytes.len() as u32;
    let payload_offset = payload_header_offset + payload_header_bytes.len() as u32;
    let file_length = payload_offset + seg_headers_buf.len() as u32 + seg_data_buf.len() as u32;

    let lengths = Rofl1Lengths {
        header_length: ROFL1_HEADER_LEN as u16,
        file_length,
        metadata_offset,
        metadata_length: meta_bytes.len() as u32,
        payload_header_offset,
        payload_header_length: payload_header_bytes.len() as u32,
        payload_offset,
    };

    let mut out = Vec::with_capacity(file_length as usize);
    out.extend_from_slice(&ROFL1_MAGIC);
    out.extend_from_slice(&[0x5A; SIGNATURE_LEN]); // deterministic synthetic signature
    out.extend_from_slice(&lengths.to_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&payload_header_bytes);
    out.extend_from_slice(&seg_headers_buf);
    out.extend_from_slice(&seg_data_buf);
    Ok(out)
}
