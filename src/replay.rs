//! High-level unified API over both ROFL1 and ROFL2 replay files.

use crate::error::{Result, RoflError};
use crate::format::{parse_match_id_from_path, FilenameMatchId, ReplayFormat, SegmentKind};
use crate::metadata::ReplayMetadata;
use crate::packet::{BlockParser, PacketBlock, PacketSummary};
use crate::rofl1::Rofl1Container;
use crate::rofl2::Rofl2Container;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Unified descriptor of a payload chunk or keyframe across ROFL1 and ROFL2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkInfo {
    /// Zero-based index inside the container's segment list.
    pub index: usize,
    /// Segment ID from the container header.
    pub id: u32,
    /// Segment kind (`Chunk`, `Keyframe`, or `Unknown`).
    pub kind: SegmentKind,
    /// Associated chunk ID (populated on keyframes).
    pub associated_id: u32,
    /// Stored on-disk byte length (encrypted+gzipped for ROFL1, zstd/raw for ROFL2).
    pub stored_bytes: usize,
    /// Declared uncompressed byte length (available natively on ROFL2).
    pub uncompressed_bytes: Option<usize>,
    /// Compression/encryption codec used on disk.
    pub codec: &'static str,
}

/// Format-specific parsed container backing a [`Replay`].
#[derive(Debug, Clone)]
pub enum ReplayContainer {
    /// Classic ROFL1 container.
    Rofl1(Rofl1Container),
    /// Modern ROFL2 container.
    Rofl2(Rofl2Container),
}

/// High-level representation of an inspected League of Legends `.rofl` replay.
#[derive(Debug, Clone)]
pub struct Replay {
    /// Source file path, if opened from disk.
    pub path: Option<PathBuf>,
    /// File size in bytes.
    pub file_size: u64,
    /// Detected container version (`Rofl1` or `Rofl2`).
    pub format: ReplayFormat,
    /// Match ID info inferred from filename (if opened from a standard Riot filename).
    pub filename_match: Option<FilenameMatchId>,
    /// Underlying format-specific container.
    pub container: ReplayContainer,
}

/// Integrity verification report returned by [`Replay::verify`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Detected container format.
    pub format: ReplayFormat,
    /// File size in bytes.
    pub file_size: u64,
    /// Game version string.
    pub game_version: String,
    /// Number of participants parsed from `statsJson`.
    pub player_count: usize,
    /// Number of chunks + keyframes listed in the container.
    pub segment_count: usize,
    /// Number of segments decrypted/decompressed (only when `deep == true`).
    pub segments_decompressed: usize,
    /// Number of framed packet blocks verified across chunks (only when `deep == true`).
    pub packet_blocks_verified: usize,
    /// Non-fatal structural warnings (e.g. declared vs actual size mismatch).
    pub warnings: Vec<String>,
}

impl Replay {
    /// Open a `.rofl` file and parse only its header and JSON metadata (fast, low-memory).
    pub fn open_metadata(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref)?;
        let file_size = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut replay = Self::from_reader_metadata(&mut reader, file_size)?;
        replay.path = Some(path_ref.to_path_buf());
        replay.filename_match = parse_match_id_from_path(path_ref);
        Ok(replay)
    }

    /// Open a `.rofl` file and load the entire container including all chunk/keyframe payloads.
    pub fn open_full(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref)?;
        let file_size = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut replay = Self::from_reader_full(&mut reader, file_size)?;
        replay.path = Some(path_ref.to_path_buf());
        replay.filename_match = parse_match_id_from_path(path_ref);
        Ok(replay)
    }

    /// Parse metadata only from any seekable reader.
    pub fn from_reader_metadata<R: Read + Seek>(reader: &mut R, file_size: u64) -> Result<Self> {
        let format = detect_format(reader, file_size)?;
        let container = match format {
            ReplayFormat::Rofl1 => {
                ReplayContainer::Rofl1(Rofl1Container::from_reader_metadata(reader, file_size)?)
            }
            ReplayFormat::Rofl2 => {
                ReplayContainer::Rofl2(Rofl2Container::from_reader_metadata(reader, file_size)?)
            }
        };
        Ok(Self {
            path: None,
            file_size,
            format,
            filename_match: None,
            container,
        })
    }

    /// Parse the full container (metadata + segments) from any seekable reader.
    pub fn from_reader_full<R: Read + Seek>(reader: &mut R, file_size: u64) -> Result<Self> {
        let format = detect_format(reader, file_size)?;
        let container = match format {
            ReplayFormat::Rofl1 => {
                ReplayContainer::Rofl1(Rofl1Container::from_reader_full(reader, file_size)?)
            }
            ReplayFormat::Rofl2 => {
                ReplayContainer::Rofl2(Rofl2Container::from_reader_full(reader, file_size)?)
            }
        };
        Ok(Self {
            path: None,
            file_size,
            format,
            filename_match: None,
            container,
        })
    }

    /// Borrow normalized match metadata and participant stats.
    #[must_use]
    pub fn metadata(&self) -> &ReplayMetadata {
        match &self.container {
            ReplayContainer::Rofl1(c) => &c.metadata,
            ReplayContainer::Rofl2(c) => &c.metadata,
        }
    }

    /// Return the numeric game ID (from ROFL1 payload header or filename fallback).
    #[must_use]
    pub fn game_id(&self) -> Option<u64> {
        match &self.container {
            ReplayContainer::Rofl1(c) => Some(c.payload_header.game_id),
            ReplayContainer::Rofl2(_) => self.filename_match.as_ref().map(|m| m.game_id),
        }
    }

    /// Return the canonical Match-V5 ID (e.g. `EUW1_7284910321`), if inferrable from filename.
    #[must_use]
    pub fn match_id(&self) -> Option<&str> {
        self.filename_match.as_ref().map(|m| m.match_id.as_str())
    }

    /// Return the 256-byte container signature, if present.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        match &self.container {
            ReplayContainer::Rofl1(c) => &c.signature,
            ReplayContainer::Rofl2(c) => &c.signature,
        }
    }

    /// Number of loaded payload segments (0 when opened with `open_metadata`).
    #[must_use]
    pub fn segment_count(&self) -> usize {
        match &self.container {
            ReplayContainer::Rofl1(c) => c.segments.len(),
            ReplayContainer::Rofl2(c) => c.chunks.len(),
        }
    }

    /// Return normalized chunk/keyframe descriptors for all loaded segments.
    #[must_use]
    pub fn chunks(&self) -> Vec<ChunkInfo> {
        match &self.container {
            ReplayContainer::Rofl1(c) => c
                .segments
                .iter()
                .enumerate()
                .map(|(index, seg)| ChunkInfo {
                    index,
                    id: seg.header.id,
                    kind: seg.header.kind,
                    associated_id: seg.header.next_chunk_id,
                    stored_bytes: seg.encrypted_data.len(),
                    uncompressed_bytes: None,
                    codec: "blowfish-ecb+gzip",
                })
                .collect(),
            ReplayContainer::Rofl2(c) => c
                .chunks
                .iter()
                .enumerate()
                .map(|(index, ch)| ChunkInfo {
                    index,
                    id: ch.header.id,
                    kind: ch.header.kind,
                    associated_id: ch.header.associated_id,
                    stored_bytes: ch.data.len(),
                    uncompressed_bytes: Some(ch.header.uncompressed_len as usize),
                    codec: if ch.header.is_compressed() {
                        "zstd"
                    } else {
                        "raw"
                    },
                })
                .collect(),
        }
    }

    /// Decrypt and/or decompress a single payload segment by zero-based index.
    pub fn decompress_segment(&self, index: usize) -> Result<Vec<u8>> {
        match &self.container {
            ReplayContainer::Rofl1(c) => c.decompress_segment(index),
            ReplayContainer::Rofl2(c) => c.decompress_chunk(index),
        }
    }

    /// Decompress a single segment and parse its framed [`PacketBlock`]s.
    pub fn parse_segment_blocks(&self, index: usize) -> Result<Vec<PacketBlock>> {
        let bytes = self.decompress_segment(index)?;
        BlockParser::new(&bytes).parse_all()
    }

    /// Decompress every incremental gameplay chunk (`SegmentKind::Chunk`) and collect all framed [`PacketBlock`]s.
    pub fn parse_all_chunk_blocks(&self) -> Result<Vec<PacketBlock>> {
        let mut all_blocks = Vec::new();
        match &self.container {
            ReplayContainer::Rofl1(c) => {
                if c.segments.is_empty() {
                    return Ok(all_blocks);
                }
                let key = c.payload_header.decrypt_segment_key()?;
                for (i, seg) in c.segments.iter().enumerate() {
                    if seg.header.kind != SegmentKind::Chunk {
                        continue;
                    }
                    let raw = c.decompress_segment_with_key(i, &key)?;
                    let mut blocks = BlockParser::new(&raw).parse_all()?;
                    all_blocks.append(&mut blocks);
                }
            }
            ReplayContainer::Rofl2(c) => {
                for (i, ch) in c.chunks.iter().enumerate() {
                    if ch.header.kind != SegmentKind::Chunk {
                        continue;
                    }
                    let raw = c.decompress_chunk(i)?;
                    let mut blocks = BlockParser::new(&raw).parse_all()?;
                    all_blocks.append(&mut blocks);
                }
            }
        }
        Ok(all_blocks)
    }

    /// Compute packet summary statistics across all incremental gameplay chunks.
    pub fn summarize_packets(&self) -> Result<PacketSummary> {
        let blocks = self.parse_all_chunk_blocks()?;
        Ok(PacketSummary::from_blocks(&blocks))
    }

    /// Verify the structural integrity of a `.rofl` file on disk.
    ///
    /// When `deep` is `true`, every segment is decrypted/decompressed and every incremental
    /// gameplay chunk's packet block framing is validated end-to-end.
    pub fn verify(path: impl AsRef<Path>, deep: bool) -> Result<VerifyReport> {
        let replay = Self::open_full(path)?;
        let mut warnings = Vec::new();

        if let ReplayContainer::Rofl1(ref c) = replay.container {
            if u64::from(c.lengths.file_length) != replay.file_size {
                warnings.push(format!(
                    "header declares file_length={} bytes, actual size is {} bytes",
                    c.lengths.file_length, replay.file_size
                ));
            }
        }
        if replay.metadata().players.is_empty() {
            warnings.push("statsJson contains 0 participants".into());
        }

        let segment_count = replay.segment_count();
        let mut segments_decompressed = 0usize;
        let mut packet_blocks_verified = 0usize;

        if deep {
            match &replay.container {
                ReplayContainer::Rofl1(c) => {
                    let key = c.payload_header.decrypt_segment_key()?;
                    for (i, seg) in c.segments.iter().enumerate() {
                        let raw = c.decompress_segment_with_key(i, &key)?;
                        segments_decompressed += 1;
                        if seg.header.kind == SegmentKind::Chunk {
                            let blocks = BlockParser::new(&raw).parse_all()?;
                            packet_blocks_verified += blocks.len();
                        }
                    }
                }
                ReplayContainer::Rofl2(c) => {
                    for (i, ch) in c.chunks.iter().enumerate() {
                        let raw = c.decompress_chunk(i)?;
                        segments_decompressed += 1;
                        if ch.header.kind == SegmentKind::Chunk {
                            let blocks = BlockParser::new(&raw).parse_all()?;
                            packet_blocks_verified += blocks.len();
                        }
                    }
                }
            }
        }

        Ok(VerifyReport {
            format: replay.format,
            file_size: replay.file_size,
            game_version: replay.metadata().game_version.clone(),
            player_count: replay.metadata().players.len(),
            segment_count,
            segments_decompressed,
            packet_blocks_verified,
            warnings,
        })
    }
}

fn detect_format<R: Read + Seek>(reader: &mut R, file_size: u64) -> Result<ReplayFormat> {
    if file_size < 6 {
        return Err(RoflError::FileTooSmall {
            actual: file_size,
            minimum: 6,
        });
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 6];
    reader.read_exact(&mut magic)?;
    ReplayFormat::from_magic(magic).ok_or(RoflError::InvalidSignature(magic))
}
