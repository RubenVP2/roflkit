//! Packet block framing parser for decompressed ROFL1 and ROFL2 chunk payloads.
//!
//! Inside both ROFL1 (after Blowfish decryption + Gzip decompression) and ROFL2
//! (after Zstandard decompression), each chunk contains a contiguous sequence of
//! variable-header packet blocks:
//!
//! - Byte 0: `marker` bitmask:
//!   - `0x80` set: relative timestamp delta (`u8` milliseconds added to accumulated time);
//!     clear: absolute timestamp (`f32` LE seconds).
//!   - `0x10` set: compact payload length (`u8`); clear: full payload length (`u32` LE).
//!   - `0x40` set: reuse previous block's `packet_id`; clear: explicit `packet_id` (`u16` LE).
//!   - `0x20` set: relative `param` delta (`u8` added to previous `param`);
//!     clear: explicit `param` (`u32` LE).
//! - Followed by `length` bytes of game-protocol packet payload.

use crate::error::{Result, RoflError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A single framed packet block inside a decompressed ROFL chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketBlock {
    /// Original marker byte describing compact/full header encoding.
    pub marker: u8,
    /// Accumulated game timestamp in seconds.
    pub timestamp_s: f32,
    /// Opaque patch-specific protocol packet identifier.
    pub packet_id: u16,
    /// Block parameter (typically a network entity ID or delta-coded handle).
    pub param: u32,
    /// Raw packet payload bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
}

/// Summary statistics over a stream of parsed packet blocks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketSummary {
    /// Total packet blocks parsed.
    pub total_blocks: usize,
    /// Total payload bytes across all parsed blocks.
    pub total_payload_bytes: usize,
    /// Earliest block timestamp in seconds (if any blocks were parsed).
    pub min_timestamp_s: Option<f32>,
    /// Latest block timestamp in seconds (if any blocks were parsed).
    pub max_timestamp_s: Option<f32>,
    /// Frequency count per `packet_id` (sorted by packet ID).
    pub packet_id_counts: BTreeMap<u16, usize>,
}

impl PacketSummary {
    /// Compute aggregate statistics across a slice of parsed [`PacketBlock`]s.
    #[must_use]
    pub fn from_blocks(blocks: &[PacketBlock]) -> Self {
        let mut total_payload_bytes = 0usize;
        let mut min_ts: Option<f32> = None;
        let mut max_ts: Option<f32> = None;
        let mut counts = BTreeMap::new();

        for b in blocks {
            total_payload_bytes = total_payload_bytes.saturating_add(b.payload.len());
            if b.timestamp_s.is_finite() {
                min_ts = Some(min_ts.map_or(b.timestamp_s, |m| m.min(b.timestamp_s)));
                max_ts = Some(max_ts.map_or(b.timestamp_s, |m| m.max(b.timestamp_s)));
            }
            *counts.entry(b.packet_id).or_insert(0) += 1;
        }

        Self {
            total_blocks: blocks.len(),
            total_payload_bytes,
            min_timestamp_s: min_ts,
            max_timestamp_s: max_ts,
            packet_id_counts: counts,
        }
    }

    /// Return the top `limit` packet IDs ordered by descending frequency.
    #[must_use]
    pub fn top_packet_ids(&self, limit: usize) -> Vec<(u16, usize)> {
        let mut entries: Vec<(u16, usize)> = self
            .packet_id_counts
            .iter()
            .map(|(&id, &cnt)| (id, cnt))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries.truncate(limit);
        entries
    }
}

/// Stateful streaming parser for framed [`PacketBlock`]s inside a single decompressed chunk.
#[derive(Debug, Clone)]
pub struct BlockParser<'a> {
    data: &'a [u8],
    pos: usize,
    acc_time: f32,
    prev_packet_id: u16,
    prev_param: u32,
}

impl<'a> BlockParser<'a> {
    /// Create a new parser positioned at the start of a decompressed chunk payload.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            acc_time: 0.0,
            prev_packet_id: 0,
            prev_param: 0,
        }
    }

    /// Current byte offset inside the input slice.
    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Remaining unparsed byte count.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Parse the next [`PacketBlock`], returning `Ok(None)` at clean EOF.
    pub fn next_block(&mut self) -> Result<Option<PacketBlock>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let block_start = self.pos;
        let marker = self.read_u8(block_start, "marker")?;

        // Timestamp
        if marker & 0x80 != 0 {
            let delta_ms = self.read_u8(block_start, "relative timestamp")?;
            self.acc_time += f32::from(delta_ms) * 0.001;
        } else {
            self.acc_time = self.read_f32_le(block_start, "absolute timestamp")?;
        }

        // Payload length
        let length = if marker & 0x10 != 0 {
            u32::from(self.read_u8(block_start, "compact length")?)
        } else {
            self.read_u32_le(block_start, "length")?
        };

        // Packet ID
        let packet_id = if marker & 0x40 != 0 {
            self.prev_packet_id
        } else {
            self.read_u16_le(block_start, "packet_id")?
        };

        // Block parameter
        let param = if marker & 0x20 != 0 {
            let delta = u32::from(self.read_u8(block_start, "relative param")?);
            self.prev_param.wrapping_add(delta)
        } else {
            self.read_u32_le(block_start, "param")?
        };

        let len_usize = usize::try_from(length).map_err(|_| RoflError::MalformedPacketBlock {
            offset: block_start,
            detail: format!("payload length {length} overflows platform usize"),
        })?;

        let end = self
            .pos
            .checked_add(len_usize)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| RoflError::MalformedPacketBlock {
                offset: block_start,
                detail: format!(
                    "declared payload length {len_usize} exceeds remaining {} bytes",
                    self.remaining()
                ),
            })?;

        let payload = self.data[self.pos..end].to_vec();
        self.pos = end;

        self.prev_packet_id = packet_id;
        self.prev_param = param;

        Ok(Some(PacketBlock {
            marker,
            timestamp_s: self.acc_time,
            packet_id,
            param,
            payload,
        }))
    }

    /// Parse all remaining blocks in the chunk payload.
    pub fn parse_all(mut self) -> Result<Vec<PacketBlock>> {
        let mut blocks = Vec::new();
        while let Some(block) = self.next_block()? {
            blocks.push(block);
        }
        Ok(blocks)
    }

    fn read_u8(&mut self, block_start: usize, field: &str) -> Result<u8> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| RoflError::MalformedPacketBlock {
                offset: block_start,
                detail: format!("truncated while reading {field}"),
            })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u16_le(&mut self, block_start: usize, field: &str) -> Result<u16> {
        let slice = self.take_bytes(2, block_start, field)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_u32_le(&mut self, block_start: usize, field: &str) -> Result<u32> {
        let slice = self.take_bytes(4, block_start, field)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_f32_le(&mut self, block_start: usize, field: &str) -> Result<f32> {
        let slice = self.take_bytes(4, block_start, field)?;
        Ok(f32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn take_bytes(&mut self, n: usize, block_start: usize, field: &str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| RoflError::MalformedPacketBlock {
                offset: block_start,
                detail: format!("truncated while reading {field} ({n} bytes)"),
            })?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

/// Encode a slice of [`PacketBlock`]s into canonical binary block framing (useful for tests/builders).
#[must_use]
pub fn encode_blocks(blocks: &[PacketBlock]) -> Vec<u8> {
    let mut out = Vec::new();
    for block in blocks {
        // Use explicit full header encoding (marker = 0x00) for deterministic round-trip.
        out.push(0x00);
        out.extend_from_slice(&block.timestamp_s.to_le_bytes());
        out.extend_from_slice(&(block.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&block.packet_id.to_le_bytes());
        out.extend_from_slice(&block.param.to_le_bytes());
        out.extend_from_slice(&block.payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_explicit_and_compact_blocks() {
        let mut raw = Vec::new();
        // Block 1: full header (marker = 0x00), t=12.5s, len=3, id=0x0123, param=0x4000_0001
        raw.push(0x00);
        raw.extend_from_slice(&12.5f32.to_le_bytes());
        raw.extend_from_slice(&3u32.to_le_bytes());
        raw.extend_from_slice(&0x0123u16.to_le_bytes());
        raw.extend_from_slice(&0x4000_0001u32.to_le_bytes());
        raw.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

        // Block 2: all compact flags (0x80 | 0x40 | 0x20 | 0x10 = 0xF0), +50ms, len=2, same id, param+2
        raw.push(0xF0);
        raw.push(50);
        raw.push(2);
        raw.push(2);
        raw.extend_from_slice(&[0xDE, 0xAD]);

        let blocks = BlockParser::new(&raw).parse_all().unwrap();
        assert_eq!(blocks.len(), 2);
        assert!((blocks[0].timestamp_s - 12.5).abs() < 1e-6);
        assert_eq!(blocks[0].packet_id, 0x0123);
        assert_eq!(blocks[0].param, 0x4000_0001);
        assert_eq!(blocks[0].payload, vec![0xAA, 0xBB, 0xCC]);

        assert!((blocks[1].timestamp_s - 12.55).abs() < 1e-5);
        assert_eq!(blocks[1].packet_id, 0x0123);
        assert_eq!(blocks[1].param, 0x4000_0003);
        assert_eq!(blocks[1].payload, vec![0xDE, 0xAD]);
    }
}
