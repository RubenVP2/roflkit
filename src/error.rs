//! Error types returned by `roflkit`.

use std::io;
use thiserror::Error;

/// Convenience result alias used across `roflkit`.
pub type Result<T> = std::result::Result<T, RoflError>;

/// Errors that can occur when reading, decrypting, decompressing, or validating a `.rofl` file.
#[derive(Debug, Error)]
pub enum RoflError {
    /// Underlying filesystem or stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Input buffer or file is smaller than the minimum valid header size.
    #[error("replay file is too small ({actual} bytes, need at least {minimum} bytes)")]
    FileTooSmall {
        /// Actual byte length encountered.
        actual: u64,
        /// Minimum required byte length.
        minimum: u64,
    },

    /// Magic bytes do not match ROFL1 (`RIOT\x00\x00`) or ROFL2 (`RIOT\x02\x00`).
    #[error("unrecognized ROFL magic signature: {0:02x?}")]
    InvalidSignature([u8; 6]),

    /// Header, offset, or length field is out of bounds or structurally inconsistent.
    #[error("invalid {context}: {detail}")]
    InvalidStructure {
        /// Section or stage where the error occurred.
        context: &'static str,
        /// Human-readable description of the violation.
        detail: String,
    },

    /// Metadata JSON block could not be decoded as UTF-8 or parsed as JSON.
    #[error("invalid replay metadata JSON: {0}")]
    InvalidMetadata(String),

    /// Base64 decoding or Blowfish decryption of a ROFL1 key or segment failed.
    #[error("decryption failed: {0}")]
    Decryption(String),

    /// Gzip (ROFL1) or Zstandard (ROFL2) decompression failed.
    #[error("decompression failed ({codec}): {detail}")]
    Decompression {
        /// Compression codec name (`gzip` or `zstd`).
        codec: &'static str,
        /// Underlying decompression error message.
        detail: String,
    },

    /// Packet block framing inside a decompressed chunk is truncated or malformed.
    #[error("malformed packet block at byte offset {offset}: {detail}")]
    MalformedPacketBlock {
        /// Byte offset inside the decompressed chunk buffer.
        offset: usize,
        /// Description of the framing error.
        detail: String,
    },
}

impl RoflError {
    pub(crate) fn structure(context: &'static str, detail: impl Into<String>) -> Self {
        Self::InvalidStructure {
            context,
            detail: detail.into(),
        }
    }
}
