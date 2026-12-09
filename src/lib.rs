//! # roflkit
//!
//! Open-source Rust library and CLI to inspect, verify, decrypt, decompress, and extract
//! League of Legends `.rofl` (**ROFL1** & **ROFL2**) replay containers **without a Riot client**.
//!
//! ## What `roflkit` can read offline (no League client required)
//! - **Both container versions**: classic **ROFL1** (`RIOT\x00\x00`, pre-patch 14.9) and
//!   modern **ROFL2** (`RIOT\x02\x00`, patch 14.11+).
//! - **Instant metadata & scoreboard**: patch version, match duration, winning side,
//!   10-player (or Arena) K/D/A, multikills, CS, gold, damage, vision, items, plus raw JSON.
//! - **Full container decryption & decompression**:
//!   - **ROFL1**: Base64 + Blowfish-ECB key derivation from `game_id`, Blowfish-ECB segment
//!     decryption, and Gzip decompression of every chunk and keyframe.
//!   - **ROFL2**: chunk directory parsing and Zstandard (`zstd`) decompression.
//! - **Packet block framing**: parses variable-header packet blocks (`timestamp_s`,
//!   `packet_id`, `param`, `payload`) inside decompressed chunks.
//!
//! ## Scope & Honest Technical Boundary
//! A `.rofl` file does **not** store video or rendered pixels — it stores a stream of
//! proprietary game-engine network packets whose opcodes and inner payload layouts change
//! every patch inside `League of Legends.exe`. `roflkit` cleanly unpacks the entire container
//! and packet framing without requiring Windows, Vanguard, or a Riot installation, while
//! intentionally staying legal and patch-independent (no binary patching or game-client dumping).
//!
//! ## Quick Example
//! ```no_run
//! use roflkit::Replay;
//!
//! fn main() -> roflkit::Result<()> {
//!     // Fast metadata-only read (skips payload segments)
//!     let replay = Replay::open_metadata("EUW1-7284910321.rofl")?;
//!     let meta = replay.metadata();
//!     println!(
//!         "{} | patch {} | duration {} | {} players",
//!         replay.format,
//!         meta.game_version,
//!         meta.formatted_duration(),
//!         meta.players.len()
//!     );
//!     if let Some(carry) = meta.best_carry() {
//!         println!("Top carry: {} ({}) — {}", carry.champion, carry.riot_id(), carry.kda_string());
//!     }
//!     Ok(())
//! }
//! ```

#![warn(missing_docs)]

pub mod error;
pub mod format;
pub mod metadata;
pub mod packet;
pub mod replay;
pub mod rofl1;
pub mod rofl2;

pub use error::{Result, RoflError};
pub use format::{
    extract_patch, parse_match_id_from_path, platform_to_regional_routing, FilenameMatchId,
    ReplayFormat, SegmentKind, ROFL1_MAGIC, ROFL2_MAGIC,
};
pub use metadata::{PlayerStats, ReplayMetadata, Team};
pub use packet::{encode_blocks, BlockParser, PacketBlock, PacketSummary};
pub use replay::{ChunkInfo, Replay, ReplayContainer, VerifyReport};
pub use rofl1::{
    build_synthetic_rofl1, Rofl1Container, Rofl1Lengths, Rofl1PayloadHeader, Rofl1Segment,
    Rofl1SegmentHeader, SyntheticSegment,
};
pub use rofl2::{build_synthetic_rofl2, Rofl2Chunk, Rofl2ChunkHeader, Rofl2Container, Rofl2Header};
