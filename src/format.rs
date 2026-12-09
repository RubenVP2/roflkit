//! ROFL container format constants, version detection, and Riot filename parsing.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Magic header bytes for classic ROFL1 replays (pre-patch 14.9).
pub const ROFL1_MAGIC: [u8; 6] = *b"RIOT\x00\x00";

/// Magic header bytes for ROFL2 replays (patch 14.11+).
pub const ROFL2_MAGIC: [u8; 6] = *b"RIOT\x02\x00";

/// Size of the fixed binary header in ROFL1 containers.
pub const ROFL1_HEADER_LEN: usize = 288;

/// Size of the cryptographic signature block in both ROFL1 and ROFL2 containers.
pub const SIGNATURE_LEN: usize = 256;

/// Size of each chunk/keyframe header entry in both ROFL1 and ROFL2 containers.
pub const CHUNK_HEADER_LEN: usize = 17;

/// Upper safety limit on metadata JSON size (8 MiB) to protect against malformed inputs.
pub const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;

/// Container format version of a `.rofl` replay file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayFormat {
    /// Classic ROFL1 container (`RIOT\x00\x00`, pre-14.9): Blowfish-ECB + Gzip payload segments.
    Rofl1,
    /// Modern ROFL2 container (`RIOT\x02\x00`, 14.11+): Zstandard chunks + trailing JSON metadata.
    Rofl2,
}

impl ReplayFormat {
    /// Detect the container format from the first 6 magic bytes.
    #[must_use]
    pub fn from_magic(magic: [u8; 6]) -> Option<Self> {
        if magic == ROFL1_MAGIC {
            Some(Self::Rofl1)
        } else if magic == ROFL2_MAGIC {
            Some(Self::Rofl2)
        } else {
            None
        }
    }

    /// Return the canonical uppercase display tag (`ROFL1` or `ROFL2`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rofl1 => "ROFL1",
            Self::Rofl2 => "ROFL2",
        }
    }
}

impl fmt::Display for ReplayFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Type of a payload segment inside a ROFL1 or ROFL2 container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SegmentKind {
    /// Incremental gameplay packet chunk (`0x01`).
    Chunk,
    /// Full state snapshot keyframe (`0x02`).
    Keyframe,
    /// Unrecognized segment type byte preserved for forward compatibility.
    Unknown(u8),
}

impl SegmentKind {
    /// Decode a segment type byte.
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            1 => Self::Chunk,
            2 => Self::Keyframe,
            other => Self::Unknown(other),
        }
    }

    /// Encode this segment kind back into its on-disk byte representation.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Chunk => 1,
            Self::Keyframe => 2,
            Self::Unknown(b) => b,
        }
    }
}

impl fmt::Display for SegmentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chunk => f.write_str("chunk"),
            Self::Keyframe => f.write_str("keyframe"),
            Self::Unknown(b) => write!(f, "unknown(0x{b:02x})"),
        }
    }
}

/// Platform and match identifiers inferred from a standard Riot replay filename
/// such as `EUW1-7284910321.rofl` or `KR_123456789.rofl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameMatchId {
    /// Riot platform shard (e.g., `EUW1`, `NA1`, `KR`).
    pub platform_id: String,
    /// Numeric game identifier.
    pub game_id: u64,
    /// Canonical Match-V5 identifier (e.g., `EUW1_7284910321`).
    pub match_id: String,
    /// Regional routing value for Riot APIs (`europe`, `americas`, `asia`, `sea`), if known.
    pub regional_routing: Option<String>,
}

/// Map a Riot platform identifier (e.g. `EUW1`, `NA1`, `KR`) to its Match-V5 regional routing.
#[must_use]
pub fn platform_to_regional_routing(platform: &str) -> Option<&'static str> {
    match platform.to_ascii_uppercase().as_str() {
        "EUW1" | "EUN1" | "TR1" | "RU" | "ME1" => Some("europe"),
        "NA1" | "BR1" | "LA1" | "LA2" => Some("americas"),
        "KR" | "JP1" => Some("asia"),
        "OC1" | "PH2" | "SG2" | "TH2" | "TW2" | "VN2" => Some("sea"),
        _ => None,
    }
}

/// Attempt to extract Riot platform and match IDs from a `.rofl` filename stem.
#[must_use]
pub fn parse_match_id_from_path(path: &Path) -> Option<FilenameMatchId> {
    let stem = path.file_stem()?.to_str()?;
    let sep_pos = stem.find(['-', '_'])?;
    let (platform_raw, game_raw) = stem.split_at(sep_pos);
    let game_str = &game_raw[1..];
    if platform_raw.len() < 2 || platform_raw.len() > 5 || game_str.is_empty() {
        return None;
    }
    if !platform_raw.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let game_id: u64 = game_str.parse().ok()?;
    let platform_id = platform_raw.to_ascii_uppercase();
    let regional_routing = platform_to_regional_routing(&platform_id).map(str::to_owned);
    let match_id = format!("{platform_id}_{game_id}");
    Some(FilenameMatchId {
        platform_id,
        game_id,
        match_id,
        regional_routing,
    })
}

/// Extract a `major.minor` patch string from a full Riot version (e.g. `"14.11.589.9418"` -> `"14.11"`).
#[must_use]
pub fn extract_patch(game_version: &str) -> Option<String> {
    let mut parts = game_version.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some(format!("{major}.{minor}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_riot_filenames() {
        let parsed = parse_match_id_from_path(Path::new("/replays/EUW1-7284910321.rofl")).unwrap();
        assert_eq!(parsed.platform_id, "EUW1");
        assert_eq!(parsed.game_id, 7284910321);
        assert_eq!(parsed.match_id, "EUW1_7284910321");
        assert_eq!(parsed.regional_routing.as_deref(), Some("europe"));

        let kr = parse_match_id_from_path(Path::new("kr_99887766.rofl")).unwrap();
        assert_eq!(kr.platform_id, "KR");
        assert_eq!(kr.regional_routing.as_deref(), Some("asia"));

        assert!(parse_match_id_from_path(Path::new("12.7_Control.rofl")).is_none());
    }

    #[test]
    fn extracts_patch_from_full_version() {
        assert_eq!(extract_patch("14.11.589.9418").as_deref(), Some("14.11"));
        assert_eq!(extract_patch("12.7.433.4138").as_deref(), Some("12.7"));
        assert_eq!(extract_patch("invalid"), None);
    }
}
