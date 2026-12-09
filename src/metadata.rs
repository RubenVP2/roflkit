//! Typed and raw metadata models extracted from ROFL1 and ROFL2 JSON blocks.

use crate::error::{Result, RoflError};
use crate::format::extract_patch;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Team side in League of Legends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Team {
    /// Blue side (`TEAM == 100`).
    Blue,
    /// Red side (`TEAM == 200`).
    Red,
    /// Arena or custom team ID outside 100/200.
    Other(u32),
}

impl Team {
    /// Construct a `Team` from its numeric Riot team ID.
    #[must_use]
    pub fn from_id(id: u32) -> Self {
        match id {
            100 => Self::Blue,
            200 => Self::Red,
            other => Self::Other(other),
        }
    }

    /// Return the numeric Riot team ID.
    #[must_use]
    pub fn id(self) -> u32 {
        match self {
            Self::Blue => 100,
            Self::Red => 200,
            Self::Other(id) => id,
        }
    }
}

impl fmt::Display for Team {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blue => f.write_str("Blue"),
            Self::Red => f.write_str("Red"),
            Self::Other(id) => write!(f, "Team({id})"),
        }
    }
}

/// Normalized end-of-game statistics for a single participant inside `statsJson`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlayerStats {
    /// Riot ID game name or legacy summoner name.
    pub name: String,
    /// Riot ID tag line (empty on pre-Riot-ID replays).
    pub tag_line: String,
    /// Champion internal name (`SKIN` / `CHAMPION_NAME`).
    pub champion: String,
    /// Team side (Blue / Red / Other).
    pub team: Team,
    /// Assigned or inferred lane (`TOP`, `JUNGLE`, `MIDDLE`, `BOTTOM`, `UTILITY`, or empty).
    pub position: String,
    /// Whether this player won the match.
    pub win: bool,
    /// Ending champion level.
    pub level: u32,
    /// Champion kills.
    pub kills: u32,
    /// Deaths.
    pub deaths: u32,
    /// Assists.
    pub assists: u32,
    /// Double kills scored.
    pub double_kills: u32,
    /// Triple kills scored.
    pub triple_kills: u32,
    /// Quadra kills scored.
    pub quadra_kills: u32,
    /// Penta kills scored.
    pub penta_kills: u32,
    /// Total creep score (lane minions + neutral monsters).
    pub creep_score: u32,
    /// Total gold earned.
    pub gold_earned: u32,
    /// Total damage dealt to champions.
    pub damage_to_champions: u32,
    /// Total damage taken.
    pub damage_taken: u32,
    /// Vision score.
    pub vision_score: u32,
    /// Wards placed.
    pub wards_placed: u32,
    /// Wards killed.
    pub wards_killed: u32,
    /// Turrets destroyed.
    pub turrets_killed: u32,
    /// Ending item IDs across slots 0..=6 (trinket at slot 6).
    pub items: [u32; 7],
    /// Raw JSON object from `statsJson` preserving all patch-specific fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

impl PlayerStats {
    /// Formatted Riot ID (`Name#TAG` if tag is present, otherwise `Name`).
    #[must_use]
    pub fn riot_id(&self) -> String {
        if self.tag_line.is_empty() {
            self.name.clone()
        } else {
            format!("{}#{}", self.name, self.tag_line)
        }
    }

    /// Formatted `K/D/A` string.
    #[must_use]
    pub fn kda_string(&self) -> String {
        format!("{}/{}/{}", self.kills, self.deaths, self.assists)
    }

    /// Classic KDA ratio `(kills + assists) / max(1, deaths)`.
    #[must_use]
    pub fn kda_ratio(&self) -> f64 {
        f64::from(self.kills + self.assists) / f64::from(self.deaths.max(1))
    }

    /// Heuristic carry score combining kills, multikills, assists, damage, and win bonus.
    #[must_use]
    pub fn carry_score(&self) -> f64 {
        let base = f64::from(self.kills) * 3.0 + f64::from(self.assists) * 1.1
            - f64::from(self.deaths) * 1.5;
        let multi = f64::from(self.penta_kills) * 18.0
            + f64::from(self.quadra_kills) * 10.0
            + f64::from(self.triple_kills) * 4.5
            + f64::from(self.double_kills) * 1.5;
        let dmg = f64::from(self.damage_to_champions) / 5000.0;
        let win_bonus = if self.win { 2.5 } else { 0.0 };
        base + multi + dmg + win_bonus
    }
}

/// Normalized match-level metadata extracted from a `.rofl` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayMetadata {
    /// Full Riot game version string (e.g., `14.11.589.9418`).
    pub game_version: String,
    /// Short `major.minor` patch string (e.g., `14.11`), if parseable.
    pub patch: Option<String>,
    /// Match duration in milliseconds.
    pub game_length_ms: u64,
    /// Last recorded gameplay chunk ID, if present in metadata.
    pub last_game_chunk_id: Option<u32>,
    /// Last recorded keyframe ID, if present in metadata.
    pub last_key_frame_id: Option<u32>,
    /// Winning team inferred from player results, if available.
    pub winning_team: Option<Team>,
    /// Normalized end-of-game participant statistics.
    pub players: Vec<PlayerStats>,
    /// Complete raw top-level metadata JSON object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

impl ReplayMetadata {
    /// Match duration in floating-point seconds.
    #[must_use]
    pub fn game_length_secs(&self) -> f64 {
        self.game_length_ms as f64 / 1000.0
    }

    /// Formatted `MM:SS` match duration.
    #[must_use]
    pub fn formatted_duration(&self) -> String {
        let total_secs = self.game_length_ms / 1000;
        format!("{:02}:{:02}", total_secs / 60, total_secs % 60)
    }

    /// Total kills for a given team.
    #[must_use]
    pub fn team_kills(&self, team: Team) -> u32 {
        self.players
            .iter()
            .filter(|p| p.team == team)
            .map(|p| p.kills)
            .sum()
    }

    /// Return the highest-scoring carry candidate across all participants.
    #[must_use]
    pub fn best_carry(&self) -> Option<&PlayerStats> {
        self.players.iter().max_by(|a, b| {
            a.carry_score()
                .partial_cmp(&b.carry_score())
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    }

    /// Parse raw metadata JSON bytes (from ROFL1 header section or ROFL2 footer).
    pub fn from_json_bytes(bytes: &[u8], fallback_version: Option<&str>) -> Result<Self> {
        let root: Value =
            serde_json::from_slice(bytes).map_err(|e| RoflError::InvalidMetadata(e.to_string()))?;
        Self::from_json_value(root, fallback_version)
    }

    /// Parse a top-level metadata `serde_json::Value`.
    pub fn from_json_value(root: Value, fallback_version: Option<&str>) -> Result<Self> {
        let obj = root.as_object().ok_or_else(|| {
            RoflError::InvalidMetadata("top-level metadata must be a JSON object".into())
        })?;

        let game_version = obj
            .get("gameVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(fallback_version.map(str::trim).filter(|s| !s.is_empty()))
            .unwrap_or_default()
            .to_owned();

        let patch = extract_patch(&game_version);
        let game_length_ms = get_u64(obj.get("gameLength")).unwrap_or(0);
        let last_game_chunk_id = get_u32(obj.get("lastGameChunkId"));
        let last_key_frame_id = get_u32(obj.get("lastKeyFrameId"));

        let players = parse_players(obj.get("statsJson"))?;
        let winning_team = players.iter().find(|p| p.win).map(|p| p.team);

        Ok(Self {
            game_version,
            patch,
            game_length_ms,
            last_game_chunk_id,
            last_key_frame_id,
            winning_team,
            players,
            raw: Some(root),
        })
    }

    /// Return a copy with raw JSON blobs stripped for compact serialization.
    #[must_use]
    pub fn without_raw(&self) -> Self {
        let mut cloned = self.clone();
        cloned.raw = None;
        for p in &mut cloned.players {
            p.raw = None;
        }
        cloned
    }
}

fn parse_players(stats_field: Option<&Value>) -> Result<Vec<PlayerStats>> {
    let Some(val) = stats_field else {
        return Ok(Vec::new());
    };

    let array: Vec<Value> = match val {
        Value::String(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .map_err(|e| RoflError::InvalidMetadata(format!("invalid statsJson string: {e}")))?,
        Value::Array(arr) => arr.clone(),
        _ => return Ok(Vec::new()),
    };

    let mut players = Vec::with_capacity(array.len());
    for entry in array {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let name = first_non_empty_str(obj, &["RIOT_ID_GAME_NAME", "NAME"]).unwrap_or_default();
        let tag_line = first_non_empty_str(obj, &["RIOT_ID_TAG_LINE"]).unwrap_or_default();
        let champion = first_non_empty_str(obj, &["SKIN", "CHAMPION_NAME"])
            .unwrap_or_else(|| "Unknown".into());
        let position = first_non_empty_str(
            obj,
            &["INDIVIDUAL_POSITION", "TEAM_POSITION", "PLAYER_POSITION"],
        )
        .unwrap_or_default();

        let team_id = get_u32(obj.get("TEAM")).unwrap_or(100);
        let win = is_win(obj.get("WIN"));
        let minions = get_u32(obj.get("MINIONS_KILLED")).unwrap_or(0);
        let neutral = get_u32(obj.get("NEUTRAL_MINIONS_KILLED")).unwrap_or(0);

        let items = [
            get_u32(obj.get("ITEM0")).unwrap_or(0),
            get_u32(obj.get("ITEM1")).unwrap_or(0),
            get_u32(obj.get("ITEM2")).unwrap_or(0),
            get_u32(obj.get("ITEM3")).unwrap_or(0),
            get_u32(obj.get("ITEM4")).unwrap_or(0),
            get_u32(obj.get("ITEM5")).unwrap_or(0),
            get_u32(obj.get("ITEM6")).unwrap_or(0),
        ];

        players.push(PlayerStats {
            name: if name.is_empty() {
                champion.clone()
            } else {
                name
            },
            tag_line,
            champion,
            team: Team::from_id(team_id),
            position,
            win,
            level: get_u32(obj.get("LEVEL")).unwrap_or(0),
            kills: get_u32(obj.get("CHAMPIONS_KILLED")).unwrap_or(0),
            deaths: get_u32(obj.get("NUM_DEATHS")).unwrap_or(0),
            assists: get_u32(obj.get("ASSISTS")).unwrap_or(0),
            double_kills: get_u32(obj.get("DOUBLE_KILLS")).unwrap_or(0),
            triple_kills: get_u32(obj.get("TRIPLE_KILLS")).unwrap_or(0),
            quadra_kills: get_u32(obj.get("QUADRA_KILLS")).unwrap_or(0),
            penta_kills: get_u32(obj.get("PENTA_KILLS")).unwrap_or(0),
            creep_score: minions.saturating_add(neutral),
            gold_earned: get_u32(obj.get("GOLD_EARNED")).unwrap_or(0),
            damage_to_champions: get_u32(obj.get("TOTAL_DAMAGE_DEALT_TO_CHAMPIONS")).unwrap_or(0),
            damage_taken: get_u32(obj.get("TOTAL_DAMAGE_TAKEN")).unwrap_or(0),
            vision_score: get_u32(obj.get("VISION_SCORE")).unwrap_or(0),
            wards_placed: get_u32(obj.get("WARD_PLACED")).unwrap_or(0),
            wards_killed: get_u32(obj.get("WARD_KILLED")).unwrap_or(0),
            turrets_killed: get_u32(obj.get("TURRETS_KILLED")).unwrap_or(0),
            items,
            raw: Some(entry),
        });
    }

    Ok(players)
}

fn first_non_empty_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed != "Invalid" {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn get_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
        Value::String(s) => {
            let trimmed = s.trim();
            trimmed
                .parse::<u64>()
                .ok()
                .or_else(|| trimmed.parse::<f64>().ok().map(|f| f.max(0.0) as u64))
        }
        Value::Bool(b) => Some(u64::from(*b)),
        _ => None,
    }
}

fn get_u32(val: Option<&Value>) -> Option<u32> {
    get_u64(val).map(|v| u32::try_from(v).unwrap_or(u32::MAX))
}

fn is_win(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "win" | "true" | "1")
        }
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}
