//! Minimal example demonstrating how to inspect a `.rofl` file using `roflkit`.
//!
//! Run with:
//! ```bash
//! cargo run --example inspect_replay -- path/to/EUW1-1234567890.rofl
//! ```

use roflkit::Replay;
use std::env;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: inspect_replay <path-to-replay.rofl>")?;

    let replay = Replay::open_metadata(&path)?;
    let meta = replay.metadata();

    println!(
        "Format: {} | Patch: {} | Duration: {} | Players: {}",
        replay.format,
        meta.game_version,
        meta.formatted_duration(),
        meta.players.len()
    );

    for p in &meta.players {
        println!(
            "  [{:>4}] {:<12} {:<20} {:>8}  dmg={:<6}  {}",
            p.team.to_string(),
            p.champion,
            p.riot_id(),
            p.kda_string(),
            p.damage_to_champions,
            if p.win { "WIN" } else { "LOSS" }
        );
    }

    if let Some(carry) = meta.best_carry() {
        println!(
            "\nTop carry: {} ({}) — {}",
            carry.champion,
            carry.riot_id(),
            carry.kda_string()
        );
    }
    Ok(())
}
