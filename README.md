# roflkit

[![CI](https://github.com/RubenVP2/roflkit/actions/workflows/ci.yml/badge.svg)](https://github.com/RubenVP2/roflkit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)

Open-source **Rust library and CLI** to inspect, verify, decrypt, decompress, and extract League of Legends `.rofl` (**ROFL1** & **ROFL2**) replay containers **without a Riot client** — works on Linux, macOS, and Windows.

---

## Why `roflkit`?

Existing `.rofl` tools in the Rust ecosystem are either abandoned pre-ROFL2 (before patch 14.9), archived prototypes tied to Windows game-binary dumps, or embedded inside desktop apps. `roflkit` provides a clean, zero-unsafe, panic-free, dual-licensed Rust crate and standalone CLI that reads **both** container generations out of the box:

| Capability | ROFL1 (`RIOT\x00\x00`, pre-14.9) | ROFL2 (`RIOT\x02\x00`, 14.11+) |
| :--- | :---: | :---: |
| Fast metadata & scoreboard read (skips payload) | Yes | Yes |
| Normalized 10-player / Arena stats + raw JSON | Yes | Yes |
| Container & chunk directory inspection | Yes | Yes |
| Segment decryption / decompression | Blowfish-ECB + Gzip | Zstandard (`zstd`) |
| Framed packet block parsing (`timestamp`, `packet_id`, `param`, `payload`) | Yes | Yes |
| Deep integrity verification (`verify --deep`) | Yes | Yes |
| Synthetic `.rofl` builders for testing | Yes | Yes |

> **Honest Technical Boundary — Why `.rofl` Cannot Be Rendered to 3D Video Without Riot's Client**
>
> A `.rofl` file is **not** a video and contains no pixels or textures. It stores a sequence of proprietary game-engine network packets whose opcodes and inner binary layouts are obfuscated per patch inside `League of Legends.exe`.
>
> `roflkit` unpacks everything that is cleanly and legally readable from the container without a Riot installation (headers, full match metadata, scoreboard, decrypted/decompressed chunks & keyframes, and framed packet headers/payloads), without binary patching or dumping proprietary game executables. Rendering 3D gameplay video from a `.rofl` still requires the matching League of Legends game client.

---

## Installation

### From source (Rust 1.80+)

```bash
cargo install --git https://github.com/RubenVP2/roflkit
```

### As a Rust library (no CLI dependencies)

```toml
[dependencies]
roflkit = { git = "https://github.com/RubenVP2/roflkit", default-features = false }
```

---

## CLI Quickstart

```bash
# 1. Inspect scoreboard & match metadata (instant, skips 20+ MiB payload)
roflkit inspect EUW1-7284910321.rofl

# 2. Dump normalized or untouched raw Riot JSON metadata (great with jq)
roflkit meta EUW1-7284910321.rofl
roflkit meta EUW1-7284910321.rofl --raw

# 3. Inspect container chunks & keyframes (optionally decompressing every segment)
roflkit chunks EUW1-7284910321.rofl --decompress

# 4. Inspect framed packet blocks or packet-ID frequency distribution
roflkit packets EUW1-7284910321.rofl --summary --limit 20
roflkit packets EUW1-7284910321.rofl --packet-id 0x00a1 --limit 25

# 5. Extract metadata + decrypted/decompressed chunk binaries to disk
roflkit extract EUW1-7284910321.rofl --out ./unpacked

# 6. Verify container integrity (structural or full deep decryption + framing check)
roflkit verify EUW1-7284910321.rofl --deep

# 7. Batch-scan a folder of replays
roflkit scan ~/Documents/League\ of\ Legends/Replays/
```

Every inspection command supports `--json` for scripting and pipelines (e.g. integrating with Python/Node tools or video highlight workflows).

---

## Library Usage

```rust
use roflkit::{Replay, Result};

fn main() -> Result<()> {
    // Fast path: reads only the header and JSON metadata (a few KiB)
    let replay = Replay::open_metadata("EUW1-7284910321.rofl")?;
    let meta = replay.metadata();

    println!(
        "{} | patch {} | duration {} | {} players",
        replay.format,
        meta.game_version,
        meta.formatted_duration(),
        meta.players.len()
    );

    if let Some(carry) = meta.best_carry() {
        println!(
            "Top carry: {} ({}) — {} KDA",
            carry.champion,
            carry.riot_id(),
            carry.kda_string()
        );
    }

    // Full path: decrypt/decompress chunks and inspect framed packet blocks
    let full = Replay::open_full("EUW1-7284910321.rofl")?;
    let summary = full.summarize_packets()?;
    println!(
        "Parsed {} packet blocks across {} distinct packet IDs",
        summary.total_blocks,
        summary.packet_id_counts.len()
    );

    Ok(())
}
```

See [`examples/inspect_replay.rs`](examples/inspect_replay.rs) and [`docs/ROFL_FORMAT.md`](docs/ROFL_FORMAT.md) for the complete container specification.

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

---

## Disclaimer

`roflkit` is not endorsed by Riot Games and does not reflect the views or opinions of Riot Games or anyone officially involved in producing or managing Riot Games properties. Riot Games and League of Legends are trademarks or registered trademarks of Riot Games, Inc.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
