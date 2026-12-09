# Changelog

All notable changes to `roflkit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

### Added
- Unified Rust library (`roflkit`) supporting both classic **ROFL1** (`RIOT\x00\x00`, pre-14.9) and modern **ROFL2** (`RIOT\x02\x00`, 14.11+) replay containers without requiring a Riot client.
- Fast metadata-only reader (`Replay::open_metadata`) and full container reader (`Replay::open_full`).
- ROFL1 Blowfish-ECB key derivation & segment decryption + Gzip decompression.
- ROFL2 dynamic header parsing + Zstandard (`zstd`) chunk decompression.
- Framed packet block parser (`BlockParser`, `PacketBlock`, `PacketSummary`) across decompressed chunks.
- Deep integrity verifier (`Replay::verify`).
- Synthetic builders (`build_synthetic_rofl1`, `build_synthetic_rofl2`) for offline testing.
- Feature-gated CLI (`roflkit`): `inspect`, `meta`, `chunks`, `packets`, `extract`, `verify`, and `scan` with `--json` output.
