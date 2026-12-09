# Contributing to roflkit

Thank you for your interest in contributing to `roflkit`!

## Guidelines

1. **Keep it client-independent & legal**: `roflkit` parses `.rofl` containers offline without touching Riot Games executables, memory, or Vanguard. PRs that depend on binary dumps, anti-cheat bypasses, or reverse-engineered per-patch game client stubs will not be accepted.
2. **No panics on untrusted input**: Replay files can be truncated, corrupted, or from transitional patches (such as 14.9–14.10). Return structured `RoflError` variants rather than panicking (`unwrap()`/`expect()` on file data).
3. **Never commit real `.rofl` replays**: Real replay files are 15–30 MiB and contain player identifiers. Use `build_synthetic_rofl1` / `build_synthetic_rofl2` for automated tests.

## Local Checks

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features
cargo doc --no-deps
```

## Licensing

By contributing, you agree that your contributions will be dual-licensed under `MIT OR Apache-2.0`.
