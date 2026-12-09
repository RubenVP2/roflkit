# ROFL1 & ROFL2 Binary Container Format Specification

This document summarizes the on-disk container layouts supported by `roflkit`. All integer and floating-point fields are **little-endian**. Strings are UTF-8 and **not** null-terminated.

---

## 1. Classic ROFL1 (`RIOT\x00\x00`, pre-patch 14.9)

### Overall Layout

| Offset | Size | Section |
| --- | --- | --- |
| `0` | `288` | Binary header (magic + signature + length table) |
| `metadata_offset` (`288`) | `metadata_length` | UTF-8 JSON metadata (`gameLength`, `gameVersion`, `statsJson`, ...) |
| `payload_header_offset` | `payload_header_length` | Binary payload header (match ID, counts, Base64 encryption key) |
| `payload_offset` | `17 * (chunks + keyframes)` | Segment directory table |
| `payload_offset + 17 * N` | until EOF | Encrypted + Gzip-compressed segment payloads |

### Binary Header (`288` bytes)

| Offset | Size | Type | Description |
| --- | --- | --- | --- |
| `0` | `6` | `[u8; 6]` | Magic: `RIOT\x00\x00` |
| `6` | `256` | `[u8; 256]` | Cryptographic signature |
| `262` | `2` | `u16` | Header length (`288`) |
| `264` | `4` | `u32` | Total file length |
| `268` | `4` | `u32` | Metadata offset from start of file |
| `272` | `4` | `u32` | Metadata length |
| `276` | `4` | `u32` | Payload header offset from start of file |
| `280` | `4` | `u32` | Payload header length |
| `284` | `4` | `u32` | Payload offset from start of file |

### Payload Header

| Offset | Size | Type | Description |
| --- | --- | --- | --- |
| `0` | `8` | `u64` | `game_id` |
| `8` | `4` | `u32` | `game_length_ms` |
| `12` | `4` | `u32` | `keyframe_count` |
| `16` | `4` | `u32` | `chunk_count` |
| `20` | `4` | `u32` | `end_startup_chunk_id` |
| `24` | `4` | `u32` | `start_game_chunk_id` |
| `28` | `4` | `u32` | `keyframe_interval` |
| `32` | `2` | `u16` | `encryption_key_length` (`K`) |
| `34` | `K` | UTF-8 | Base64-encoded encrypted segment key |

### Segment Directory Entry (`17` bytes)

| Offset | Size | Type | Description |
| --- | --- | --- | --- |
| `0` | `4` | `u32` | Segment ID |
| `4` | `1` | `u8` | Kind: `1` = Chunk, `2` = Keyframe |
| `5` | `4` | `u32` | Encrypted segment length |
| `9` | `4` | `u32` | Associated next chunk ID (keyframes only; `0` for chunks) |
| `13` | `4` | `u32` | Offset relative to the end of the segment directory table |

### Segment Decryption & Decompression

1. Base64-decode `encryption_key`.
2. Decrypt with **Blowfish-ECB (big-endian)** using `game_id.to_string().as_bytes()` as the key, then strip PKCS#5/7 padding → `segment_key`.
3. Decrypt the segment bytes with **Blowfish-ECB (big-endian)** using `segment_key`, then strip PKCS#5/7 padding.
4. Decompress the resulting **Gzip** stream.

---

## 2. Modern ROFL2 (`RIOT\x02\x00`, patch 14.11+)

Patches 14.9–14.10 shipped transitional ROFL2 files without trailing JSON metadata; from patch 14.11 onward Riot restored the trailing metadata block.

### Overall Layout

| Offset | Size | Section |
| --- | --- | --- |
| `0` | `6` | Magic: `RIOT\x02\x00` |
| `6` | `8` | Header flags / version metadata |
| `14` | `1` | `version_len: u8` |
| `15` | `version_len` | UTF-8 game version string (e.g. `14.11.589.9418`) |
| `15 + version_len` | variable | Contiguous stream of ROFL2 chunk entries |
| `eof - 4 - metadata_len - 256` | `256` | Cryptographic signature |
| `eof - 4 - metadata_len` | `metadata_len` | UTF-8 JSON metadata footer |
| `eof - 4` | `4` | `metadata_len: u32` (little-endian) |

### ROFL2 Chunk Entry (`17` bytes header + payload)

| Offset | Size | Type | Description |
| --- | --- | --- | --- |
| `0` | `4` | `u32` | Chunk / keyframe ID |
| `4` | `1` | `u8` | Kind: `1` = Chunk, `2` = Keyframe |
| `5` | `4` | `u32` | Associated ID |
| `9` | `4` | `u32` | Uncompressed payload length |
| `13` | `4` | `u32` | Compressed payload length (`0` if stored uncompressed) |
| `17` | `compressed_len` or `uncompressed_len` | bytes | Zstandard (`zstd`) compressed payload (if `compressed_len > 0`) or raw bytes |

---

## 3. Decompressed Chunk Packet Framing (ROFL1 & ROFL2)

Decompressed `Chunk` payloads contain a contiguous sequence of variable-header packet blocks:

1. Read `marker: u8`:
   - Bit `0x80`: if set, read `delta_ms: u8` and add `delta_ms * 0.001` to accumulated `timestamp_s`; if clear, read absolute `timestamp_s: f32`.
   - Bit `0x10`: if set, read `length: u8`; if clear, read `length: u32`.
   - Bit `0x40`: if set, reuse previous `packet_id`; if clear, read `packet_id: u16`.
   - Bit `0x20`: if set, read `delta: u8` and add to previous `param`; if clear, read `param: u32`.
2. Read `length` bytes of raw packet payload.
