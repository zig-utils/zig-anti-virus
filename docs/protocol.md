# zavp/1 Wire Protocol Specification

`zavp/1` is the native multiplexed binary protocol spoken by `zavd` alongside the legacy `clamd` text protocol (`src/daemon/native_proto.zig`, `ts/zavp.ts`). All integer fields are **little-endian**.

## Frame Header (16 bytes)

| Offset | Size | Type | Field | Description |
|---|---:|---|---|---|
| 0 | 4 | `[4]u8` | `magic` | ASCII `"ZAV1"` (`0x3156415a` LE) |
| 4 | 1 | `u8` | `type` | Frame type code (see below) |
| 5 | 1 | `u8` | `flags` | Per-request scan flags (bit 0 = detect PUA) |
| 6 | 2 | `u16` | `reserved` | Must be 0 |
| 8 | 4 | `u32` | `req_id` | Client-chosen non-zero request identifier for multiplexing |
| 12 | 4 | `u32` | `len` | Payload length in bytes (maximum 32 MiB) |

## Frame Types

| Code | Name | Direction | Payload |
|---:|---|---|---|
| `0x01` | `HELLO` | client -> server | empty |
| `0x02` | `SCAN_FD` | client -> server | empty; followed by 1 byte + `SCM_RIGHTS` fd over `AF_UNIX` |
| `0x03` | `SCAN_PATH` | client -> server | UTF-8 filesystem path |
| `0x04` | `STREAM_BEGIN` | client -> server | empty (opens multiplexed stream for `req_id`) |
| `0x05` | `STREAM_DATA` | client -> server | chunk bytes for `req_id` |
| `0x06` | `STREAM_END` | client -> server | empty (finishes stream and triggers scan) |
| `0x07` | `CANCEL` | client -> server | empty (aborts stream `req_id`, frees buffer, replies with `status = 1`) |
| `0x08` | `STATS` | client -> server | empty |
| `0x09` | `RELOAD` | client -> server | optional UTF-8 `.zavdb` path (empty reloads configured path) |
| `0x80` | `REPLY` | server -> client | 48-byte reply body + `signature` + `container_path` |
| `0x81` | `HELLO_REPLY` | server -> client | 16-byte `HelloInfo` |
| `0x82` | `STATS_REPLY` | server -> client | UTF-8 JSON object |
| `0xff` | `ERROR_REPLY` | server -> client | UTF-8 error message |

## `HELLO_REPLY` Body (16 bytes)

| Offset | Size | Type | Field |
|---|---:|---|---|
| 0 | 4 | `u32` | `abi_version` (`1`) |
| 4 | 4 | `u32` | `engine_version` |
| 8 | 4 | `u32` | `db_version` |
| 12 | 4 | `u32` | `capabilities` (bit 0: multiplex, bit 1: fildes, bit 2: cancel, bit 3: reload) |

## `REPLY` Body (48 bytes + variable strings)

| Offset | Size | Type | Field |
|---|---:|---|---|
| 0 | 4 | `u32` | `verdict` (`0 = clean`, `1 = infected`, `2 = limited`, `3 = error`) |
| 4 | 4 | `i32` | `status` (`0 = ok`, `1 = cancelled`, `2 = invalid_frame`, `3 = io_error`, `4 = limit_exceeded`, `5 = internal_error`) |
| 8 | 4 | `u32` | `limit_event` (`0` = none, otherwise 1-based `limits.Event` code) |
| 12 | 4 | `u32` | `flags` |
| 16 | 8 | `u64` | `offset` |
| 24 | 8 | `u64` | `bytes_scanned` |
| 32 | 4 | `u32` | `signature_len` |
| 36 | 4 | `u32` | `container_path_len` |
| 40 | 8 | `u64` | `db_ver` |
| 48 | `signature_len` | `[]u8` | UTF-8 signature name |
| `48 + signature_len` | `container_path_len` | `[]u8` | UTF-8 container path |
