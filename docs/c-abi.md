# C ABI and TypeScript (`@zig-utils/anti-virus`) Reference

`zav` exports a versioned C ABI (`include/zav.h`) built as a shared and static library (`zig build lib -Doptimize=fast`) plus a TypeScript binding (`@zig-utils/anti-virus`, `ts/index.ts`) over `bun:ffi` with zero-copy buffer scanning and an async background worker queue.

## Building the C library

```sh
zig build lib -Doptimize=fast
# Produces zig-out/lib/libzav.{so,dylib} (or zav.dll on Windows) and include/zav.h
```

## C ABI overview (`include/zav.h`)

Every option/result struct starts with `uint32_t size = sizeof(...)` for forward and backward ABI compatibility.

### Threading and lifetimes
- **`zav_engine`**: immutable, reference-counted, thread-safe. Open once and share across all threads.
- **`zav_scratch`**: single-threaded reusable scan arena (one per OS thread). Result string pointers (`signature`, `container_path`) borrow from the scratch until the next scan on that scratch or `zav_scratch_free`.
- **`zav_stream`**: incremental chunked stream scanner (`zav_stream_begin` / `zav_stream_feed` / `zav_stream_finish`) with bounded memory and automatic spill.
- **`zav_queue`**: bounded multi-worker async scan queue (`zav_queue_open` / `zav_queue_submit` / `zav_queue_poll`) exposing a readiness `notify_fd` (`eventfd` on Linux, pipe on macOS/BSD) with zero callbacks on the scan hot path.

### Minimal C example

```c
#include "zav.h"
#include <stdio.h>

int main(void) {
  zav_open_opts opts = { .size = sizeof(opts), .flags = ZAV_OPEN_ALLOW_UNSIGNED };
  zav_engine *eng = NULL;
  if (zav_open("main.zavdb", &opts, &eng) != ZAV_OK) return 1;

  zav_scratch *scratch = NULL;
  zav_scratch_new(eng, &scratch);

  const char *payload = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
  zav_result res = { .size = sizeof(res) };
  zav_scan_buffer(eng, scratch, (const uint8_t *)payload, 68, ZAV_SCAN_DEFAULT, &res);
  printf("verdict=%d sig=%s\n", res.verdict, res.signature ? res.signature : "clean");

  zav_scratch_free(scratch);
  zav_close(eng);
  return 0;
}
```

## TypeScript package (`@zig-utils/anti-virus`)

`ts/index.ts` loads the prebuilt shared library for the current platform (`prebuilt/<os>-<arch>/`) via `bun:ffi` and exposes both synchronous scanning and `zav_queue`-backed async scanning, plus the multiplexed `zavp/1` client (`ts/zavp.ts`).

```ts
import { ZavEngine } from "@zig-utils/anti-virus";

const engine = ZavEngine.open("main.zavdb", { allowUnsigned: true });
const verdict = engine.scanBuffer(new TextEncoder().encode("hello"));
console.log(verdict); // { verdict: "clean", ... }
engine.close();
```

Run the binding test suite:

```sh
zig build lib -Doptimize=fast
bun test ts
```
