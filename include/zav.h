/*
 * zav C ABI.
 *
 * Every public struct begins with its byte size (`uint32_t size`) so new fields can be appended
 * without breaking older callers or newer callers linking an older library.
 *
 * Threading model:
 * - A `zav_engine` is thread-safe and reference-counted; share one across workers.
 * - A `zav_scratch` is single-threaded (one per OS thread or JS Worker). Result strings
 *   (`signature`, `container_path`) point into the scratch and remain valid until the next
 *   call on that scratch or `zav_scratch_free`.
 * - A `zav_queue` executes scans on a bounded background worker pool and signals readiness on
 *   `notify_fd` (eventfd on Linux, non-blocking pipe read end on macOS/BSD, -1 on Windows).
 *   No callbacks run on the scan hot path.
 */
#ifndef ZAV_H
#define ZAV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zav_engine zav_engine;
typedef struct zav_scratch zav_scratch;
typedef struct zav_stream zav_stream;
typedef struct zav_queue zav_queue;
typedef struct zav_watcher zav_watcher;

/* Return status codes for all C ABI calls that return int. */
typedef enum zav_status {
  ZAV_OK = 0,
  ZAV_INVALID_ARGUMENT = 1,
  ZAV_OUT_OF_MEMORY = 2,
  ZAV_IO_ERROR = 3,
  ZAV_DB_INVALID = 4,
  ZAV_DB_UNSIGNED = 5,
  ZAV_DB_BAD_SIGNATURE = 6,
  ZAV_QUEUE_FULL = 7,
  ZAV_UNSUPPORTED = 8,
  ZAV_INTERNAL_ERROR = 9
} zav_status;

/* Verdict values reported in zav_result and zav_completion. */
typedef enum zav_verdict {
  ZAV_VERDICT_CLEAN = 0,
  ZAV_VERDICT_INFECTED = 1,
  ZAV_VERDICT_LIMITED = 2,
  ZAV_VERDICT_ERROR = 3
} zav_verdict;

/* Flags for zav_open_opts.flags. */
enum zav_open_flags {
  ZAV_OPEN_DEFAULT = 0u,
  ZAV_OPEN_ALLOW_UNSIGNED = 1u << 0
};

/* Flags for zav_scan_* and zav_job.flags. */
enum zav_scan_flags {
  ZAV_SCAN_DEFAULT = 0u,
  ZAV_SCAN_DETECT_PUA = 1u << 0
};

/* Job input kind for zav_job.kind. */
typedef enum zav_job_kind {
  ZAV_JOB_BUFFER = 0,
  ZAV_JOB_FD = 1,
  ZAV_JOB_PATH = 2
} zav_job_kind;

/*
 * Engine open options. Set `size = sizeof(zav_open_opts)`.
 * Older callers passing a smaller `size` get defaults for trailing fields; newer callers passing
 * a larger `size` have unknown trailing fields ignored.
 */
typedef struct zav_open_opts {
  uint32_t size;
  uint32_t flags;
  uint64_t max_scan_size;
  uint64_t max_file_size;
  uint32_t max_recursion;
  uint32_t max_files;
  /* Contiguous array of `trusted_key_count` 32-byte Ed25519 public keys, or NULL. */
  const uint8_t *trusted_keys;
  uint32_t trusted_key_count;
  /* Non-zero enables PUA signatures (.ndu, .ldu, .hdu, .hsu, .mdu, .msu, .imu). Off by default. */
  uint32_t detect_pua;
} zav_open_opts;

/*
 * Synchronous scan result. Set `size = sizeof(zav_result)` before calling.
 * `signature` and `container_path` point into the scratch buffer and stay valid until the next
 * scan call on that scratch or `zav_scratch_free`.
 */
typedef struct zav_result {
  uint32_t size;
  uint32_t verdict;
  uint32_t limit_event;
  uint32_t flags;
  uint64_t offset;
  uint64_t bytes_scanned;
  const char *signature;
  size_t signature_len;
  const char *container_path;
  size_t container_path_len;
} zav_result;

/*
 * Asynchronous scan job submitted to `zav_submit`. Set `size = sizeof(zav_job)`.
 * For ZAV_JOB_BUFFER, the caller keeps `data[0..len)` alive until its completion is polled.
 * For ZAV_JOB_FD, the caller keeps `fd` open until completion (zav never closes it).
 * For ZAV_JOB_PATH, `path` is copied during `zav_submit`.
 */
typedef struct zav_job {
  uint32_t size;
  uint32_t kind;
  uint32_t flags;
  int32_t fd;
  uint64_t user_data;
  const uint8_t *data;
  size_t len;
  const char *path;
} zav_job;

#define ZAV_COMPLETION_NAME_MAX 256

/*
 * Asynchronous scan completion returned by `zav_poll`.
 * Set `size = sizeof(zav_completion)` (or zero-initialize the buffer to use the current layout).
 * Strings are stored inline and NUL-terminated so no free call is needed.
 */
typedef struct zav_completion {
  uint32_t size;
  uint32_t verdict;
  int32_t status;
  uint32_t limit_event;
  uint64_t user_data;
  uint64_t offset;
  uint64_t bytes_scanned;
  uint32_t signature_len;
  uint32_t container_path_len;
  char signature[ZAV_COMPLETION_NAME_MAX];
  char container_path[ZAV_COMPLETION_NAME_MAX];
} zav_completion;

/* ABI generation. Bumped only when an existing symbol changes meaning. */
uint32_t zav_abi_version(void);

/* Library version encoded as major * 10000 + minor * 100 + patch. */
uint32_t zav_version_v1(void);

/* Open a compiled `.zavdb` database. `opts` may be NULL for defaults. */
int zav_engine_open(const char *db_path, const zav_open_opts *opts, zav_engine **out);

/* Reference counting for shared engines. */
void zav_engine_retain(zav_engine *engine);
void zav_engine_release(zav_engine *engine);

/* Atomically swap the engine's database mapping. In-flight scans finish on the old database. */
int zav_engine_reload(zav_engine *engine, const char *db_path);

/* Allocate and free per-thread scan scratch bound to `engine`. */
int zav_scratch_new(zav_engine *engine, zav_scratch **out);
void zav_scratch_free(zav_scratch *scratch);

/* Synchronous scanning: buffer (zero-copy), open file descriptor, and filesystem path. */
int zav_scan_buffer(zav_scratch *scratch, const uint8_t *data, size_t len, uint32_t flags, zav_result *out);
int zav_scan_fd(zav_scratch *scratch, int fd, uint32_t flags, zav_result *out);
int zav_scan_path(zav_scratch *scratch, const char *path, uint32_t flags, zav_result *out);

/*
 * Scan a buffer and collect up to `cap` matching signatures into `out[0..*out_count)`.
 * Each `out[i].size` should be set to `sizeof(zav_result)` (or `out[0].size` used as stride).
 * All result strings remain valid until the next call on `scratch`.
 */
int zav_scan_all(
    zav_scratch *scratch,
    const uint8_t *data,
    size_t len,
    uint32_t flags,
    zav_result *out,
    uint32_t cap,
    uint32_t *out_count);

/* Incremental streaming scan bound to `scratch` (one active stream per scratch at a time). */
int zav_stream_begin(zav_scratch *scratch, uint32_t flags, zav_stream **out);
int zav_stream_write(zav_stream *stream, const uint8_t *data, size_t len);
int zav_stream_end(zav_stream *stream, zav_result *out);
void zav_stream_abort(zav_stream *stream);

/*
 * Real-time filesystem watcher options (macOS FSEvents). Set `size = sizeof(zav_watch_opts)`.
 * Changed files are queued onto the target `zav_queue` and reported through `zav_poll` with the
 * watched file path in `zav_completion.container_path`.
 */
typedef struct zav_watch_opts {
  uint32_t size;
  uint32_t scan_flags;
  uint32_t latency_ms;
  uint32_t debounce_ms;
  const char *const *paths;
  uint32_t path_count;
  uint32_t exclude_count;
  const char *const *excludes;
} zav_watch_opts;

/*
 * Asynchronous completion queue backed by a worker pool.
 * `threads == 0` picks the default hardware worker count.
 * On POSIX, `*notify_fd` receives a non-blocking fd that becomes readable when completions are
 * ready (eventfd on Linux, pipe read end on macOS/BSD). On Windows `*notify_fd` is set to -1.
 */
int zav_queue_new(zav_engine *engine, uint32_t threads, zav_queue **out, int *notify_fd);
int zav_submit(zav_queue *queue, const zav_job *jobs, uint32_t n);
uint32_t zav_poll(zav_queue *queue, zav_completion *out, uint32_t cap);
void zav_queue_free(zav_queue *queue);

/* Real-time filesystem watching (macOS FSEvents). Returns ZAV_UNSUPPORTED on other platforms. */
int zav_watch_start(zav_queue *queue, const zav_watch_opts *opts, zav_watcher **out);
void zav_watch_stop(zav_watcher *watcher);

#ifdef __cplusplus
}
#endif

#endif /* ZAV_H */
