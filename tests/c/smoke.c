/* Links the static library through the public C99 header and exercises the full C ABI. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

#include "zav.h"

/* Simulated older (smaller) caller structs. */
typedef struct small_open_opts {
  uint32_t size;
  uint32_t flags;
} small_open_opts;

typedef struct small_result {
  uint32_t size;
  uint32_t verdict;
  uint64_t canary;
} small_result;

/* Simulated future (larger) caller structs. */
typedef struct future_open_opts {
  zav_open_opts base;
  uint64_t future_field[4];
} future_open_opts;

typedef struct future_result {
  zav_result base;
  uint64_t future_field[4];
} future_result;

static int fail(const char *msg, int code) {
  fprintf(stderr, "c-smoke failed: %s (code %d)\n", msg, code);
  return code;
}

int main(int argc, char **argv) {
  if (zav_abi_version() != 1) return fail("abi version", 1);
  (void)zav_version_v1();

  if (argc < 3) {
    /* Minimal smoke mode when invoked without database arguments. */
    zav_engine *eng = NULL;
    if (zav_engine_open(NULL, NULL, &eng) != ZAV_INVALID_ARGUMENT) return fail("null path", 2);
    return 0;
  }

  const char *db_path = argv[1];
  const char *eicar_path = argv[2];
  static const char eicar[] =
      "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
  static const char clean[] = "clean payload bytes that match no signatures";
  static const char pua[] = "PUA hash sample!";
  static const char multi[] = "prefix alphabetabetagamma suffix";

  /* 1. Standard open_opts (allow unsigned, detect_pua = 0). */
  zav_open_opts opts;
  memset(&opts, 0, sizeof opts);
  opts.size = (uint32_t)sizeof opts;
  opts.flags = ZAV_OPEN_ALLOW_UNSIGNED;

  zav_engine *eng = NULL;
  if (zav_engine_open(db_path, &opts, &eng) != ZAV_OK || eng == NULL) {
    return fail("engine open", 10);
  }
  zav_engine_retain(eng);
  zav_engine_release(eng);

  zav_scratch *sc = NULL;
  if (zav_scratch_new(eng, &sc) != ZAV_OK || sc == NULL) {
    zav_engine_release(eng);
    return fail("scratch new", 11);
  }

  /* 2. Buffer scan: EICAR and clean. */
  zav_result res;
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_scan_buffer(sc, (const uint8_t *)eicar, sizeof(eicar) - 1, ZAV_SCAN_DEFAULT, &res) != ZAV_OK) {
    return fail("scan eicar", 12);
  }
  if (res.verdict != ZAV_VERDICT_INFECTED || res.signature == NULL ||
      strcmp(res.signature, "Eicar-Test-Signature") != 0) {
    return fail("eicar verdict", 13);
  }

  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_scan_buffer(sc, (const uint8_t *)clean, sizeof(clean) - 1, ZAV_SCAN_DEFAULT, &res) != ZAV_OK) {
    return fail("scan clean", 14);
  }
  if (res.verdict != ZAV_VERDICT_CLEAN || res.signature != NULL) {
    return fail("clean verdict", 15);
  }

  /* 3. PUA is off by default, enabled by flag or open_opts.detect_pua. */
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_scan_buffer(sc, (const uint8_t *)pua, sizeof(pua) - 1, ZAV_SCAN_DEFAULT, &res) != ZAV_OK ||
      res.verdict != ZAV_VERDICT_CLEAN) {
    return fail("pua default off", 16);
  }
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_scan_buffer(sc, (const uint8_t *)pua, sizeof(pua) - 1, ZAV_SCAN_DETECT_PUA, &res) != ZAV_OK ||
      res.verdict != ZAV_VERDICT_INFECTED) {
    return fail("pua flag on", 17);
  }

  /* 4. Smaller (older) struct compatibility: canary bytes after size+verdict must stay intact. */
  small_open_opts old_opts;
  old_opts.size = (uint32_t)sizeof old_opts;
  old_opts.flags = ZAV_OPEN_ALLOW_UNSIGNED;
  zav_engine *old_eng = NULL;
  if (zav_engine_open(db_path, (const zav_open_opts *)&old_opts, &old_eng) != ZAV_OK || old_eng == NULL) {
    return fail("smaller open_opts", 18);
  }
  zav_engine_release(old_eng);

  small_result old_res;
  old_res.size = (uint32_t)(sizeof(uint32_t) * 2);
  old_res.verdict = 0;
  old_res.canary = 0xdeadbeefcafebabeULL;
  if (zav_scan_buffer(sc, (const uint8_t *)eicar, sizeof(eicar) - 1, 0, (zav_result *)&old_res) != ZAV_OK) {
    return fail("smaller result scan", 19);
  }
  if (old_res.verdict != ZAV_VERDICT_INFECTED || old_res.canary != 0xdeadbeefcafebabeULL) {
    return fail("smaller result canary", 20);
  }

  /* 5. Larger (future) struct compatibility. */
  future_open_opts fut_opts;
  memset(&fut_opts, 0, sizeof fut_opts);
  fut_opts.base.size = (uint32_t)sizeof fut_opts;
  fut_opts.base.flags = ZAV_OPEN_ALLOW_UNSIGNED;
  fut_opts.base.detect_pua = 1;
  fut_opts.future_field[0] = 42;
  zav_engine *fut_eng = NULL;
  if (zav_engine_open(db_path, &fut_opts.base, &fut_eng) != ZAV_OK || fut_eng == NULL) {
    return fail("future open_opts", 21);
  }
  zav_scratch *fut_sc = NULL;
  if (zav_scratch_new(fut_eng, &fut_sc) != ZAV_OK) return fail("future scratch", 22);

  future_result fut_res;
  memset(&fut_res, 0, sizeof fut_res);
  fut_res.base.size = (uint32_t)sizeof fut_res;
  fut_res.future_field[0] = 0x1122334455667788ULL;
  if (zav_scan_buffer(fut_sc, (const uint8_t *)pua, sizeof(pua) - 1, 0, &fut_res.base) != ZAV_OK) {
    return fail("future result scan", 23);
  }
  if (fut_res.base.verdict != ZAV_VERDICT_INFECTED ||
      fut_res.future_field[0] != 0x1122334455667788ULL) {
    return fail("future result verdict", 24);
  }
  zav_scratch_free(fut_sc);
  zav_engine_release(fut_eng);

  /* 6. Path, fd, stream, and scan_all. */
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_scan_path(sc, eicar_path, 0, &res) != ZAV_OK || res.verdict != ZAV_VERDICT_INFECTED) {
    return fail("scan path", 25);
  }

#if !defined(_WIN32)
  int fd = open(eicar_path, O_RDONLY);
  if (fd < 0) return fail("open eicar fd", 26);
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  int fd_status = zav_scan_fd(sc, fd, 0, &res);
  close(fd);
  if (fd_status != ZAV_OK || res.verdict != ZAV_VERDICT_INFECTED) {
    return fail("scan fd", 27);
  }
#endif

  zav_stream *stream = NULL;
  if (zav_stream_begin(sc, 0, &stream) != ZAV_OK || stream == NULL) return fail("stream begin", 28);
  if (zav_stream_write(stream, (const uint8_t *)eicar, 16) != ZAV_OK) return fail("stream write 1", 29);
  if (zav_stream_write(stream, (const uint8_t *)eicar + 16, (sizeof(eicar) - 1) - 16) != ZAV_OK) {
    return fail("stream write 2", 30);
  }
  memset(&res, 0, sizeof res);
  res.size = (uint32_t)sizeof res;
  if (zav_stream_end(stream, &res) != ZAV_OK || res.verdict != ZAV_VERDICT_INFECTED) {
    return fail("stream end", 31);
  }

  zav_result all[4];
  for (int i = 0; i < 4; i++) {
    memset(&all[i], 0, sizeof all[i]);
    all[i].size = (uint32_t)sizeof all[i];
  }
  uint32_t all_count = 0;
  if (zav_scan_all(sc, (const uint8_t *)multi, sizeof(multi) - 1, 0, all, 4, &all_count) != ZAV_OK ||
      all_count != 2) {
    return fail("scan all", 32);
  }

  /* 7. Reload engine and verify scan still works. */
  if (zav_engine_reload(eng, db_path) != ZAV_OK) return fail("engine reload", 33);

  /* 8. Async completion queue with notify fd. */
  zav_queue *queue = NULL;
  int notify_fd = -1;
  if (zav_queue_new(eng, 2, &queue, &notify_fd) != ZAV_OK || queue == NULL) {
    return fail("queue new", 34);
  }
  zav_job jobs[3];
  memset(jobs, 0, sizeof jobs);
  jobs[0].size = (uint32_t)sizeof jobs[0];
  jobs[0].kind = ZAV_JOB_BUFFER;
  jobs[0].user_data = 1;
  jobs[0].data = (const uint8_t *)eicar;
  jobs[0].len = sizeof(eicar) - 1;

  jobs[1].size = (uint32_t)sizeof jobs[1];
  jobs[1].kind = ZAV_JOB_BUFFER;
  jobs[1].user_data = 2;
  jobs[1].data = (const uint8_t *)clean;
  jobs[1].len = sizeof(clean) - 1;

  jobs[2].size = (uint32_t)sizeof jobs[2];
  jobs[2].kind = ZAV_JOB_PATH;
  jobs[2].user_data = 3;
  jobs[2].path = eicar_path;

  if (zav_submit(queue, jobs, 3) != ZAV_OK) return fail("queue submit", 35);

  uint32_t completed = 0;
  uint32_t infected = 0;
  zav_completion comps[4];
  for (int attempt = 0; attempt < 200 && completed < 3; attempt++) {
#if !defined(_WIN32)
    struct pollfd pfd;
    pfd.fd = notify_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    (void)poll(&pfd, 1, 50);
#endif
    memset(comps, 0, sizeof comps);
    uint32_t n = zav_poll(queue, comps, 4);
    for (uint32_t i = 0; i < n; i++) {
      completed++;
      if (comps[i].status != ZAV_OK) return fail("completion status", 36);
      if (comps[i].verdict == ZAV_VERDICT_INFECTED) infected++;
    }
  }
  if (completed != 3 || infected != 2) return fail("queue completions", 37);

  zav_queue_free(queue);
  zav_scratch_free(sc);
  zav_engine_release(eng);
  return 0;
}
