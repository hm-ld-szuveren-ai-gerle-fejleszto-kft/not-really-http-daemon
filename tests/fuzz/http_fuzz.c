/*
 * nrhd — tests/fuzz/http_fuzz.c
 * libFuzzer harness for the HTTP request parser and path resolution.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Feeds raw bytes to http_req_parse() and sec_resolve() to find crashes,
 * hangs, and sanitizer reports. The fuzzer is crash-only: any crash, hang,
 * or sanitizer report is a bug.
 *
 * Build: make fuzz
 * Run:   ./build/fuzz-http <corpus_dir> [flags]
 */
#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/markdown.h>
#include <nrhd/security.h>
#include <nrhd/util.h>

/*
 * Fuzz target: feed raw bytes to the parser and path resolver.
 * Returns 0 on success (no crash), non-zero on failure.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  cfg_t *cfg = NULL;
  http_req_t *req = NULL;
  http_req_err_t err;
  char resolved[4096];
  struct stat st;
  int root_fd = -1;
  int rc;

  /*
   * Create a minimal config for the parser. The config is not exercised by
   * the fuzzer beyond providing a valid cfg_t; the focus is on the parser
   * and path resolution.
   */
  if (cfg_defaults(&cfg) != 0)
    return 1;

  /*
   * Feed the raw bytes to the HTTP request parser. The parser expects a
   * NUL-terminated buffer; libFuzzer provides raw bytes, so we copy into a
   * NUL-terminated buffer to avoid reading past the end.
   */
  {
    char *buf = malloc(size + 1);
    if (!buf) {
      cfg_destroy(cfg);
      return 1;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';

    err = http_req_parse(buf, size, cfg, &req);

    free(buf);
  }

  /*
   * If the parser succeeded, exercise path resolution on the parsed path.
   * This tests sec_resolve() with arbitrary paths, which is the other
   * high-risk surface.
   */
  if (err == NRHD_REQ_OK && req && req->path) {
    /*
     * Open a temporary directory as the root for sec_resolve(). We use a
     * real directory so stat() works, but the fuzzer doesn't care about
     * the contents — only that sec_resolve() doesn't crash.
     */
    root_fd = open("/", O_RDONLY | O_DIRECTORY);
    if (root_fd >= 0) {
      rc = sec_resolve(root_fd, req->path, resolved, sizeof(resolved), &st);
      /*
       * The return value doesn't matter; we only care that sec_resolve()
       * doesn't crash or hang. Close the fd and move on.
       */
      close(root_fd);
      (void)rc;
    }

    /*
     * Exercise the /md/ mapping on the same input. md_map_path does suffix
     * arithmetic on an attacker-controlled path, and md_map_dir_path probes
     * for a directory; both must survive arbitrary bytes without running off
     * the end of the buffer.
     */
    {
      char mapped[512];
      char dirform[512];

      mapped[0] = dirform[0] = '\0';
      (void)md_is_request(req->path);
      (void)md_map_path(req->path, cfg, mapped, sizeof(mapped));
      (void)md_map_dir_path(req->path, cfg, dirform, sizeof(dirform));
    }
  }

  /*
   * Clean up. The parser may have allocated memory; free it. The config
   * is always allocated and must be freed.
   */
  if (req)
    http_req_free(req);
  cfg_destroy(cfg);

  return 0;
}

/*
 * Alternative entry point for standalone testing (without libFuzzer).
 * Reads from stdin and feeds it to the fuzzer target.
 */
#ifdef FUZZ_STANDALONE
int main(void)
{
  static uint8_t buf[65536];
  ssize_t n;

  while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
    if (LLVMFuzzerTestOneInput(buf, (size_t)n) != 0) {
      fprintf(stderr, "fuzz target failed\n");
      return 1;
    }
  }
  return 0;
}
#endif
