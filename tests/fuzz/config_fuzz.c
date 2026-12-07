/*
 * nrhd — tests/fuzz/config_fuzz.c
 * libFuzzer harness for the configuration parser.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Feeds raw bytes to cfg_load() (via a temporary file), then exercises
 * cfg_validate() and cfg_render() on whatever came back. The config parser
 * is the other half of nrhd's attack surface: it handles includes, env
 * expansion, quoting, and block merging, all of which have historically been
 * places where parsers go wrong.
 *
 * The harness writes the input to a uniquely named file in a scratch
 * directory so that cfg_load's real file-reading path is exercised, and
 * removes it afterwards. Includes inside the config resolve relative to the
 * file's directory, which is the scratch directory, so a fuzzed include of
 * "./x" just fails to find the file.
 *
 * Build: make fuzz
 * Run:   ./build/fuzz-config <corpus_dir> [flags]
 */
#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/config.h>

static int fuzz_cfg_one(const uint8_t *data, size_t size)
{
  char path[64];
  cfg_t *c = NULL;
  cfg_errs_t errs;
  FILE *f;
  char *out;
  int rc;

  /*
   * A unique filename per input. The process is single-threaded under
   * libFuzzer, so a static counter is enough; it also keeps the file out of
   * the way of anything else in the scratch directory.
   */
  static unsigned long seq = 0;
  seq++;
  snprintf(path, sizeof(path), "/tmp/nrhd-cfg-fuzz-%lu.conf", seq);

  f = fopen(path, "wb");
  if (!f)
    return 0;                       /* cannot write; nothing to test */
  if (size > 0 && fwrite(data, 1, size, f) != size) {
    fclose(f);
    unlink(path);
    return 0;
  }
  fclose(f);

  memset(&errs, 0, sizeof(errs));
  rc = cfg_load(path, &c, &errs);
  cfg_errs_free(&errs);

  if (rc == 0 && c) {
    /* Validate and render whatever parsed, to exercise those paths too. */
    memset(&errs, 0, sizeof(errs));
    (void)cfg_validate(c, &errs);
    cfg_errs_free(&errs);

    out = cfg_render(c);
    free(out);

    cfg_destroy(c);
  }

  unlink(path);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  return fuzz_cfg_one(data, size);
}
