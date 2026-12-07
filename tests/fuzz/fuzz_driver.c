/*
 * nrhd — tests/fuzz/fuzz_driver.c
 * Standalone driver for the libFuzzer harnesses on toolchains without
 * libFuzzer.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every harness in tests/fuzz/ exports LLVMFuzzerTestOneInput(). On macOS
 * (Apple clang) and on OpenBSD (base clang) the -fsanitize=fuzzer runtime is
 * not available, so `make fuzz` cannot link a libFuzzer binary. This driver
 * supplies the missing main(): it reads one file and feeds its bytes to the
 * harness, exactly as libFuzzer would call it.
 *
 * That keeps the fuzz targets testable everywhere. The harness logic is
 * unchanged and still runs under real libFuzzer where the runtime exists;
 * this is only the entry point.
 *
 * Usage:
 *   build/fuzzdrv-<target> <file>
 *
 * Exit status is the harness's: 0 means no crash, non-zero means the input
 * tripped something. A crashing input is saved by the caller (scripts/
 * fuzz.sh) so it can be triaged and turned into a regression seed.
 */
#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Provided by the harness linked into this binary. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/*
 * The harnesses allocate internally and expect to be called repeatedly with
 * arbitrary lengths. Cap a single input so a malformed seed cannot make the
 * driver read far more than it should; the harnesses themselves bound their
 * own work, but a hard ceiling keeps the driver's own buffer sane.
 */
#define FUZZ_DRIVER_MAX (1u << 20)

int main(int argc, char **argv)
{
  FILE *f;
  uint8_t *buf;
  size_t n;

  if (argc < 2) {
    fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
    return 2;
  }

  f = fopen(argv[1], "rb");
  if (!f) {
    perror(argv[1]);
    return 2;
  }

  buf = malloc(FUZZ_DRIVER_MAX);
  if (!buf) {
    fprintf(stderr, "%s: out of memory\n", argv[0]);
    fclose(f);
    return 2;
  }

  n = fread(buf, 1, FUZZ_DRIVER_MAX, f);
  fclose(f);

  if (ferror(f)) {
    fprintf(stderr, "%s: read error on %s\n", argv[0], argv[1]);
    free(buf);
    return 2;
  }

  /*
   * The harness contract: return 0 on success, non-zero on failure. A crash
   * shows up as a signal, which the shell reports as a non-zero exit status;
   * this return value covers the harnesses that report failure by value.
   */
  return LLVMFuzzerTestOneInput(buf, n) != 0;
}
