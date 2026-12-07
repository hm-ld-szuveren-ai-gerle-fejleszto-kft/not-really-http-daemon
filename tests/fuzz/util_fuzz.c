/*
 * nrhd — tests/fuzz/util_fuzz.c
 * libFuzzer harness for the string utilities.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * nrhd's security boundary leans on a handful of pure string functions that
 * process attacker-controlled input: percent-decoding, dot-segment removal,
 * NFC normalisation, size/duration parsing, glob matching, and HTML
 * escaping. Each of these has historically been a place where hand-rolled
 * parsers go wrong (off-by-one on the '%' escape, a remove_dot_segments that
 * walks off the end of a buffer, a glob with unbounded backtracking).
 *
 * The harness splits the fuzzer's input in half at a NUL-agnostic boundary:
 * the first token selects which function to run, the rest is the argument.
 * That keeps one binary covering several functions while still letting the
 * fuzzer steer it.
 *
 * Build: make fuzz
 * Run:   ./build/fuzz-util <corpus_dir> [flags]
 */
#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nrhd/util.h>

/*
 * Selectors. One byte at the front of the input chooses the function; the
 * remainder is fed to it. Values are chosen so the fuzzer can reach them by
 * mutation of a small seed rather than by blind luck.
 */
enum {
  SEL_HTML_ESCAPE = 0,
  SEL_URL_DECODE,
  SEL_URL_ENCODE,
  SEL_REMOVE_DOT,
  SEL_NFC,
  SEL_PARSE_SIZE,
  SEL_PARSE_DURATION,
  SEL_GLOB_MATCH,
  SEL_COUNT
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  uint8_t sel;
  const char *s;
  size_t n;
  char *out;
  size_t out_len = 0;
  char tmp[4096];
  uintmax_t u;
  long ms;

  if (size == 0)
    return 0;

  sel = data[0] % SEL_COUNT;
  s = (const char *)(data + 1);
  n = size - 1;

  /*
   * Most of these functions expect NUL-terminated strings. The fuzzer hands
   * us raw bytes that may contain NULs, so copy into a NUL-terminated buffer
   * and use the portion up to the first NUL as the string, keeping the whole
   * buffer available for the functions that take a length.
   */
  memcpy(tmp, s, n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1);
  tmp[n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1] = '\0';

  switch (sel) {
  case SEL_HTML_ESCAPE:
    out = html_escape(tmp);
    free(out);
    break;

  case SEL_URL_DECODE:
    out = url_decode(tmp, &out_len);
    free(out);
    break;

  case SEL_URL_ENCODE:
    out = url_encode_component(tmp);
    free(out);
    break;

  case SEL_REMOVE_DOT:
    /* remove_dot_segments works in place on a NUL-terminated buffer. */
    remove_dot_segments(tmp);
    break;

  case SEL_NFC:
    out = nfc_normalize(tmp);
    free(out);
    break;

  case SEL_PARSE_SIZE:
    (void)parse_size(tmp, &u);
    break;

  case SEL_PARSE_DURATION:
    (void)parse_duration(tmp, &ms);
    break;

  case SEL_GLOB_MATCH:
    /*
     * Split the input at a '/' into pattern and string. If there is no '/',
     * match against a fixed subject so the function still runs.
     */
    {
      char *slash = strchr(tmp, '/');
      const char *pat = tmp;
      const char *subj = "some/path/with/segments/file.txt";

      if (slash) {
        *slash = '\0';
        subj = slash + 1;
      }
      (void)glob_match(pat, subj);
    }
    break;

  default:
    break;
  }

  return 0;
}
