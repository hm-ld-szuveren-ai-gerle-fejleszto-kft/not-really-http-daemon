/*
 * nrhd — include/nrhd/util.h
 * Step 1 utility layer. Pure helpers; no I/O beyond malloc/free.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_UTIL_H
#define NRHD_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* ------------------------------------------------------------------ */
/* Dynamic string buffer                                              */
/* ------------------------------------------------------------------ */

typedef struct {
  char  *p;
  size_t len;
  size_t cap;
} buf_t;

void  buf_init(buf_t *b);
void  buf_free(buf_t *b);
/* Appends exactly n bytes. Returns 0 on success, -1 on OOM. */
int   buf_append(buf_t *b, const void *data, size_t n);
/* Appends a NUL-terminated string. Returns 0/-1. */
int   buf_append_str(buf_t *b, const char *s);
/* printf-style append (single argument only, to stay -Wformat-safe and C99). */
int   buf_printf(buf_t *b, const char *fmt, ...);
/* Reallocate p to a larger capacity; keeps contents NUL-terminated. */
int   buf_reserve(buf_t *b, size_t need);

/* ------------------------------------------------------------------ */
/* Escaping / encoding                                                */
/* ------------------------------------------------------------------ */

/*
 * HTML-escape & < > " ' as entities. Filenames are untrusted input that
 * lands in the autoindex page (plan Step 12 / Q132 / Q154).
 * Returns a malloc'd string, or NULL on OOM.
 */
char *html_escape(const char *s);

/*
 * Full %XX byte decoding. '+' is NOT converted to space (that is a
 * query/form convention, not a path one — plan Q92).
 * out_len may be NULL. Returns a malloc'd string; NULL on a malformed
 * '%' (truncated or non-hex digits), on embedded NUL in `in`, or OOM.
 */
char *url_decode(const char *in, size_t *out_len);

/*
 * Percent-encode a path component for use in an href. Every byte outside
 * the unreserved set [A-Za-z0-9-._~] and '/' is emitted as %XX.
 * Returns a malloc'd string or NULL.
 */
char *url_encode_component(const char *s);

/*
 * RFC 9112 §5.3 remove_dot_segments, in place on a NUL-terminated buffer.
 * Resolves ".", ".." and collapses "//" (plan Step 6 / Q91). The buffer
 * must be at least strlen(path)+1 bytes; the result is never longer.
 */
void remove_dot_segments(char *path);

/*
 * UTF-8 NFC normalization for filesystem paths (plan Q146).
 * Contingency pre-decided in the plan: composition is performed for the
 * common Latin-1 / Latin supplement ranges; everything else is passed
 * through byte-identical. Documented in docs.txt.
 * Returns a malloc'd string, or NULL on malformed UTF-8 or OOM.
 */
char *nfc_normalize(const char *s);

/*
 * Natural / version sort comparator for qsort over NUL-terminated names
 * (plan Q164: file2 < file10). Comparison is case-insensitive over the
 * digit/non-digit run structure: alphanumeric runs compare numerically,
 * the rest lexicographically with ASCII case folding.
 * Returns <0, 0 or >0.
 */
int natural_cmp(const void *a, const void *b);

/* ------------------------------------------------------------------ */
/* Formatting                                                         */
/* ------------------------------------------------------------------ */

/* Human-readable binary size into buf: "1.5 MiB", "800 B". Never truncates
 * silently — if sz is too small the output is still NUL-terminated. */
void fmt_size(uintmax_t n, char *buf, size_t sz);

/*
 * IMF-fixdate for the wire: "Sun, 06 Nov 1994 08:49:37 GMT"
 * (RFC 9112 §6, plan Q102 assumption).
 */
void fmt_http_date(time_t t, char *buf, size_t sz);

/* ISO-8601 for listing display: "1994-11-06T08:49:37Z" (plan Q131). */
void fmt_iso_date(time_t t, char *buf, size_t sz);

/* Relative age for listings when index.date_format=relative: "3h ago". */
void fmt_relative_date(time_t t, time_t now, char *buf, size_t sz);

/* ------------------------------------------------------------------ */
/* Parsing                                                            */
/* ------------------------------------------------------------------ */

/*
 * parse_size: binary units K/M/G/T, case-insensitive, bare number = bytes
 * (plan Q39). Optional leading whitespace and a trailing unit.
 * Returns 0 on success, -1 on malformed or overflow.
 */
int parse_size(const char *s, uintmax_t *out);

/*
 * parse_duration: units ms/s/m/h, bare number = seconds (plan Q40).
 * Result in milliseconds. Returns 0 on success, -1 on malformed.
 */
int parse_duration(const char *s, long *ms);

/* ------------------------------------------------------------------ */
/* Misc                                                              */
/* ------------------------------------------------------------------ */

/* Case-insensitive ASCII compare. */
int str_casecmp(const char *a, const char *b);

/* True if c is one of the unreserved URL characters. */
int is_unreserved(unsigned char c);

/*
 * Sleep for usec microseconds, blocking until the whole interval has
 * elapsed. A signal does not cut it short: the remainder is retried.
 *
 * This exists because usleep(3) is not in POSIX.1-2008. FreeBSD hides its
 * declaration inside __BSD_VISIBLE, which is never set once a translation
 * unit asks for a strict namespace with _POSIX_C_SOURCE or _XOPEN_SOURCE,
 * so under the -std=c99 -Werror policy used here the call is simply
 * undeclared and the build fails. macOS leaks the declaration anyway, which
 * is why the omission went unnoticed. nanosleep(2) is the POSIX replacement
 * and is available everywhere this tree builds.
 */
void nrhd_usleep(unsigned int usec);

/* Safe alloc helpers that abort-free: return NULL on OOM. */
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
char *xstrdup(const char *s);

/* Glob-match used by deny_hidden_patterns (".ht*" style). '*' matches any
 * run including none; '?' matches one char; no '/' crossing. */
int glob_match(const char *pat, const char *str);

#endif /* NRHD_UTIL_H */
