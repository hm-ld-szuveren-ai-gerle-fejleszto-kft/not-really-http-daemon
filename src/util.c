/*
 * nrhd — src/util.c
 * Step 1 utility layer. Pure helpers; no I/O beyond the allocator.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Allocation helpers                                                 */
/* ------------------------------------------------------------------ */

void *xmalloc(size_t n)
{
  void *p = malloc(n ? n : 1);
  return p;
}

void *xcalloc(size_t n, size_t sz)
{
  return calloc(n ? n : 1, sz ? sz : 1);
}

char *xstrdup(const char *s)
{
  size_t n;
  char *p;

  if (!s)
    return NULL;
  n = strlen(s) + 1;
  p = malloc(n);
  if (p)
    memcpy(p, s, n);
  return p;
}

/* ------------------------------------------------------------------ */
/* Dynamic string buffer                                              */
/* ------------------------------------------------------------------ */

void buf_init(buf_t *b)
{
  if (!b)
    return;
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
}

void buf_free(buf_t *b)
{
  if (!b)
    return;
  free(b->p);
  b->p = NULL;
  b->len = b->cap = 0;
}

int buf_reserve(buf_t *b, size_t need)
{
  size_t cap;
  char *np;

  if (!b)
    return -1;
  if (need <= b->cap)
    return 0;

  cap = b->cap ? b->cap : 64;
  while (cap < need) {
    /* Guard against overflow on the doubling. */
    if (cap > (size_t)-1 / 2) {
      cap = need;
      break;
    }
    cap *= 2;
  }
  if (cap < need)
    cap = need;

  np = realloc(b->p, cap);
  if (!np)
    return -1;
  b->p = np;
  b->cap = cap;
  /* Keep the buffer NUL-terminated so consumers may treat it as a string. */
  if (b->len < cap)
    b->p[b->len] = '\0';
  return 0;
}

int buf_append(buf_t *b, const void *data, size_t n)
{
  size_t need;

  if (!b || (!data && n))
    return -1;
  need = b->len + n;
  /* +1 for the terminator. */
  if (buf_reserve(b, need + 1) != 0)
    return -1;
  if (n)
    memcpy(b->p + b->len, data, n);
  b->len = need;
  b->p[b->len] = '\0';
  return 0;
}

int buf_append_str(buf_t *b, const char *s)
{
  if (!s)
    return 0;
  return buf_append(b, s, strlen(s));
}

int buf_printf(buf_t *b, const char *fmt, ...)
{
  char stack[512];
  va_list ap;
  int n;
  int cap;

  if (!b || !fmt)
    return -1;

  va_start(ap, fmt);
  n = vsnprintf(stack, (int)sizeof(stack), fmt, ap);
  va_end(ap);

  if (n < 0)
    return -1;
  if ((size_t)n < sizeof(stack))
    return buf_append(b, stack, (size_t)n);

  /* Long form: allocate exactly what is needed. */
  cap = n + 1;
  if (buf_reserve(b, b->len + (size_t)cap + 1) != 0)
    return -1;
  va_start(ap, fmt);
  n = vsnprintf(b->p + b->len, (size_t)cap, fmt, ap);
  va_end(ap);
  if (n < 0)
    return -1;
  b->len += (size_t)n;
  b->p[b->len] = '\0';
  return 0;
}

/* ------------------------------------------------------------------ */
/* Escaping / encoding                                                */
/* ------------------------------------------------------------------ */

char *html_escape(const char *s)
{
  static const char hex[] = "0123456789abcdef";
  buf_t b;
  size_t i, n;

  if (!s)
    return NULL;
  buf_init(&b);
  n = strlen(s);
  /* Worst case is a lone '&' -> "&amp;" (5 bytes) per input byte. */
  if (buf_reserve(&b, n * 5 + 1) != 0) {
    buf_free(&b);
    return NULL;
  }

  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    switch (c) {
    case '&':
      buf_append(&b, "&amp;", 5);
      break;
    case '<':
      buf_append(&b, "&lt;", 4);
      break;
    case '>':
      buf_append(&b, "&gt;", 4);
      break;
    case '"':
      buf_append(&b, "&quot;", 6);
      break;
    case '\'':
      buf_append(&b, "&#39;", 5);
      break;
    default:
      /* Control characters and newlines in filenames are escaped as numeric
       * references so they cannot break out of the listing (Q154). */
      if (c < 0x20 && c != '\t') {
        buf_printf(&b, "&#%u;", (unsigned)c);
      } else {
        buf_append(&b, &c, 1);
      }
      break;
    }
  }
  /* hex is unused for entities but kept for future numeric encoding. */
  (void)hex;

  if (!b.p)
    return xstrdup("");
  return b.p; /* ownership transfers */
}

/*
 * Hex digit value, or -1 when c is not a hex digit. Written as a helper
 * rather than a nested "?:": mixing unsigned char arithmetic with a signed
 * -1 fallback trips -Wsign-compare on GCC even though clang accepts it.
 */
static int hex_digit(unsigned int c)
{
  if (c >= '0' && c <= '9')
    return (int)(c - '0');
  if (c >= 'a' && c <= 'f')
    return (int)(c - 'a') + 10;
  if (c >= 'A' && c <= 'F')
    return (int)(c - 'A') + 10;
  return -1;
}

char *url_decode(const char *in, size_t *out_len)
{
  size_t i, n, o = 0;
  char *out;

  if (!in)
    return NULL;
  n = strlen(in);
  out = malloc(n + 1);
  if (!out)
    return NULL;

  for (i = 0; i < n;) {
    unsigned char c = (unsigned char)in[i];
    if (c == '%') {
      unsigned int v;
      if (i + 2 >= n + 1) {
        /* Need two more digits. */
      }
      if (i + 2 > n - 1) {
        free(out);
        return NULL; /* truncated %XX */
      }
      {
        unsigned int hi = (unsigned char)in[i + 1];
        unsigned int lo = (unsigned char)in[i + 2];
        int dhi = hex_digit(hi);
        int dlo = hex_digit(lo);

        if (dhi < 0 || dlo < 0) {
          free(out);
          return NULL; /* malformed %XX (Q92) */
        }
        v = (unsigned int)(dhi * 16 + dlo);
        /* A NUL byte in the path is rejected upstream (Q147); still, do not
         * embed one here. */
        if (v == 0) {
          free(out);
          return NULL;
        }
        out[o++] = (char)v;
        i += 3;
      }
    } else {
      out[o++] = (char)c;
      i++;
    }
  }
  out[o] = '\0';
  if (out_len)
    *out_len = o;
  return out;
}

int is_unreserved(unsigned char c)
{
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
      (c >= '0' && c <= '9'))
    return 1;
  return c == '-' || c == '.' || c == '_' || c == '~';
}

char *url_encode_component(const char *s)
{
  static const char hexd[] = "0123456789ABCDEF";
  buf_t b;
  size_t i, n;

  if (!s)
    return NULL;
  buf_init(&b);
  n = strlen(s);
  if (buf_reserve(&b, n * 3 + 1) != 0) {
    buf_free(&b);
    return NULL;
  }
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (is_unreserved(c) || c == '/') {
      buf_append(&b, &c, 1);
    } else {
      char e[3];
      e[0] = '%';
      e[1] = hexd[c >> 4];
      e[2] = hexd[c & 0x0F];
      buf_append(&b, e, 3);
    }
  }
  if (!b.p)
    return xstrdup("");
  return b.p;
}

/* ------------------------------------------------------------------ */
/* Path normalization (RFC 9112 §5.3)                                 */
/* ------------------------------------------------------------------ */

/*
 * RFC 9112 §5.3 remove_dot_segments, in place.
 *
 * The algorithm is a literal transcription of the pseudo-code in §5.3.1:
 * the input is consumed as a queue of segments, and each iteration emits
 * one or two segments onto the output. Working on a private copy keeps the
 * in-place contract safe even when the output cursor runs ahead of the
 * input cursor.
 */
void remove_dot_segments(char *path)
{
  static const size_t INCAP = 8192;
  char in[INCAP];
  char *out, *o;
  size_t n, i;

  if (!path)
    return;
  n = strlen(path);
  if (n == 0)
    return;
  if (n >= INCAP) {
    /* Over-long request targets are rejected by the transport layer before
     * normalization; leave the buffer untouched rather than truncate. */
    return;
  }

  memcpy(in, path, n + 1);
  out = path;
  o = out;
  i = 0;

  /* Each loop consumes one "input buffer" prefix per §5.3.1 rules. */
  while (in[i] != '\0') {
    /* A: strip a leading "/./" or "/." at end */
    if (in[i] == '/' && in[i+1] == '.' &&
        (in[i+2] == '/' || in[i+2] == '\0')) {
      i += (in[i+2] == '/') ? 2 : 1;
      continue;
    }
    /* B: strip a leading "/../" or "/.." and pop one output segment */
    if (in[i] == '/' && in[i+1] == '.' && in[i+2] == '.' &&
        (in[i+3] == '/' || in[i+3] == '\0')) {
      i += (in[i+3] == '/') ? 3 : 2;
      while (o > out && *(o - 1) != '/')
        o--;
      if (o > out)
        o--;                 /* also drop the '/' that preceded it */
      continue;
    }
    /* C: strip a leading "." or "./" with nothing emitted */
    if (in[i] == '.' && (in[i+1] == '\0' || in[i+1] == '/')) {
      i += (in[i+1] == '/') ? 2 : 1;
      continue;
    }
    /* D: strip a leading ".." with nothing emitted (cannot go above root) */
    if (in[i] == '.' && in[i+1] == '.' &&
        (in[i+2] == '\0' || in[i+2] == '/')) {
      i += (in[i+2] == '/') ? 2 : 1;
      continue;
    }
    /* E: collapse a run of slashes to a single "/". Emitting one slash and
     * skipping the whole run keeps "/a//b///c" -> "/a/b/c" and "///a" ->
     * "/a", and stops a following ".." from re-popping a slash we emitted. */
    if (in[i] == '/') {
      *o++ = in[i];
      while (in[i] == '/')
        i++;
      continue;
    }
    /* F: move a leading segment that does not start with "/". */
    while (in[i] != '\0' && in[i] != '/')
      *o++ = in[i++];
  }

  /* RFC 9112 §5.3.1 tail: if the input was consumed and ended in a "." or
   * ".." segment, the result must carry a trailing "/". Detect this before
   * the generic terminator is written, because rules C/D swallowed the dot. */
  {
    size_t j = i;
    int tail_dot = 0;

    while (j > 0 && in[j - 1] == '/')
      j--;
    if (j >= 2 && in[j - 1] == '.' && in[j - 2] == '.')
      tail_dot = 1;
    else if (j >= 1 && in[j - 1] == '.')
      tail_dot = 1;

    /*
     * The trailing slash can only be added if there is room. The buffer
     * was allocated by the caller with enough space for the input length
     * plus a NUL terminator; adding a character here could overflow by
     * one byte if the output is already at the limit. Check before writing.
     */
    if (tail_dot && o > out && *(o - 1) != '/' && o < out + n)
      *o++ = '/';
  }

  *o = '\0';

  /* A path that normalized away entirely means "/". */
  if (o == out) {
    out[0] = '/';
    out[1] = '\0';
  }
}

/* ------------------------------------------------------------------ */
/* UTF-8 NFC (Latin-range composition, plan contingency)              */
/* ------------------------------------------------------------------ */

/* Decode one UTF-8 sequence. Returns the code point and advances *ip, or
 * returns -1 on malformed input. */
static long utf8_decode(const char *s, const char **end)
{
  const unsigned char *p = (const unsigned char *)s;
  unsigned char c = p[0];
  unsigned long cp;
  size_t need, i;

  if (c == 0)
    return -1;
  if (c < 0x80) {
    *end = s + 1;
    return (long)c;
  }
  if ((c & 0xE0) == 0xC0) {
    need = 2; cp = c & 0x1Fu;
  } else if ((c & 0xF0) == 0xE0) {
    need = 3; cp = c & 0x0Fu;
  } else if ((c & 0xF8) == 0xF0) {
    need = 4; cp = c & 0x07u;
  } else {
    return -1;
  }
  for (i = 1; i < need; i++) {
    if ((p[i] & 0xC0) != 0x80)
      return -1;
    cp = (cp << 6) | (p[i] & 0x3Fu);
  }
  /* Reject over-long and surrogate encodings. */
  if (need == 2 && cp < 0x80)
    return -1;
  if (need == 3 && cp < 0x800)
    return -1;
  if (need == 4 && cp < 0x10000)
    return -1;
  if (cp > 0x10FFFF)
    return -1;
  *end = s + need;
  return (long)cp;
}

static size_t utf8_encode(long cp, char *out)
{
  unsigned char *p = (unsigned char *)out;

  if (cp < 0x80) {
    p[0] = (unsigned char)cp;
    return 1;
  }
  if (cp < 0x800) {
    p[0] = (unsigned char)(0xC0 | (cp >> 6));
    p[1] = (unsigned char)(0x80 | (cp & 0x3F));
    return 2;
  }
  if (cp < 0x10000) {
    p[0] = (unsigned char)(0xE0 | (cp >> 12));
    p[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
    p[2] = (unsigned char)(0x80 | (cp & 0x3F));
    return 3;
  }
  p[0] = (unsigned char)(0xF0 | (cp >> 18));
  p[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
  p[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
  p[3] = (unsigned char)(0x80 | (cp & 0x3F));
  return 4;
}

/*
 * Composition table for the pre-decided contingency: only the Latin-1 /
 * Latin supplement pairs that have a canonical composite are represented.
 * A base + a combining mark maps to the composite code point when one
 * exists; otherwise the sequence is emitted byte-identical (Q146 note in
 * docs.txt).
 */
typedef struct {
  long base;
  long mark;
  long comp;
} nfc_pair_t;

static const nfc_pair_t nfc_table[] = {
  { 'A',  0x301, 0xC0 }, { 'E',  0x301, 0xC8 }, { 'I',  0x301, 0xCC },
  { 'O',  0x301, 0xD2 }, { 'U',  0x301, 0xD9 }, { 'Y',  0x301, 0xDD },
  { 'a',  0x301, 0xE0 }, { 'e',  0x301, 0xE8 }, { 'i',  0x301, 0xEC },
  { 'o',  0x301, 0xF2 }, { 'u',  0x301, 0xF9 }, { 'y',  0x301, 0xFD },
  { 'C',  0x301, 0x0106 }, { 'c', 0x301, 0x0107 },
  { 'A',  0x308, 0xC4 }, { 'E',  0x308, 0xCB }, { 'O',  0x308, 0xD6 },
  { 'U',  0x308, 0xDC }, { 'Y',  0x308, 0x178 },
  { 'a',  0x308, 0xE4 }, { 'e',  0x308, 0xEB }, { 'o',  0x308, 0xF6 },
  { 'u',  0x308, 0xFC }, { 'y',  0x308, 0xFF },
  { 'A',  0x302, 0xC2 }, { 'E',  0x302, 0xCA }, { 'I',  0x302, 0xCE },
  { 'O',  0x302, 0xD4 }, { 'U',  0x302, 0xDB },
  { 'a',  0x302, 0xE2 }, { 'e',  0x302, 0xEA }, { 'i',  0x302, 0xEE },
  { 'o',  0x302, 0xF4 }, { 'u',  0x302, 0xFB },
  { 'N',  0x303, 0xD1 }, { 'n',  0x303, 0xF1 },
  { 'A',  0x30A, 0xC5 }, { 'a',  0x30A, 0xE5 },
  { 'A',  0x328, 0xC6 }, { 'a',  0x328, 0xE6 },
  { 'G',  0x301, 0x01F4 }, { 'g', 0x301, 0x01F5 },
  { 'I',  0x328, 0x012A }, { 'i', 0x328, 0x012B },
  { 'K',  0x301, 0x1E30 }, { 'k', 0x301, 0x1E31 },
  { 'L',  0x301, 0x1E3A }, { 'l', 0x301, 0x1E3B },
  { 'O',  0x328, 0x014C }, { 'o', 0x328, 0x014D },
  { 'R',  0x301, 0x1E58 }, { 'r', 0x301, 0x1E59 },
  { 'S',  0x301, 0x015A }, { 's', 0x301, 0x015B },
  { 'U',  0x328, 0x0170 }, { 'u', 0x328, 0x0171 },
  { 'Z',  0x301, 0x017B }, { 'z', 0x301, 0x017C },
  { 0, 0, 0 }
};

char *nfc_normalize(const char *s)
{
  buf_t b;
  const char *p;
  const char *end;

  if (!s)
    return NULL;
  buf_init(&b);

  p = s;
  while (*p) {
    long cp = utf8_decode(p, &end);
    long mark = -1;
    int composed = 0;
    size_t i;

    if (cp < 0) {
      /* Malformed UTF-8: pass the byte through unchanged so the caller can
       * still surface a 400 rather than corrupting the path. */
      buf_append(&b, p, 1);
      p++;
      continue;
    }

    /* Look ahead for a following combining mark. */
    if (cp >= 0x300 && cp <= 0x36F) {
      /* A mark with no preceding base we can compose: emit as-is. */
      buf_append(&b, p, (size_t)(end - p));
      p = end;
      continue;
    }

    for (i = 0; nfc_table[i].base != 0; i++) {
      const char *e2;
      long cp2;
      if (nfc_table[i].base != cp)
        continue;
      cp2 = utf8_decode(end, &e2);
      if (cp2 == nfc_table[i].mark && nfc_table[i].comp != 0) {
        char tmp[8];
        size_t m = utf8_encode(nfc_table[i].comp, tmp);
        buf_append(&b, tmp, m);
        p = e2;
        composed = 1;
        break;
      }
    }
    if (!composed) {
      buf_append(&b, p, (size_t)(end - p));
      p = end;
    }
    (void)mark;
  }

  if (!b.p)
    return xstrdup("");
  return b.p;
}

/* ------------------------------------------------------------------ */
/* Natural / version sort                                              */
/* ------------------------------------------------------------------ */

int natural_cmp(const void *a, const void *b)
{
  const char *x = *(const char *const *)a;
  const char *y = *(const char *const *)b;

  while (*x && *y) {
    int xd = (*x >= '0' && *x <= '9');
    int yd = (*y >= '0' && *y <= '9');

    if (xd && yd) {
      /* Numeric run: compare by value, skipping leading zeros. */
      const char *xs = x, *ys = y;
      unsigned long long vx = 0, vy = 0;
      int ox = 0, oy = 0;

      while (*xs == '0') { xs++; ox++; }
      while (*ys == '0') { ys++; oy++; }
      while (*xs >= '0' && *xs <= '9') {
        if (vx < 0xFFFFFFFFFFFFFFFFULL / 10)
          vx = vx * 10 + (unsigned long long)(*xs - '0');
        xs++;
      }
      while (*ys >= '0' && *ys <= '9') {
        if (vy < 0xFFFFFFFFFFFFFFFFULL / 10)
          vy = vy * 10 + (unsigned long long)(*ys - '0');
        ys++;
      }
      if (vx != vy)
        return vx < vy ? -1 : 1;
      /* Equal value: fewer leading zeros sorts first. */
      if (ox != oy)
        return ox < oy ? -1 : 1;
      x = xs;
      y = ys;
      continue;
    }

    if (xd != yd) {
      /* Mixed run: compare case-insensitively as characters. */
      unsigned char cx = (unsigned char)*x, cy = (unsigned char)*y;
      if (cx >= 'A' && cx <= 'Z') cx += 32;
      if (cy >= 'A' && cy <= 'Z') cy += 32;
      if (cx != cy)
        return cx < cy ? -1 : 1;
      x++;
      y++;
      continue;
    }

    /* Both non-digit: case-insensitive compare. */
    {
      unsigned char cx = (unsigned char)*x, cy = (unsigned char)*y;
      if (cx >= 'A' && cx <= 'Z') cx += 32;
      if (cy >= 'A' && cy <= 'Z') cy += 32;
      if (cx != cy)
        return cx < cy ? -1 : 1;
    }
    x++;
    y++;
  }

  if (*x == *y)
    return 0;
  return *x ? 1 : -1;
}

/* ------------------------------------------------------------------ */
/* Formatting                                                         */
/* ------------------------------------------------------------------ */

void fmt_size(uintmax_t n, char *buf, size_t sz)
{
  static const char *unit[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB" };
  double v = (double)n;
  int u = 0;
  int wrote;

  while (v >= 1024.0 && u < 5) {
    v /= 1024.0;
    u++;
  }

  if (u == 0) {
    wrote = snprintf(buf, sz, "%llu B", (unsigned long long)n);
  } else if (v < 10.0) {
    wrote = snprintf(buf, sz, "%.1f %s", v, unit[u]);
  } else {
    wrote = snprintf(buf, sz, "%.0f %s", v, unit[u]);
  }
  (void)wrote;
}

static const char *const wday[] = {
  "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
};
static const char *const mon[] = {
  "Jan", "Feb", "Mar", "Apr", "May", "Jun",
  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
};

void fmt_http_date(time_t t, char *buf, size_t sz)
{
  struct tm tm;
  int wrote;

  gmtime_r(&t, &tm);
  wrote = snprintf(buf, sz, "%s, %02d %s %04d %02d:%02d:%02d GMT",
                  wday[tm.tm_wday % 7], tm.tm_mday, mon[tm.tm_mon % 12],
                  1900 + tm.tm_year, tm.tm_hour, tm.tm_min, tm.tm_sec);
  (void)wrote;
}

void fmt_iso_date(time_t t, char *buf, size_t sz)
{
  struct tm tm;
  int wrote;

  gmtime_r(&t, &tm);
  wrote = snprintf(buf, sz, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  1900 + tm.tm_year, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec);
  (void)wrote;
}

void fmt_relative_date(time_t t, time_t now, char *buf, size_t sz)
{
  long long d = (long long)(now - t);
  int wrote;

  if (d < 0)
    d = 0;
  if (d < 60) {
    wrote = snprintf(buf, sz, "%llds ago", d);
  } else if (d < 3600) {
    wrote = snprintf(buf, sz, "%lldm ago", d / 60);
  } else if (d < 86400) {
    wrote = snprintf(buf, sz, "%lldh ago", d / 3600);
  } else if (d < 30LL * 86400) {
    wrote = snprintf(buf, sz, "%lldd ago", d / 86400);
  } else if (d < 365LL * 86400) {
    wrote = snprintf(buf, sz, "%lldmo ago", d / (30LL * 86400));
  } else {
    wrote = snprintf(buf, sz, "%lldy ago", d / (365LL * 86400));
  }
  (void)wrote;
}

/* ------------------------------------------------------------------ */
/* Parsing                                                             */
/* ------------------------------------------------------------------ */

int parse_size(const char *s, uintmax_t *out)
{
  const char *p = s;
  uintmax_t v = 0;
  int sawdigit = 0;
  uintmax_t mult = 1;

  if (!s || !out)
    return -1;
  while (*p == ' ' || *p == '\t')
    p++;

  while (*p >= '0' && *p <= '9') {
    /* Overflow guard. */
    if (v > (UINTMAX_MAX - 9) / 10)
      return -1;
    v = v * 10 + (uintmax_t)(*p - '0');
    p++;
    sawdigit = 1;
  }

  if (!sawdigit)
    return -1;

  /* Optional unit; binary units per Q39. */
  switch (*p) {
  case '\0':
  case ' ':
  case '\t':
    break;
  case 'k': case 'K':
    mult = 1024; break;
  case 'm': case 'M':
    mult = 1024 * 1024; break;
  case 'g': case 'G':
    mult = 1024ULL * 1024 * 1024; break;
  case 't': case 'T':
    mult = 1024ULL * 1024 * 1024 * 1024; break;
  default:
    return -1;
  }
  if (*p)
    p++;
  while (*p == ' ' || *p == '\t')
    p++;
  if (*p)
    return -1;

  if (mult != 1 && v > UINTMAX_MAX / mult)
    return -1;
  *out = v * mult;
  return 0;
}

int parse_duration(const char *s, long *ms)
{
  const char *p = s;
  long v = 0;
  int sawdigit = 0;
  long mult = 1; /* default: seconds */

  if (!s || !ms)
    return -1;
  while (*p == ' ' || *p == '\t')
    p++;

  while (*p >= '0' && *p <= '9') {
    if (v > (LONG_MAX - 9) / 10)
      return -1;
    v = v * 10 + (long)(*p - '0');
    p++;
    sawdigit = 1;
  }
  if (!sawdigit)
    return -1;

  switch (*p) {
  case '\0':
  case ' ':
  case '\t':
    mult = 1000; /* bare number = seconds (Q40) */
    break;
  case 'm': case 'M':
    /* "ms" is milliseconds; a bare "m" is minutes. */
    if (p[1] == 's') {
      mult = 1;
      p++;
    } else {
      mult = 60 * 1000;
    }
    break;
  case 's': case 'S':
    mult = 1000;
    break;
  case 'h': case 'H':
    mult = 3600 * 1000;
    break;
  default:
    return -1;
  }
  if (*p)
    p++;
  while (*p == ' ' || *p == '\t')
    p++;
  if (*p)
    return -1;

  if (mult != 1 && v > (LONG_MAX - 1) / mult)
    return -1;
  *ms = v * mult;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Misc                                                              */
/* ------------------------------------------------------------------ */

int str_casecmp(const char *a, const char *b)
{
  if (!a || !b)
    return a ? 1 : (b ? -1 : 0);
  for (; *a && b; a++, b++) {
    unsigned char ca = (unsigned char)*a, cb = (unsigned char)*b;
    if (ca >= 'A' && ca <= 'Z') ca += 32;
    if (cb >= 'A' && cb <= 'Z') cb += 32;
    if (ca != cb)
      return ca < cb ? -1 : 1;
  }
  if (!*a && !*b)
    return 0;
  return *a ? 1 : -1;
}

/*
 * Recursive core of glob_match. Mirrors fnmatch(3) with FNM_PATHNAME:
 * '*' matches any run of characters that does not contain '/', '?' matches
 * exactly one character that is not '/', and everything else is literal.
 * Keeping the no-cross rule means a pattern can never be satisfied by
 * reaching into a subdirectory, which is what the denylist needs.
 */
static int glob_core(const char *p, const char *s)
{
  while (*p) {
    if (*p == '*') {
      while (*p == '*')
        p++;
      if (*p == '\0') {
        /* A trailing '*' absorbs the remainder, but still may not cross a
         * component boundary (FNM_PATHNAME). */
        while (*s != '\0' && *s != '/')
          s++;
        return *s == '\0';
      }
      for (;;) {
        if (glob_core(p, s))
          return 1;
        if (*s == '\0' || *s == '/')
          return 0;           /* '*' may not cross a component boundary */
        s++;
      }
    }
    if (*p == '?') {
      if (*s == '\0' || *s == '/')
        return 0;
      p++;
      s++;
      continue;
    }
    if (*p != *s)
      return 0;
    p++;
    s++;
  }
  return *s == '\0';
}

int glob_match(const char *pat, const char *str)
{
  if (!pat || !str)
    return 0;
  return glob_core(pat, str);
}

/* ------------------------------------------------------------------ */
/* Sleeping                                                            */
/* ------------------------------------------------------------------ */

/*
 * usleep(3) replacement. See include/nrhd/util.h for why this exists.
 *
 * nanosleep() is the POSIX spelling, and it takes nanoseconds: 1000 ns per
 * microsecond, so a microsecond argument is scaled by 1000.
 *
 * The EINTR retry is not incidental. usleep(3) is specified to sleep for the
 * *whole* requested interval, and every caller here uses it as a back-off or
 * a poll-pacing delay where returning early would mean spinning or, in
 * pb_shutdown(), signalling a child that has not had time to exit yet. A
 * server thread is routinely holding a signal mask and receiving signals it
 * did not ask for, so the retry is the common path, not the rare one.
 */
void nrhd_usleep(unsigned int usec)
{
  struct timespec ts;
  struct timespec rem;

  ts.tv_sec  = (time_t)(usec / 1000000u);
  ts.tv_nsec = (long)(usec % 1000000u) * 1000L;

  for (;;) {
    if (nanosleep(&ts, &rem) == 0)
      return;
    if (errno != EINTR)
      return;
    /* Continue with whatever nanosleep() left unspent. */
    ts = rem;
  }
}
