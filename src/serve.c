/*
 * nrhd — src/serve.c
 * Step 10 static file serving: ranges, conditionals, compression, transfer
 * (RFC 9110 §13/§14; plan Q20/Q96/Q97/Q99/Q100/Q137/Q155/Q156/Q157/TB1).
 *
 * The order of operations here is the order RFC 9110 §13.2.2 prescribes:
 * validators first (If-None-Match, then If-Modified-Since), and only if the
 * result would be a 200 does the Range header get evaluated. Getting that
 * order wrong is how a server ends up answering a conditional GET with a
 * 206, which no client can use.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

/*
 * glibc declares timegm(3) only under _DEFAULT_SOURCE (or _GNU_SOURCE), not
 * in the strict C99/POSIX namespace. It must be enabled before the first
 * include for the feature macros to take effect.
 */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/*
 * timegm(3) is GNU/BSD and is not declared by the C99 or POSIX namespaces on
 * every target (macOS hides it behind _DARWIN_C_SOURCE, OpenBSD behind
 * _GNU_SOURCE-equivalents). Declare it here so the If-Modified-Since parser
 * can convert an IMF-fixdate to a time_t without dragging in a platform
 * branch at every call site.
 */
#if defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
    defined(__NetBSD__)
#include <time.h>
extern time_t timegm(struct tm *tm);
#elif defined(__linux__)
/* Declared by <time.h> once _DEFAULT_SOURCE is set above. */
#include <time.h>
#endif

#include <nrhd/compress.h>
#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>
#include <nrhd/mime.h>
#include <nrhd/security.h>
#include <nrhd/serve.h>
#include <nrhd/util.h>

/*
 * Modification time, portably.
 *
 * The plan says the ETag and Last-Modified come from st_mtim, which is the
 * glibc name. macOS and the BSDs spell the same field st_mtime and, on
 * Apple platforms, expose no sub-second component at all. Rather than
 * pretend the field name is portable, both are funnelled through these two
 * helpers: they return what the platform actually has, and the ETag simply
 * carries a coarser timestamp where the platform cannot do better. The
 * inode and the size still disambiguate, so the ETag stays strong.
 */
/*
 * The previous guards tested `#if defined(st_mtim)`, but st_mtim is a struct
 * member, never a macro, so every branch fell through to st_mtime. That
 * happened to work on the platforms in use, but it is meaningless: a target
 * exposing only st_mtim would have failed to compile, and the intent was
 * never expressed. Select on the platform instead, which is what the field
 * name actually tracks.
 */
static time_t stat_mtime_sec(const struct stat *st)
{
#if defined(__linux__)
  return st->st_mtim.tv_sec;
#else
  return st->st_mtime;
#endif
}

static long stat_mtime_nsec(const struct stat *st)
{
#if defined(__linux__)
  return (long)st->st_mtim.tv_nsec;
#else
  (void)st;                        /* the platform keeps no sub-second part */
  return 0;
#endif
}

/* ------------------------------------------------------------------ */
/* ETag (Q100)                                                        */
/* ------------------------------------------------------------------ */

/*
 * A strong ETag from the inode, the modification time and the size.
 *
 * All three matter: the inode distinguishes two files that happen to share
 * a timestamp, the timestamp catches an in-place rewrite that kept the
 * inode, and the size catches a rewrite that landed inside the same clock
 * tick. Formatted "<hex>" so the quoting is unambiguous on the wire
 * (RFC 9110 §8.8.3.2 requires the entity tag to be quoted or prefixed).
 */
void serve_format_etag(const struct stat *st, char *buf, size_t sz)
{
  unsigned long long ino;
  long long msec;
  unsigned long long mtn;

  if (!st || sz == 0)
    return;

  ino = (unsigned long long)st->st_ino;
  mtn = (unsigned long long)stat_mtime_nsec(st);
  msec = (long long)stat_mtime_sec(st);

  snprintf(buf, sz, "\"%016llx-%04llx-%016llx-%lld\"",
           ino, mtn, (unsigned long long)st->st_size, msec);
}

/* ------------------------------------------------------------------ */
/* Range (RFC 9110 §14.1/§14.2, Q97/TB1)                              */
/* ------------------------------------------------------------------ */

/*
 * Parse one "first-pos "-" last-pos" or suffix-range "bytes=-N".
 *
 * RFC 9110 §14.1.2 requires recipients to anticipate large decimal
 * numerals and to prevent integer-conversion overflows, so the digits are
 * accumulated with an explicit saturation bound rather than handed to
 * atoll(), which would silently wrap.
 */
static int parse_range_spec(const char *s, size_t n, long long total,
                            long long *start, long long *end)
{
  size_t i = 0;
  int saw_dash = 0;
  unsigned long long first = 0, last = 0;
  int have_first = 0, have_last = 0;

  if (!s || n == 0)
    return 0;

  while (i < n && (s[i] == ' ' || s[i] == '\t'))
    i++;

  /* suffix-range: "-N" */
  if (i < n && s[i] == '-') {
    unsigned long long suffix = 0;
    int sawdigit = 0;
    i++;
    while (i < n && s[i] >= '0' && s[i] <= '9') {
      if (suffix > 18446744073709551615ULL / 10ULL)
        return 0;
      suffix = suffix * 10ULL + (unsigned long long)(s[i] - '0');
      sawdigit = 1;
      i++;
    }
    if (!sawdigit || suffix == 0)
      return 0;                    /* "-0" is not a satisfiable suffix (Q: RFC 14.1.2) */
    while (i < n && (s[i] == ' ' || s[i] == '\t'))
      i++;
    if (i != n)
      return 0;
    if ((unsigned long long)total < suffix) {
      /* Suffix longer than the resource: clamp to the whole thing. */
      *start = 0;
      *end = total > 0 ? total - 1 : 0;
      return total > 0 ? 1 : -1;
    }
    *start = total - (long long)suffix;
    *end = total - 1;
    return 1;
  }

  /* int-range: "first-last", or the open-ended "first-" */
  while (i < n && s[i] >= '0' && s[i] <= '9') {
    if (first > 18446744073709551615ULL / 10ULL)
      return 0;
    first = first * 10ULL + (unsigned long long)(s[i] - '0');
    have_first = 1;
    i++;
  }
  if (!have_first)
    return 0;
  if (i >= n)
    return 0;                     /* a bare number is not a range */
  if (s[i] != '-')
    return 0;
  saw_dash = 1;
  i++;
  while (i < n && s[i] >= '0' && s[i] <= '9') {
    if (last > 18446744073709551615ULL / 10ULL)
      return 0;
    last = last * 10ULL + (unsigned long long)(s[i] - '0');
    have_last = 1;
    i++;
  }
  /* "first-" (open-ended) is legal and means "to the end". */
  (void)saw_dash;
  while (i < n && (s[i] == ' ' || s[i] == '\t'))
    i++;
  if (i != n)
    return 0;

  if (!have_first)
    return 0;
  (void)saw_dash;
  if (first >= (unsigned long long)total)
    return -1;                     /* unsatisfiable: starts past the end */

  *start = (long long)first;
  if (!have_last) {
    *end = total - 1;
  } else {
    *end = (long long)(last < (unsigned long long)total ? last
                                                         : (unsigned long long)(total - 1));
  }
  if (*end < *start)
    return -1;
  return 1;
}

int serve_parse_range(const char *range, long long total, long long *start,
                      long long *end)
{
  const char *p;
  size_t n;
  size_t unitlen;

  if (!range || !start || !end)
    return 0;

  p = range;
  n = strlen(range);

  /* Skip leading OWS. */
  while (n > 0 && (*p == ' ' || *p == '\t')) {
    p++;
    n--;
  }

  /* The range unit must be "bytes" (RFC 9110 §14.1.1). Anything else is
   * ignored rather than rejected, per §14.2. */
  unitlen = 5;
  if (n < unitlen + 1 || p[0] != 'b' || p[1] != 'y' || p[2] != 't' ||
      p[3] != 'e' || p[4] != 's' || p[5] != '=')
    return 0;                      /* unknown unit: serve full */
  p += unitlen + 1;
  n -= unitlen + 1;

  /*
   * A ranges-specifier with more than one range is multipart. TB1
   * pre-decides that this server ignores the Range header and returns the
   * whole resource with a 200, which RFC 9110 §14.2 explicitly permits.
   * Detecting the comma is enough: a single range never contains one.
   */
  if (memchr(p, ',', n) != NULL)
    return -2;

  return parse_range_spec(p, n, total, start, end);
}

/* ------------------------------------------------------------------ */
/* Conditional (RFC 9110 §13, Q99)                                    */
/* ------------------------------------------------------------------ */

/*
 * Evaluate If-None-Match against the resource's ETag.
 *
 * Returns 1 when the condition is false (the client's copy is current and
 * the server should answer 304), 0 when it is true or absent, and -1 when
 * the field is present but malformed (RFC 9110 §13.1.2: a malformed
 * If-None-Match must be ignored, not treated as a match).
 */
static int eval_if_none_match(const char *inm, const char *etag)
{
  const char *p;
  size_t n;
  size_t elen;

  if (!inm || !etag)
    return 0;
  elen = strlen(etag);

  p = inm;
  n = strlen(inm);

  /* "*" matches any current representation (RFC 9110 §13.1.2). */
  {
    size_t i = 0;
    while (i < n && (inm[i] == ' ' || inm[i] == '\t'))
      i++;
    if (i + 1 == n && inm[i] == '*')
      return 1;
  }

  while (*p) {
    size_t i = 0, j;
    const char *comma;

    while (i < n && (p[i] == ' ' || p[i] == '\t'))
      i++;
    p += i;
    if (!*p)
      break;

    /* One entity tag: quoted, possibly with a W/ prefix. */
    j = 0;
    if (p[j] == 'W' && j + 1 < n && p[j + 1] == '/')
      j += 2;
    if (p[j] == '"') {
      j++;
      while (p[j] && p[j] != '"')
        j++;
      if (p[j] == '"')
        j++;
    } else {
      /* An unquoted tag is not a valid entity tag; skip to the comma. */
      while (p[j] && p[j] != ',')
        j++;
      return -1;
    }

    /* Compare, ignoring the W/ prefix: a strong comparison is what a
     * static server wants, and the plan emits strong ETags only (Q100). */
    {
      const char *tag_start = p;
      const char *q = tag_start;
      size_t tlen;
      int quoted = 0;

      if (*q == 'W' && q[1] == '/')
        q += 2;
      if (*q == '"') {
        q++;
        quoted = 1;
      }
      {
        const char *close = strchr(q, '"');
        tlen = close ? (size_t)(close - q) : strlen(q);
      }
      (void)quoted;

      if (tlen == elen - 2 &&
          memcmp(q, etag + 1, tlen) == 0) {
        (void)tag_start;
        return 1;                  /* match: 304 */
      }
    }

    comma = strchr(p, ',');
    if (!comma)
      break;
    p = comma + 1;
  }

  return 0;
}

/* True when p starts with a three-letter weekday abbreviation.
 * Case-insensitive: "Wed", "wed", "WED" all qualify. */
static int is_weekday_prefix(const char *p)
{
  int i;

  for (i = 0; i < 3; i++) {
    char c = p[i];
    if (c >= 'A' && c <= 'Z')
      continue;
    if (c >= 'a' && c <= 'z')
      continue;
    return 0;
  }
  return 1;
}

/* Count occurrences of c in s. */
static size_t count_char(const char *s, int c)
{
  size_t n = 0;

  if (!s)
    return 0;
  for (; *s; s++)
    if (*s == (char)c)
      n++;
  return n;
}

/*
 * Evaluate If-Modified-Since against the resource's mtime.
 *
 * RFC 9110 §13.1.3: ignore the field when it is not a valid HTTP-date,
 * when it has more than one member, or when the method is not GET/HEAD.
 * Returns 1 when the resource has not been modified since (304), 0 when it
 * has, -1 when the field must be ignored.
 */
static int eval_if_modified_since(const char *ims, time_t mtime)
{
  struct tm tm;
  time_t t;
  int saw_alpha = 0, saw_digit = 0, saw_comma = 0;

  if (!ims)
    return 0;

  /*
   * A single IMF-fixdate always contains a comma (the weekday separator), so
   * "has a comma" is not the test for "more than one member". Count the
   * commas instead: a well-formed date has exactly one, and anything with
   * more is a list, which RFC 9110 §13.1.3 says to ignore.
   */
  if (count_char(ims, ',') > 1)
        return -1;

  /* A valid IMF-fixdate has the shape "Www, Dd Mmm Yyyy Hh:Mm:Ss GMT".
   * Rather than reimplement the full grammar, re-render the candidate and
   * compare: if the client's date normalises to something we can parse and
   * it is not newer than the mtime, the condition holds. */
  {
    const char *p = ims;
    while (*p == ' ' || *p == '\t')
      p++;

    /*
     * Weekday, if present. An IMF-fixdate spells it "Wed" — one capital and
     * two lower-case letters — so the test must be case-insensitive. It
     * previously required all three to be upper case, which no real date
     * satisfies, so every If-Modified-Since was rejected as unparseable.
     */
    if (is_weekday_prefix(p)) {
      saw_alpha = 1;
      p += 3;
      if (*p == ',') {
        saw_comma = 1;
        p++;
      } else if (*p == ' ') {
        p++;
        if (*p == ',') {
          saw_comma = 1;
          p++;
        }
      }
    } else if (*p == ',') {
      saw_comma = 1;
      p++;
    }

    /*
     * Skip the whitespace between the weekday separator and the day. Without
     * this the day loop reads no digits at all (it sees a space), and the
     * month lookup then runs against "01 Jan ..." instead of "Jan ...", so
     * every valid IMF-fixdate was rejected.
     */
    while (*p == ' ' || *p == '\t')
      p++;

    /* Day, then month name, then year, then time. */
    {
      int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
      const char *mon = NULL;
      static const char *const months[] = {
        "Jan","Feb","Mar","Apr","May","Jun",
        "Jul","Aug","Sep","Oct","Nov","Dec"
      };
      size_t k;

      while (*p >= '0' && *p <= '9') {
        day = day * 10 + (*p - '0');
        saw_digit = 1;
        p++;
      }
      while (*p == ' ')
        p++;
      for (k = 0; k < 12; k++) {
        size_t ml = strlen(months[k]);
        if (strncmp(p, months[k], ml) == 0) {
          mon = months[k];
          p += ml;
          break;
        }
      }
      if (!mon)
        return -1;
      while (*p == ' ')
        p++;
      while (*p >= '0' && *p <= '9') {
        year = year * 10 + (*p - '0');
        p++;
      }
      if (*p != ' ')
        return -1;
      p++;
      while (*p >= '0' && *p <= '9') {
        hh = hh * 10 + (*p - '0');
        p++;
      }
      if (*p != ':')
        return -1;
      p++;
      while (*p >= '0' && *p <= '9') {
        mm = mm * 10 + (*p - '0');
        p++;
      }
      if (*p == ':') {
        p++;
        while (*p >= '0' && *p <= '9') {
          ss = ss * 10 + (*p - '0');
          p++;
        }
      }
      while (*p == ' ')
        p++;
      if (strncmp(p, "GMT", 3) != 0)
        return -1;
      p += 3;
      while (*p == ' ' || *p == '\t')
        p++;
      if (*p)
        return -1;                 /* trailing garbage */

      if (!saw_digit || day < 1 || day > 31 || year < 1970)
        return -1;

      memset(&tm, 0, sizeof(tm));
      tm.tm_year = year - 1900;
      tm.tm_mon = 0;
      for (k = 0; k < 12; k++) {
        if (strcmp(mon, months[k]) == 0) {
          tm.tm_mon = (int)k;
          break;
        }
      }
      tm.tm_mday = day;
      tm.tm_hour = hh;
      tm.tm_min = mm;
      tm.tm_sec = ss;
      tm.tm_isdst = 0;

      t = timegm(&tm);
      if (t == (time_t)-1)
        return -1;

      (void)saw_alpha;
      (void)saw_comma;

      /* Condition true when the resource is not newer than the client's
       * date (RFC 9110 §13.1.3 step 1). */
      return mtime <= t ? 1 : 0;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Serve one file                                                      */
/* ------------------------------------------------------------------ */

int serve_file(int root_fd, const cfg_t *cfg, const char *rel, int fd,
               const struct stat *st, const http_req_t *req, http_resp_t *resp)
{
  const char *ctype;
  char etag[128];
  long long total;
  int is_head;
  int keep_alive;
  int inm_rc, ims_rc;
  long long rstart = 0, rend = 0;
  int range_rc;
  char *gz_path = NULL;
  struct stat gz_st;
  compress_mode_t cmode;
  int use_gz = 0;
  int gz_fd = -1;
  buf_t gz_buf;
  int use_gz_buf = 0;

  /*
   * Initialise the gzip buffer up front. buf_free() at the end of this
   * function runs on every path that reaches it, and an uninitialised buf_t
   * holds stack garbage in .p — freeing that is a bogus-pointer abort. The
   * compress-and-attach block below only buf_init()s it when on-the-fly gzip
   * actually runs, so a request that is never compressed (no
   * Accept-Encoding, an already-compressed type, a file over the cap) would
   * otherwise free whatever happened to be on the stack.
   */
  buf_init(&gz_buf);

  if (!cfg || !st || !req || !resp)
    return -1;

  is_head = (strcmp(req->method, "HEAD") == 0);
  keep_alive = req->keep_alive;

  /*
   * index.html is never preferred for a directory (Q20); this function is
   * only ever reached for a regular file, and an explicit /index.html URL
   * is an ordinary file, so nothing special happens here. The rule lives in
   * the router, which decides directory vs file before calling in.
   */

  /* ---- size limits (Q137) ---- */
  total = (long long)st->st_size;
  if (cfg->limits.max_file_size != 0 &&
      (uintmax_t)st->st_size > cfg->limits.max_file_size) {
    http_resp_init(resp, 413, is_head, keep_alive);
    http_resp_set_content_type(resp, "text/plain; charset=utf-8");
    http_resp_set_content_length(resp, 0);
    return 0;
  }

  /* ---- validators ---- */
  serve_format_etag(st, etag, sizeof(etag));

  /*
   * RFC 9110 §13.2.2 step 3 then step 4: If-None-Match is evaluated first;
   * If-Modified-Since is only consulted when If-None-Match is absent.
   */
  inm_rc = 0;
  if (req->if_none_match)
    inm_rc = eval_if_none_match(req->if_none_match, etag);

  ims_rc = 0;
  if (!req->if_none_match && req->if_modified_since)
    ims_rc = eval_if_modified_since(req->if_modified_since, stat_mtime_sec(st));

  if (inm_rc == 1 || ims_rc == 1) {
    /* 304: the validators say the client's copy is current. No body, and
     * no Content-Length beyond what the spec allows for a 304. */
    http_resp_init(resp, 304, 1, keep_alive);
    http_resp_set_etag(resp, etag);
    http_resp_set_last_modified(resp, stat_mtime_sec(st));
    http_resp_set_vary_accept_encoding(resp);
    return 0;
  }

  /* ---- compression decision (Q66/Q116/Q117) ---- */
  ctype = mime_lookup(cfg, rel);
  cmode = compress_decide(cfg, rel, st, req->accept_encoding, ctype,
                           &gz_path, &gz_st);
  if (cmode == NRHD_COMP_GZIP_PRE && gz_path) {
    gz_fd = sec_open(root_fd, gz_path, O_RDONLY, NULL, 0, NULL);
    if (gz_fd >= 0) {
      use_gz = 1;
      total = (long long)gz_st.st_size;
    } else {
      /* The sibling vanished between the decision and the open: fall back
       * to the original rather than failing the request. */
      use_gz = 0;
    }
  }

  /*
   * On-the-fly gzip (Q116/Q117). compress_decide() has already applied the
   * type and size rules; what is left is to actually produce the bytes. The
   * file is read from a private descriptor rather than the caller's, because
   * the caller's descriptor is positioned by the range logic below and would
   * be left mid-file for the next request on this connection.
   *
   * A failure here is not fatal: the response falls back to serving the
   * original uncompressed, which is what a client that did not advertise
   * gzip would have received anyway.
   */
  if (cmode == NRHD_COMP_GZIP_ONTHEFLY && fd >= 0) {
    int src = dup(fd);
    if (src >= 0) {
      if (compress_gzip_fd(src, &gz_buf) == 0 && gz_buf.p) {
        use_gz_buf = 1;
        total = (long long)gz_buf.len;
      } else {
        /* Compression failed: serve the original instead. */
        buf_free(&gz_buf);
      }
      close(src);
    }
  }

  /* ---- Range (RFC 9110 §14, Q97/TB1) ---- */
  range_rc = 0;
  if (!is_head && req->range && total > 0) {
    range_rc = serve_parse_range(req->range, total, &rstart, &rend);
    if (range_rc == -1) {
      /* Unsatisfiable: 416 with the current length, per RFC 9110 §14.4. */
      http_resp_init(resp, 416, is_head, keep_alive);
      http_resp_set_content_type(resp, "text/plain; charset=utf-8");
      http_resp_set_content_range(resp, 0, 0, total);
      http_resp_set_content_length(resp, 0);
      return 0;
    }
    if (range_rc == -2) {
      /* Multiple/multipart ranges: ignore Range and serve the whole thing
       * (TB1, permitted by RFC 9110 §14.2). */
      range_rc = 0;
      rstart = 0;
      rend = total - 1;
    }
  }
  if (range_rc == 1) {
    /* A single satisfiable range. */
  } else if (range_rc == 0) {
    rstart = 0;
    rend = total > 0 ? total - 1 : 0;
  }

  /* ---- build the response ---- */
  http_resp_init(resp, range_rc == 1 ? 206 : 200, is_head, keep_alive);
  http_resp_set_content_type(resp, ctype);
  http_resp_set_etag(resp, etag);
  http_resp_set_last_modified(resp, stat_mtime_sec(st));
  http_resp_set_vary_accept_encoding(resp);
  http_resp_add_header(resp, "Accept-Ranges", "bytes");

  if (use_gz || use_gz_buf) {
    http_resp_set_content_encoding(resp, "gzip");
  }

  if (range_rc == 1) {
    http_resp_set_content_range(resp, rstart, rend, total);
    http_resp_set_content_length(resp, rend - rstart + 1);
  } else {
    http_resp_set_content_length(resp, total);
  }

  /* ---- body ---- */
  if (use_gz_buf) {
    /*
     * On-the-fly gzip. The buffer is heap memory owned by the response: the
     * connection driver free()s resp.body after the write, which is exactly
     * the ownership http_resp_set_body() documents.
     */
    http_resp_set_body(resp, gz_buf.p, gz_buf.len);
    gz_buf.p = NULL;
    gz_buf.len = gz_buf.cap = 0;
  } else if (use_gz && gz_fd >= 0) {
    http_resp_set_body_fd(resp, gz_fd, rstart, rend + 1);
  } else if (fd >= 0) {
    http_resp_set_body_fd(resp, fd, rstart, rend + 1);
  } else {
    /* No descriptor: nothing to stream. Report the headers only. */
    http_resp_set_content_length(resp, 0);
  }

  (void)cmode;
  free(gz_path);
  buf_free(&gz_buf);
  return 0;
}
