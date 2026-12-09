/*
 * nrhd — src/http_req.c
 * Step 6 HTTP request parser. Strict and smuggling-hardened
 * (RFC 9112 §2/§3/§9; plan Q91/Q92/Q110/Q111/Q112/Q113/Q146..Q152).
 *
 * The parser does no I/O: the transport vertical buffers bytes up to and
 * including the blank line and hands the whole range here. Every limit in
 * cfg->limits is enforced on the buffered range, never after the fact.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdlib.h>
#include <string.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/util.h>

/*
 * Hard ceiling on the decoded, normalized path.
 *
 * Two reasons for the number. First, remove_dot_segments() in src/util.c
 * refuses to touch a string of 8192 bytes or more and leaves it untouched
 * rather than truncating — its documented contract is that the transport
 * layer rejects over-long targets *before* normalization. Second, no
 * realistic static-file server needs a path anywhere near this long, and
 * staying well under PATH_MAX keeps the security layer's component walking
 * trivially bounded. A target that decodes to more than this is a 414.
 */
#define NRHD_PATH_MAX 4096u

/* Defaults used when the caller passes no cfg (tests, --check paths). */
#define DEF_MAX_REQUEST_LINE ((uintmax_t)(16u * 1024u))
#define DEF_MAX_HEADER_BYTES ((uintmax_t)(32u * 1024u))

/* ------------------------------------------------------------------ */
/* Small character predicates                                         */
/* ------------------------------------------------------------------ */

/* RFC 9110 §5.6.2 tchar. Used to validate header field names. */
static int is_tchar(unsigned char c)
{
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9'))
    return 1;
  switch (c) {
  case '!': case '#': case '$': case '%': case '&': case '\'':
  case '*': case '+': case '-': case '.': case '^': case '_':
  case '`': case '|': case '~':
    return 1;
  default:
    return 0;
  }
}

static int is_ows(unsigned char c)
{
  return c == ' ' || c == '\t';
}

/* True when the byte may not appear in a request line or a header value.
 * CR/LF are handled by the line scanner, so only the other control
 * characters and DEL are checked here. A control byte anywhere in the
 * message is a smuggling indicator and is rejected outright (Q111). */
static int is_bad_ctl(unsigned char c)
{
  return c < 0x20 || c == 0x7F;
}

/* Bounded, case-insensitive compare of n bytes. */
static int ci_eq_n(const char *a, const char *b, size_t n)
{
  size_t i;
  for (i = 0; i < n; i++) {
    unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
    if (ca >= 'A' && ca <= 'Z') ca += 32;
    if (cb >= 'A' && cb <= 'Z') cb += 32;
    if (ca != cb)
      return 0;
  }
  return 1;
}

/*
 * True when `want` appears as a whole token in the comma-separated list
 * `list` (RFC 9110 §5.6.1 / §10.5). Case-insensitive. OWS around the
 * separator is tolerated; an empty list is false.
 */
static int has_list_token(const char *list, const char *want)
{
  size_t i = 0, wlen;

  if (!list || !want)
    return 0;
  wlen = strlen(want);

  for (;;) {
    size_t s, e;

    while (list[i] == ' ' || list[i] == '\t' || list[i] == ',')
      i++;
    if (!list[i])
      return 0;

    s = i;
    while (list[i] && list[i] != ',' && !is_ows((unsigned char)list[i]))
      i++;
    e = i;

    if (e - s == wlen && ci_eq_n(list + s, want, wlen))
      return 1;
  }
}

/* ------------------------------------------------------------------ */
/* Line scanner                                                       */
/* ------------------------------------------------------------------ */

/*
 * Find the next line terminator at or after `at`.
 *
 * Returns 1 when a terminator was found (*term receives its offset,
 * *tlen its length), 0 when the buffer ends before a terminator (the
 * caller must read more), and -1 when the terminator is invalid — a bare
 * CR not followed by LF. Rejecting a bare CR is what keeps a CR injected
 * into a header value from being read as a line break by some other
 * parser, which is the whole of RFC 9112 §2.2's smuggling argument.
 */
static int find_term(const char *buf, size_t total, size_t at,
                     size_t *term, size_t *tlen)
{
  size_t i = at;

  while (i < total) {
    if (buf[i] == '\r') {
      if (i + 1 >= total)
        return 0;               /* indeterminate until more bytes arrive */
      if (buf[i + 1] != '\n')
        return -1;               /* bare CR: reject */
      *term = i;
      *tlen = 2;
      return 1;
    }
    if (buf[i] == '\n') {
      *term = i;
      *tlen = 1;
      return 1;
    }
    i++;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Numeric parsing                                                    */
/* ------------------------------------------------------------------ */

/*
 * Parse a non-negative decimal integer of exactly n bytes into *out.
 * Surrounding OWS is tolerated (RFC 9110 §5.6.1 allows it around a
 * field value's digits). Returns -1 on any non-digit, on trailing
 * garbage, or on overflow past LLONG_MAX.
 */
static int parse_ll(const char *s, size_t n, long long *out)
{
  unsigned long long v = 0;
  size_t i = 0;
  int saw = 0;

  if (!s || !out)
    return -1;
  while (i < n && is_ows((unsigned char)s[i]))
    i++;
  while (i < n && s[i] >= '0' && s[i] <= '9') {
    unsigned long long d = (unsigned long long)(s[i] - '0');
    if (v > (18446744073709551615ULL - d) / 10ULL)
      return -1;                 /* overflow */
    v = v * 10ULL + d;
    saw = 1;
    i++;
  }
  while (i < n && is_ows((unsigned char)s[i]))
    i++;
  if (!saw || i != n)
    return -1;
  if (v > 9223372036854775807ULL)
    return -1;
  *out = (long long)v;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Result plumbing                                                    */
/* ------------------------------------------------------------------ */

static void req_clear(http_req_t *r)
{
  if (!r)
    return;
  free(r->target);
  free(r->query);
  free(r->path_raw);
  free(r->path);
  r->target = r->query = r->path_raw = r->path = NULL;
  if (r->headers) {
    size_t i;
    for (i = 0; i < r->nheaders; i++) {
      free(r->headers[i].name);
      free(r->headers[i].value);
    }
    free(r->headers);
    r->headers = NULL;
    r->nheaders = 0;
  }
}

void http_req_free(http_req_t *r)
{
  if (!r)
    return;
  req_clear(r);
  free(r);
}

/* ------------------------------------------------------------------ */
/* Lookup / keep-alive                                               */
/* ------------------------------------------------------------------ */

const char *http_req_header(const http_req_t *r, const char *name)
{
  size_t i;
  size_t nlen;

  if (!r || !name)
    return NULL;
  nlen = strlen(name);
  for (i = 0; i < r->nheaders; i++) {
    size_t hlen = strlen(r->headers[i].name);
    if (hlen == nlen && ci_eq_n(r->headers[i].name, name, nlen))
      return r->headers[i].value;
  }
  return NULL;
}

/*
 * RFC 9112 §9.3. `close` always wins over `keep-alive`; otherwise the
 * version default applies (HTTP/1.1 persistent, HTTP/1.0 not).
 */
int http_req_wants_keepalive(const http_req_t *r)
{
  const char *conn;

  if (!r)
    return 0;

  conn = http_req_header(r, "Connection");
  if (conn) {
    if (has_list_token(conn, "close"))
      return 0;
    if (has_list_token(conn, "keep-alive"))
      return 1;
  }

  if (strcmp(r->version, "HTTP/1.1") == 0)
    return 1;
  if (strcmp(r->version, "HTTP/1.0") == 0)
    return 0;

  /* HTTP/0.9 or a version we do not speak: never keep the connection. */
  return 0;
}

/* ------------------------------------------------------------------ */
/* Block-end discovery                                               */
/* ------------------------------------------------------------------ */

long http_req_block_end(const char *buf, size_t total)
{
  size_t i = 0;
  size_t term, tlen;
  int rc;

  if (!buf)
    return -1;

  for (;;) {
    rc = find_term(buf, total, i, &term, &tlen);
    if (rc < 0)
      return -1;                 /* invalid terminator: caller rejects */
    if (rc == 0)
      return -1;                 /* incomplete: caller reads more */

    /* A zero-length line is the blank line that ends the header block. */
    if (term == i)
      return (long)(term + tlen);

    i = term + tlen;
    if (i >= total)
      return -1;
  }
}

/* ------------------------------------------------------------------ */
/* Request line                                                      */
/* ------------------------------------------------------------------ */

/*
 * Parse "method SP request-target SP HTTP/version" from the n bytes
 * starting at `s`. On success fills method/target/version/major_minor and
 * returns 0. Any deviation from the strict grammar is -1 (Q113: origin
 * form only, no OWS, exactly three tokens).
 */
static int parse_request_line(const char *s, size_t n, http_req_t *r)
{
  size_t i = 0, j, mlen, tlen, vlen;

  /* method */
  j = i;
  while (j < n && s[j] != ' ')
    j++;
  if (j == i || j >= n)
    return -1;                   /* empty method, or no SP */
  mlen = j - i;
  if (mlen > NRHD_MAX_METHOD)
    return -1;
  for (j = i; j < i + mlen; j++) {
    if (!is_tchar((unsigned char)s[j]))
      return -1;                 /* method must be a token */
    r->method[j - i] = s[j];
  }
  r->method[mlen] = '\0';
  i = j + 1;

  /* request-target */
  j = i;
  while (j < n && s[j] != ' ')
    j++;
  if (j == i || j >= n)
    return -1;                   /* empty target, or no SP */
  tlen = j - i;

  /* HTTP-version */
  vlen = n - j - 1;
  if (vlen >= sizeof(r->version))
    return -1;
  memcpy(r->version, s + j + 1, vlen);
  r->version[vlen] = '\0';

  if (strcmp(r->version, "HTTP/1.1") == 0) {
    r->major_minor = 1.1f;
  } else if (strcmp(r->version, "HTTP/1.0") == 0) {
    r->major_minor = 1.0f;
  } else {
    /* Only 1.0 and 1.1 are spoken. An upgrade to HTTP/2 would arrive as a
     * connection-preface, not as a request line, so rejecting anything
     * else here is safe and keeps the version grammar strict. */
    return -1;
  }

  /*
   * The target is stored raw (query included) and validated by
   * normalize_target() below, which is where the origin-form-only rule
   * (Q113) lives so that the same checks cover the decoded form too.
   */
  r->target = xmalloc(tlen + 1);
  if (!r->target)
    return -1;
  memcpy(r->target, s + i, tlen);
  r->target[tlen] = '\0';

  (void)mlen;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Target normalization                                              */
/* ------------------------------------------------------------------ */

/*
 * Strip a run of trailing '.' from every component of `path` (Q150).
 * Windows treats "foo." and "foo" as the same name; serving both would let
 * a denylist or a cached entry be bypassed by appending a dot.
 *
 * The dots are removed by shifting the remainder of the string left over
 * the hole, rather than by writing NULs: a NUL in the middle would end the
 * string as far as every later step is concerned and silently discard the
 * rest of the path. Returns 1 when anything changed.
 */
static int strip_trailing_dots(char *path)
{
  size_t n = strlen(path);
  size_t out = 0;   /* write cursor */
  size_t in = 0;    /* read cursor */
  int changed = 0;

  while (in < n) {
    size_t comp = in;      /* first byte of this component */
    size_t end;
    size_t keep;

    /* Extent of the component: up to the next '/' or the end of string. */
    end = in;
    while (end < n && path[end] != '/')
      end++;

    /* How much of the component survives: everything before a run of
     * trailing dots. */
    keep = end;
    while (keep > comp && path[keep - 1] == '.') {
      keep--;
      changed = 1;
    }

    /* Copy the surviving bytes of this component. */
    if (keep > comp) {
      memmove(path + out, path + comp, keep - comp);
      out += keep - comp;
    }

    /* Carry the '/' that terminated the component, if there was one. */
    if (end < n) {
      path[out++] = '/';
      in = end + 1;
    } else {
      in = end;
    }
  }

  path[out] = '\0';
  return changed;
}

/*
 * Turn the raw origin-form target into the decoded, normalized path that
 * the security layer consumes.
 *
 * Order follows plan Step 6: percent-decode (Q92) -> remove_dot_segments
 * (Q91) -> NFC (Q146) -> strip a trailing dot per component (Q150) ->
 * reject NUL (Q147). remove_dot_segments is run a second time after the
 * dot-stripping, because stripping can turn a component into "." or ".."
 * (for example "/a/..." -> "/a/.." -> "/"), and those must never survive
 * into the resolved path.
 *
 * Returns NRHD_REQ_OK on success with *out_path set, or an error code.
 */
static http_req_err_t normalize_target(http_req_t *r)
{
  const char *raw = r->target;
  size_t rawlen, i, cut;
  char *dec = NULL, *nfc = NULL;

  rawlen = strlen(raw);

  /* Origin form only (Q113). An absolute-form or asterisk target means the
   * client is talking to us as a proxy, which a static origin server is
   * not; "//host" is the protocol-relative form and is a known smuggling
   * vector, so it is rejected too. */
  if (rawlen == 0 || raw[0] != '/')
    return NRHD_REQ_EBAD;
  if (rawlen >= 2 && raw[1] == '/')
    return NRHD_REQ_EBAD;

  /* Control bytes in the raw target: reject before any decoding, so that
   * neither a raw NUL (Q147) nor a stray CR/LF/TAB can reach the file
   * system or the log. */
  for (i = 0; i < rawlen; i++) {
    if (is_bad_ctl((unsigned char)raw[i]))
      return NRHD_REQ_EBAD;
  }

  /*
   * A fragment must not be sent in a request target (RFC 9110 §7.1). If
   * one arrives, everything from '#' on is not part of the path. A literal
   * '#' in a real filename is always sent as %23, so this cannot swallow a
   * legitimate character.
   */
  cut = rawlen;
  for (i = 0; i < rawlen; i++) {
    if (raw[i] == '#') {
      cut = i;
      break;
    }
  }

  /* Split off the query. The query is kept raw: the autoindex and archive
   * layers parse ?sort=/?order=/?archive= themselves. */
  {
    size_t q = cut;
    for (i = 0; i < cut; i++) {
      if (raw[i] == '?') {
        q = i;
        break;
      }
    }
    if (q < cut) {
      size_t qlen = cut - q - 1;
      r->query = xmalloc(qlen + 1);
      if (!r->query)
        return NRHD_REQ_EBAD;
      memcpy(r->query, raw + q + 1, qlen);
      r->query[qlen] = '\0';
      cut = q;
    }
  }

  /* path_raw is the percent-encoded path exactly as received. */
  r->path_raw = xmalloc(cut + 1);
  if (!r->path_raw)
    return NRHD_REQ_EBAD;
  memcpy(r->path_raw, raw, cut);
  r->path_raw[cut] = '\0';

  /*
   * Percent-decode. url_decode() returns NULL for a malformed %XX and for
   * a %00, which covers Q92 and half of Q147; the other half (a raw NUL in
   * the target) was already rejected by the control-byte scan above.
   */
  dec = url_decode(r->path_raw, NULL);
  if (!dec)
    return NRHD_REQ_EBAD;

  if (strlen(dec) >= NRHD_PATH_MAX) {
    free(dec);
    return NRHD_REQ_ELINE;       /* 414: the URI is too long to serve */
  }

  /* A decoded NUL must be impossible; assert the invariant anyway. */
  if (memchr(dec, '\0', strlen(dec)) != NULL) {
    free(dec);
    return NRHD_REQ_EBAD;
  }

  remove_dot_segments(dec);

  if (strip_trailing_dots(dec))
    remove_dot_segments(dec);

  nfc = nfc_normalize(dec);
  free(dec);
  if (!nfc)
    return NRHD_REQ_EBAD;

  if (nfc[0] == '\0') {
    /* Normalized away entirely: that is the root. */
    free(nfc);
    nfc = xstrdup("/");
    if (!nfc)
      return NRHD_REQ_EBAD;
  }

  r->path = nfc;
  return NRHD_REQ_OK;
}

/* ------------------------------------------------------------------ */
/* Header block                                                      */
/* ------------------------------------------------------------------ */

/* One header line, split into name and value. Both are freshly allocated. */
typedef struct {
  char *name;
  char *value;
} hline_t;

static void hline_free(hline_t *h)
{
  if (!h)
    return;
  free(h->name);
  free(h->value);
  h->name = h->value = NULL;
}

/*
 * Split one header line into name and value.
 *
 * The grammar is "name ":" OWS value OWS" with no room for anything else:
 * a name that is not a bare token, a missing colon, or a control byte in
 * either half is rejected. An empty value is legal (Q152) — "Host:" and
 * "Host: " both yield an empty string, not a missing field.
 */
static int parse_header_line(const char *s, size_t n, hline_t *h)
{
  size_t i = 0, j, nlen, vstart, vend;

  memset(h, 0, sizeof(*h));

  j = i;
  while (j < n && s[j] != ':')
    j++;
  if (j >= n)
    return -1;                   /* no colon: not a field line */

  nlen = j - i;
  if (nlen == 0 || nlen > NRHD_MAX_HEADER_NAME)
    return -1;
  for (j = 0; j < nlen; j++) {
    if (!is_tchar((unsigned char)s[j]))
      return -1;
    if (is_bad_ctl((unsigned char)s[j]))
      return -1;
  }

  h->name = xmalloc(nlen + 1);
  if (!h->name)
    return -1;
  memcpy(h->name, s, nlen);
  h->name[nlen] = '\0';

  /* Value: everything after the colon, minus surrounding OWS. */
  i = j + 1;
  while (i < n && is_ows((unsigned char)s[i]))
    i++;
  vstart = i;
  vend = n;
  while (vend > vstart && is_ows((unsigned char)s[vend - 1]))
    vend--;

  for (i = vstart; i < vend; i++) {
    if (is_bad_ctl((unsigned char)s[i]))
      return -1;
  }

  h->value = xmalloc(vend - vstart + 1);
  if (!h->value)
    return -1;
  memcpy(h->value, s + vstart, vend - vstart);
  h->value[vend - vstart] = '\0';

  return 0;
}

/* ------------------------------------------------------------------ */
/* Public entry point                                                */
/* ------------------------------------------------------------------ */

http_req_err_t http_req_parse(const char *buf, size_t total, const cfg_t *cfg,
                              http_req_t **out)
{
  http_req_t *r = NULL;
  uintmax_t max_line, max_hdr, max_file;
  size_t i = 0, line_end = 0, line_tlen = 0, hdr_bytes = 0;
  int rc, n_host = 0, n_cl = 0, n_range = 0, n_range_conflict = 0;
  int have_te = 0;
  long long cl_val = -1;
  http_req_err_t err = NRHD_REQ_OK;

  if (out)
    *out = NULL;
  if (!buf || !out)
    return NRHD_REQ_EBAD;

  max_line = cfg ? cfg->limits.max_request_line : DEF_MAX_REQUEST_LINE;
  max_hdr = cfg ? cfg->limits.max_header_bytes : DEF_MAX_HEADER_BYTES;
  max_file = cfg ? cfg->limits.max_file_size : 0;
  if (max_line == 0)
    max_line = DEF_MAX_REQUEST_LINE;
  if (max_hdr == 0)
    max_hdr = DEF_MAX_HEADER_BYTES;

  r = xcalloc(1, sizeof(*r));
  if (!r)
    return NRHD_REQ_EBAD;
  r->content_length = -1;
  r->body_len = 0;
  r->keep_alive = 0;
  r->peer[0] = '\0';

  /* ---- request line ---- */
  rc = find_term(buf, total, 0, &line_end, &line_tlen);
  if (rc <= 0) {
    /* Incomplete or invalid. The caller only hands us a complete block, so
     * this is a malformed first line. */
    http_req_free(r);
    return NRHD_REQ_EBAD;
  }
  if ((uintmax_t)(line_end + line_tlen) > max_line) {
    http_req_free(r);
    return NRHD_REQ_ELINE;       /* 414 (Q108) */
  }
  if (memchr(buf, '\0', line_end + line_tlen) != NULL) {
    http_req_free(r);
    return NRHD_REQ_EBAD;        /* NUL in the request line (Q147) */
  }
  if (parse_request_line(buf, line_end, r) != 0) {
    http_req_free(r);
    return NRHD_REQ_EBAD;
  }

  i = line_end + line_tlen;

  /* ---- header fields ---- */
  for (;;) {
    size_t term, tlen, lsz;
    hline_t h;

    rc = find_term(buf, total, i, &term, &tlen);
    if (rc < 0) {
      err = NRHD_REQ_EBAD;        /* bare CR: reject */
      break;
    }
    if (rc == 0) {
      err = NRHD_REQ_EBAD;        /* no blank line: truncated request */
      break;
    }

    lsz = term - i;
    if (lsz == 0) {
      /* The blank line: the header block ends just past it. */
      break;
    }

    /* obs-fold (Q111): a continuation line starts with SP or HTAB. There
     * is no folding in this server — it is a smuggling vector and the plan
     * rejects it outright. */
    if (is_ows((unsigned char)buf[i])) {
      err = NRHD_REQ_EBAD;
      break;
    }

    hdr_bytes += lsz + tlen;
    if (hdr_bytes > max_hdr) {
      err = NRHD_REQ_EHEADERS;    /* 414 (plan Step 9) */
      break;
    }

    if (parse_header_line(buf + i, lsz, &h) != 0) {
      err = NRHD_REQ_EBAD;
      break;
    }

    /* NUL anywhere inside the header block is an attack, not a field. */
    if (memchr(buf + i, '\0', lsz) != NULL) {
      hline_free(&h);
      err = NRHD_REQ_EBAD;
      break;
    }

    /* Store the field. */
    if (r->nheaders + 1 > SIZE_MAX / sizeof(*r->headers)) {
      hline_free(&h);
      err = NRHD_REQ_EBAD;
      break;
    }
    {
      http_header_t *nh = realloc(r->headers, (r->nheaders + 1) * sizeof(*nh));
      if (!nh) {
        hline_free(&h);
        err = NRHD_REQ_EBAD;
        break;
      }
      r->headers = nh;
      r->headers[r->nheaders].name = h.name;
      r->headers[r->nheaders].value = h.value;
      r->nheaders++;
    }

    /* ---- field-specific rules ---- */
    if (str_casecmp(h.name, "Transfer-Encoding") == 0) {
      /* Any Transfer-Encoding on a request is rejected (Q110). We never
       * chunk, and neither does the proxy in front of us. */
      have_te = 1;
    } else if (str_casecmp(h.name, "Content-Length") == 0) {
      long long v;
      n_cl++;
      if (parse_ll(h.value, strlen(h.value), &v) != 0) {
        /* Malformed or negative: ambiguous, so ambiguous. */
        cl_val = -1;
      } else if (n_cl == 1) {
        cl_val = v;
      } else if (cl_val != v) {
        /* Conflicting duplicates (Q110). */
        cl_val = -2;
      }
    } else if (str_casecmp(h.name, "Host") == 0) {
      n_host++;
    } else if (str_casecmp(h.name, "Range") == 0) {
      /*
       * Range is uniqueness-checked for the same reason Content-Length is:
       * two Range fields would make the origin and any intermediary in
       * front of it disagree about which bytes the response covers.
       */
      if (n_range++ > 0)
        n_range_conflict = 1;
    }

    i = term + tlen;
    if (i >= total) {
      err = NRHD_REQ_EBAD;
      break;
    }
  }

  if (err != NRHD_REQ_OK) {
    req_clear(r);
    free(r);
    if (out)
      *out = NULL;
    return err;
  }

  /* ---- cross-field validation ---- */

  if (have_te) {
    req_clear(r);
    free(r);
    return NRHD_REQ_EBAD;         /* Q110 */
  }

  if (n_host > 1) {
    req_clear(r);
    free(r);
    return NRHD_REQ_EBAD;        /* Q151 */
  }

  if (n_cl > 1 && cl_val == -2) {
    req_clear(r);
    free(r);
    return NRHD_REQ_EBAD;        /* Q110: conflicting Content-Length */
  }

  if (n_range_conflict) {
    req_clear(r);
    free(r);
    return NRHD_REQ_EBAD;        /* duplicate Range: ambiguous bytes */
  }

  /* Host is required in HTTP/1.1 (Q112). HTTP/1.0 predates it. */
  if (strcmp(r->version, "HTTP/1.1") == 0 && n_host == 0) {
    req_clear(r);
    free(r);
    return NRHD_REQ_EBAD;
  }

  if (cl_val >= 0) {
    r->content_length = cl_val;
    /*
     * The plan's decision for a static server is that no handler reads a
     * request body, so a body on GET/HEAD is ignored. It is still *drained*
     * by the transport layer, because leaving it in the socket would desync
     * the next pipelined request on a keep-alive connection.
     *
     * An absurdly large Content-Length is refused as a DoS measure: a static
     * origin has no use for a body of that size, and refusing it here is
     * cheaper than reading it. max_file_size is the only configured bound
     * on request size, and 0 means unlimited, in which case the only bound
     * is what a 64-bit length can express.
     */
    if (max_file != 0 && (uintmax_t)cl_val > max_file) {
      req_clear(r);
      free(r);
      return NRHD_REQ_ETOOBIG;    /* 413 */
    }
    if (cl_val > (long long)0x7FFFFFFFFFFFFFFFLL / 4) {
      req_clear(r);
      free(r);
      return NRHD_REQ_EBAD;
    }
    r->body_len = cl_val;
  }

  /* ---- target ---- */
  err = normalize_target(r);
  if (err != NRHD_REQ_OK) {
    req_clear(r);
    free(r);
    return err;
  }

  /* ---- extracted fields ---- */
  r->host = http_req_header(r, "Host");
  r->range = http_req_header(r, "Range");
  r->if_none_match = http_req_header(r, "If-None-Match");
  r->if_modified_since = http_req_header(r, "If-Modified-Since");
  r->accept_encoding = http_req_header(r, "Accept-Encoding");
  r->connection = http_req_header(r, "Connection");
  r->keep_alive = http_req_wants_keepalive(r);

  if (out)
    *out = r;
  return NRHD_REQ_OK;
}
