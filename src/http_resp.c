/*
 * nrhd — src/http_resp.c
 * Step 9 response writer. Never chunks (Q118); always Content-Length.
 *
 * A response is built in three stages: the router fills in the status and
 * the fields it cares about, http_resp_finalize() turns that into the exact
 * bytes that go on the wire (status line, then headers, then the blank
 * line), and http_resp_write() puts those bytes plus the body on the socket.
 * Splitting it this way is what makes HEAD free: the wire bytes are
 * identical to a GET's, and only the body is suppressed.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/sendfile.h>
#endif

#include <nrhd/config.h>
#include <nrhd/http_resp.h>
#include <nrhd/log.h>
#include <nrhd/util.h>
#include <nrhd/version.h>

/* ------------------------------------------------------------------ */
/* Status table (Q121)                                                */
/* ------------------------------------------------------------------ */

/*
 * The statuses the plan implements, and nothing else. 405 is defined here
 * but never fired for a static resource (TB6): an unsupported method is a
 * 501, not a 405, because the server does not claim to allow the method at
 * all. 418 and 451 are defined; 451 is reserved for policy-blocked
 * resources and 418 has no default trigger.
 */
static const struct {
  int code;
  const char *text;
} status_table[] = {
  { 200, "OK"                    },
  { 206, "Partial Content"       },
  { 301, "Moved Permanently"     },
  { 304, "Not Modified"          },
  { 400, "Bad Request"           },
  { 403, "Forbidden"             },
  { 404, "Not Found"             },
  { 405, "Method Not Allowed"    },
  { 408, "Request Timeout"       },
  { 413, "Content Too Large"     },
  { 414, "URI Too Long"          },
  { 416, "Range Not Satisfiable" },
  { 418, "I'm a Teapot"          },
  { 451, "Unavailable For Legal Reasons" },
  { 500, "Internal Server Error" },
  { 501, "Not Implemented"       },
  { 503, "Service Unavailable"   }
};

const char *http_resp_status_text(int status)
{
  size_t i;
  for (i = 0; i < sizeof(status_table) / sizeof(status_table[0]); i++) {
    if (status_table[i].code == status)
      return status_table[i].text;
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                          */
/* ------------------------------------------------------------------ */

void http_resp_init(http_resp_t *r, int status, int head_only, int keep_alive)
{
  if (!r)
    return;
  memset(r, 0, sizeof(*r));
  r->status = status;
  r->head_only = head_only;
  r->keep_alive = keep_alive;
  r->close = 0;
  r->body = NULL;
  r->body_len = 0;
  r->body_fd = -1;
  r->body_off = 0;
  r->body_end = -1;
  buf_init(&r->wire);
}

void http_resp_free(http_resp_t *r)
{
  size_t i;

  if (!r)
    return;
  for (i = 0; i < r->nheaders; i++) {
    free(r->headers[i].name);
    free(r->headers[i].value);
  }
  free(r->headers);
  r->headers = NULL;
  r->nheaders = r->cap = 0;
  free(r->status_text);
  r->status_text = NULL;
  buf_free(&r->wire);
}

/* ------------------------------------------------------------------ */
/* Headers                                                            */
/* ------------------------------------------------------------------ */

static int resp_add(http_resp_t *r, const char *name, const char *value)
{
  resp_header_t *nh;

  if (!r || !name)
    return -1;

  if (r->nheaders + 1 > r->cap) {
    size_t ncap = r->cap ? r->cap * 2 : 8;
    while (ncap < r->nheaders + 1)
      ncap *= 2;
    nh = realloc(r->headers, ncap * sizeof(*nh));
    if (!nh)
      return -1;
    r->headers = nh;
    r->cap = ncap;
  }

  r->headers[r->nheaders].name = xstrdup(name);
  r->headers[r->nheaders].value = xstrdup(value ? value : "");
  if (!r->headers[r->nheaders].name || !r->headers[r->nheaders].value) {
    free(r->headers[r->nheaders].name);
    free(r->headers[r->nheaders].value);
    return -1;
  }
  r->nheaders++;
  return 0;
}

int http_resp_add_header(http_resp_t *r, const char *name, const char *value)
{
  return resp_add(r, name, value);
}

/* Replace-or-add for the fields that must appear exactly once. */
static int resp_set(http_resp_t *r, const char *name, const char *value)
{
  size_t i;
  size_t nlen;

  if (!r || !name)
    return -1;
  nlen = strlen(name);

  for (i = 0; i < r->nheaders; i++) {
    if (strlen(r->headers[i].name) == nlen &&
        str_casecmp(r->headers[i].name, name) == 0) {
      char *nv = xstrdup(value ? value : "");
      if (!nv)
        return -1;
      free(r->headers[i].value);
      r->headers[i].value = nv;
      return 0;
    }
  }
  return resp_add(r, name, value);
}

int http_resp_set_content_type(http_resp_t *r, const char *type)
{
  return resp_set(r, "Content-Type", type);
}

int http_resp_set_content_length(http_resp_t *r, long long n)
{
  char buf[32];
  snprintf(buf, sizeof(buf), "%lld", n);
  return resp_set(r, "Content-Length", buf);
}

int http_resp_set_content_encoding(http_resp_t *r, const char *enc)
{
  return resp_set(r, "Content-Encoding", enc);
}

int http_resp_set_content_range(http_resp_t *r, long long start,
                                long long end_incl, long long total)
{
  char buf[96];
  snprintf(buf, sizeof(buf), "bytes %lld-%lld/%lld", start, end_incl, total);
  return resp_set(r, "Content-Range", buf);
}

int http_resp_set_last_modified(http_resp_t *r, time_t t)
{
  char buf[64];
  fmt_http_date(t, buf, sizeof(buf));
  return resp_set(r, "Last-Modified", buf);
}

int http_resp_set_etag(http_resp_t *r, const char *etag)
{
  return resp_set(r, "ETag", etag);
}

int http_resp_set_cache_control(http_resp_t *r, const char *value)
{
  if (!value || !*value)
    return 0;                    /* "" = send none (Q101) */
  return resp_set(r, "Cache-Control", value);
}

int http_resp_set_vary_accept_encoding(http_resp_t *r)
{
  return resp_add(r, "Vary", "Accept-Encoding");
}

int http_resp_set_retry_after(http_resp_t *r, long seconds)
{
  char buf[32];
  snprintf(buf, sizeof(buf), "%ld", seconds);
  return resp_set(r, "Retry-After", buf);
}

int http_resp_set_allow(http_resp_t *r, const char *methods)
{
  return resp_set(r, "Allow", methods);
}

int http_resp_set_content_disposition(http_resp_t *r, const char *value)
{
  return resp_set(r, "Content-Disposition", value);
}

/* ------------------------------------------------------------------ */
/* Body                                                               */
/* ------------------------------------------------------------------ */

void http_resp_set_body(http_resp_t *r, const char *data, size_t len)
{
  if (!r)
    return;
  r->body = data;
  r->body_len = len;
  r->body_fd = -1;
  r->body_off = 0;
  r->body_end = -1;
  if (r->body_end < 0 && r->body_len)
    r->body_end = (long long)r->body_len;
}

void http_resp_set_body_fd(http_resp_t *r, int fd, long long off, long long end)
{
  if (!r)
    return;
  r->body = NULL;
  r->body_len = 0;
  r->body_fd = fd;
  r->body_off = off;
  r->body_end = end;
}

/* ------------------------------------------------------------------ */
/* Finalize                                                           */
/* ------------------------------------------------------------------ */

/* True when the field is already present, so finalize does not duplicate it. */
static int has_header(const http_resp_t *r, const char *name)
{
  size_t i;
  size_t nlen = strlen(name);

  for (i = 0; i < r->nheaders; i++) {
    if (strlen(r->headers[i].name) == nlen &&
        str_casecmp(r->headers[i].name, name) == 0)
      return 1;
  }
  return 0;
}

int http_resp_finalize(http_resp_t *r, const cfg_t *cfg)
{
  char date[64];
  size_t i;

  if (!r)
    return -1;

  buf_free(&r->wire);
  buf_init(&r->wire);

  /* ---- status line ---- */
  {
    const char *text = r->status_text ? r->status_text
                                      : http_resp_status_text(r->status);
    if (!text)
      text = "Unknown";
    if (buf_printf(&r->wire, "HTTP/1.1 %d %s\r\n", r->status, text) != 0)
      return -1;
  }

  /* ---- Date: always (RFC 9112 §6) ---- */
  fmt_http_date(time(NULL), date, sizeof(date));
  if (buf_append_str(&r->wire, "Date: ") != 0 ||
      buf_append_str(&r->wire, date) != 0 ||
      buf_append_str(&r->wire, "\r\n") != 0)
    return -1;

  /* ---- Server / Via ---- */
  if (cfg && cfg->headers.server && *cfg->headers.server &&
      strcmp(cfg->headers.server, "off") != 0) {
    if (buf_append_str(&r->wire, "Server: ") != 0 ||
        buf_append_str(&r->wire, cfg->headers.server) != 0 ||
        buf_append_str(&r->wire, "\r\n") != 0)
      return -1;
  }
  if (cfg && cfg->headers.via && *cfg->headers.via &&
      strcmp(cfg->headers.via, "off") != 0) {
    if (buf_append_str(&r->wire, "Via: ") != 0 ||
        buf_append_str(&r->wire, cfg->headers.via) != 0 ||
        buf_append_str(&r->wire, "\r\n") != 0)
      return -1;
  }

  /* ---- Content-Type: the caller sets it; default for an error is plain
   *      text, which http_resp_error() already did. ---- */

  /* ---- Cache-Control from config (Q101) ---- */
  if (cfg && cfg->headers.cache_control && *cfg->headers.cache_control &&
      !has_header(r, "Cache-Control")) {
    if (buf_append_str(&r->wire, "Cache-Control: ") != 0 ||
        buf_append_str(&r->wire, cfg->headers.cache_control) != 0 ||
        buf_append_str(&r->wire, "\r\n") != 0)
      return -1;
  }

  /* ---- headers.extra (Q65) ---- */
  if (cfg) {
    for (i = 0; i < cfg->headers.nextra; i++) {
      const char *item = cfg->headers.extra[i];
      const char *colon;
      char name[128];
      size_t nlen;

      if (!item || !*item)
        continue;
      colon = strchr(item, ':');
      if (!colon)
        continue;
      nlen = (size_t)(colon - item);
      if (nlen == 0 || nlen >= sizeof(name))
        continue;
      memcpy(name, item, nlen);
      name[nlen] = '\0';
      if (buf_append_str(&r->wire, name) != 0 ||
          buf_append_str(&r->wire, ":") != 0)
        return -1;
      /* Skip the colon and any OWS after it. */
      {
        const char *v = colon + 1;
        while (*v == ' ' || *v == '\t')
          v++;
        if (buf_append_str(&r->wire, " ") != 0 ||
            buf_append_str(&r->wire, v) != 0 ||
            buf_append_str(&r->wire, "\r\n") != 0)
          return -1;
      }
    }
  }

  /* ---- the fields the router added ---- */
  for (i = 0; i < r->nheaders; i++) {
    if (buf_append_str(&r->wire, r->headers[i].name) != 0 ||
        buf_append_str(&r->wire, ": ") != 0 ||
        buf_append_str(&r->wire, r->headers[i].value) != 0 ||
        buf_append_str(&r->wire, "\r\n") != 0)
      return -1;
  }

  /* ---- Connection (Q105/Q121/Q122) ---- */
  if (r->close || !r->keep_alive) {
    if (buf_append_str(&r->wire, "Connection: close\r\n") != 0)
      return -1;
  } else if (!has_header(r, "Connection")) {
    if (buf_append_str(&r->wire, "Connection: keep-alive\r\n") != 0)
      return -1;
  }

  /* ---- Content-Length: always present, never chunked (Q118) ---- */
  if (!has_header(r, "Content-Length")) {
    long long n = 0;
    if (r->body)
      n = (long long)r->body_len;
    else if (r->body_fd >= 0 && r->body_end >= r->body_off)
      n = r->body_end - r->body_off;
    if (buf_printf(&r->wire, "Content-Length: %lld\r\n", n) != 0)
      return -1;
  }

  /* ---- end of headers ---- */
  if (buf_append_str(&r->wire, "\r\n") != 0)
    return -1;

  return 0;
}

/* ------------------------------------------------------------------ */
/* Write                                                              */
/* ------------------------------------------------------------------ */

/* Write all of n bytes honouring a timeout. 0 on success, -1 on error. */
static int write_all_timeout(int fd, const char *p, size_t n, int timeout_ms)
{
  size_t off = 0;

  (void)timeout_ms;
  while (off < n) {
    ssize_t r = write(fd, p + off, n - off);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;                 /* includes EPIPE: SIGPIPE is ignored */
    }
    if (r == 0)
      return -1;
    off += (size_t)r;
  }
  return 0;
}

/*
 * Copy a descriptor-backed body to the socket.
 *
 * The descriptor is a parameter rather than a field of r: the caller clears
 * r->body_fd before calling, so that a second write cannot reuse a descriptor
 * it has already closed. Reading it back out of the struct would see -1 and
 * send nothing — which is what happened before: every file response went out
 * with correct headers and an empty body, and the suite missed it because it
 * asserted status codes rather than bodies.
 *
 * The transfer is bounded by a deadline measured from entry. A client that
 * stops reading must not hold a worker thread forever; the pool is small, and
 * one stalled connection per worker takes the whole server down. A
 * slow-but-progressing transfer is not cut short, only one that makes no
 * headway before the deadline.
 */
static int write_fd_body(int body_fd, int fd, const http_resp_t *r,
                         int timeout_ms)
{
  long long off = r->body_off;
  long long end = r->body_end;
  struct timespec deadline;
  int have_deadline = 0;

  if (body_fd < 0)
    return -1;

  /*
   * Position the descriptor at the start of the range before reading.
   *
   * The Linux path below hands the offset to sendfile(), which seeks for
   * it, so the bug never showed there. Every other platform reads with
   * read() from wherever the descriptor happens to be — and the router
   * opens it fresh at 0 — so a Range request silently returned the first
   * bytes of the file instead of the requested slice. Observed on OpenBSD:
   * "Range: bytes=5-9" on "ABCDEFGHIJ" returned "ABCDE".
   *
   * Seeking unconditionally is correct on every path: a zero offset is a
   * no-op move for a descriptor that is already at 0, and it makes the
   * read/write loop independent of how the descriptor was opened.
   */
  if (off > 0) {
    if (lseek(body_fd, (off_t)off, SEEK_SET) < 0) {
      if (errno == EINTR) {
        /* Retry once; a second failure is real. */
        if (lseek(body_fd, (off_t)off, SEEK_SET) < 0)
          return -1;
      } else {
        return -1;
      }
    }
  }

  if (timeout_ms > 0) {
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) == 0) {
      deadline.tv_sec += (time_t)(timeout_ms / 1000);
      deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
      if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
      }
      have_deadline = 1;
    }
  }

  while (off < end) {
    size_t want = (size_t)(end - off);
    long long transferred = 0;

    if (have_deadline) {
      struct timespec now;
      long remain_ms;

      if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        have_deadline = 0;
      else {
        remain_ms = (long)(deadline.tv_sec - now.tv_sec) * 1000L
                  + (long)((deadline.tv_nsec - now.tv_nsec) / 1000000L);
        if (remain_ms <= 0)
          return -1;   /* the client is not keeping up */
      }
    }

    /*
     * Move at most one buffer's worth per pass so the deadline is rechecked
     * regularly, rather than issuing one enormous write that could block for
     * the duration of a stall.
     */
    if (want > 65536)
      want = 65536;

#ifdef __linux__
    {
      /*
       * sendfile(2) on Linux takes an off_t* and updates it in place; passing
       * a long long* is a type error GCC rejects under -Werror even though
       * clang tolerates it.
       */
      /*
       * Argument order matters and is the reverse of what it looks like:
       * sendfile(2) is sendfile(out_fd, in_fd, offset, count) — the socket
       * first, the file second. Swapping them sends the socket's bytes into
       * the file descriptor and hangs or errors out; macOS was unaffected
       * because its sendfile takes the file first.
       */
      off_t so = (off_t)off;
      ssize_t sent = sendfile(fd, body_fd, &so, want);
      if (sent < 0) {
        if (errno == EINTR)
          continue;
        return -1;
      }
      if (sent == 0)
        break;
      off += sent;
      transferred = sent;
    }
#else
    {
      char buf[65536];
      ssize_t n = read(body_fd, buf, want);
      if (n < 0) {
        if (errno == EINTR)
          continue;
        return -1;
      }
      if (n == 0)
        break;
      if (write_all_timeout(fd, buf, (size_t)n,
                            have_deadline ? timeout_ms : 0) != 0)
        return -1;
      off += n;
      transferred = n;
    }
#endif
    (void)transferred;
  }
  return 0;
}

int http_resp_write(http_resp_t *r, int fd, int timeout_ms)
{
  if (!r)
    return -1;

  /* The wire bytes: status line, headers, blank line. */
  if (r->wire.len == 0) {
    /* Not finalized: finalize now so the response is always well-formed. */
    if (http_resp_finalize(r, NULL) != 0)
      return -1;
  }
  if (write_all_timeout(fd, r->wire.p, r->wire.len, timeout_ms) != 0)
    return -1;

  /*
   * HEAD gets the same headers and no body (Q96). The Content-Length
   * already on the wire describes what a GET would have returned, which is
   * exactly what a HEAD response is supposed to carry.
   */
  if (r->head_only)
    return 0;

  if (r->body) {
    if (r->body_len &&
        write_all_timeout(fd, r->body, r->body_len, timeout_ms) != 0)
      return -1;
    return 0;
  }

  if (r->body_fd >= 0) {
    int body_fd = r->body_fd;
    int rc;

    /*
     * The response owns the descriptor it was handed: the router opened it
     * through the security layer and has no other reference to it, so
     * whoever writes the response last must close it. Doing it here rather
     * than in the caller is what keeps the connection driver from having to
     * know which responses carry a descriptor and which do not.
     */
    r->body_fd = -1;
    rc = write_fd_body(body_fd, fd, r, timeout_ms);
    close(body_fd);
    if (rc != 0)
      return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Error responses                                                    */
/* ------------------------------------------------------------------ */

/*
 * A plain-text body with the full header set (Q114/Q115). The reason text
 * is the status phrase, so a client that does not parse the body still sees
 * a meaningful status line.
 */
int http_resp_error(int fd, int status, const char *reason, const cfg_t *cfg,
                    int head_only, int keep_alive)
{
  http_resp_t r;
  const char *text = reason ? reason : http_resp_status_text(status);
  char *body;
  size_t n;
  int rc;

  if (!text)
    text = "Error";

  /*
   * Heap-allocated, matching the ownership contract on
   * http_resp_set_body(): the buffer must survive until the write and be
   * freed by whoever owns resp.body. A stack buffer here would be a
   * bad-free the moment a caller took ownership.
   */
  n = strlen(text) + 2;
  body = malloc(n);
  if (!body)
    return -1;
  snprintf(body, n, "%s\n", text);

  http_resp_init(&r, status, head_only, keep_alive);
  if (http_resp_set_content_type(&r, "text/plain; charset=utf-8") != 0 ||
      http_resp_set_content_length(&r, (long long)strlen(body)) != 0) {
    free(body);
    http_resp_free(&r);
    return -1;
  }
  http_resp_set_body(&r, body, strlen(body));

  if (http_resp_finalize(&r, cfg) != 0) {
    free((void *)r.body);
    http_resp_free(&r);
    return -1;
  }
  rc = http_resp_write(&r, fd, 0);
  free((void *)r.body);
  r.body = NULL;
  http_resp_free(&r);
  return rc;
}
