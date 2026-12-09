/*
 * nrhd — include/nrhd/http_resp.h
 * Step 9 response writer. Never chunks (Q118); always Content-Length.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_HTTP_RESP_H
#define NRHD_HTTP_RESP_H

#include <stddef.h>
#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/util.h>

/* Header field, name and value copied at add time. */
typedef struct resp_header {
  char *name;
  char *value;
} resp_header_t;

typedef struct http_resp {
  int    status;
  char  *status_text;      /* NULL = use the built-in table */
  resp_header_t *headers;
  size_t nheaders;
  size_t cap;

  int    head_only;         /* HEAD: same headers, empty body */
  int    close;             /* force Connection: close */
  int    keep_alive;

  /* Body: either an owned buffer or an open fd with an offset. */
  const char *body;
  size_t      body_len;
  int         body_fd;      /* -1 when body is a buffer */
  long long   body_off;
  long long   body_end;     /* exclusive; -1 means body_len */

  /* Filled by resp_finalize: the exact bytes to put on the wire. */
  buf_t   wire;
} http_resp_t;

void http_resp_init(http_resp_t *r, int status, int head_only, int keep_alive);
void http_resp_free(http_resp_t *r);

/* Add a header field. Replaces nothing; duplicates are the caller's
 * problem (the plan emits Vary/Content-Encoding at most once each). */
int http_resp_add_header(http_resp_t *r, const char *name, const char *value);

/* Convenience setters for the fields the plan always or often emits. */
int http_resp_set_content_type(http_resp_t *r, const char *type);
int http_resp_set_content_length(http_resp_t *r, long long n);
int http_resp_set_content_encoding(http_resp_t *r, const char *enc);
int http_resp_set_content_range(http_resp_t *r, long long start, long long end_incl,
                                long long total);
int http_resp_set_last_modified(http_resp_t *r, time_t t);
int http_resp_set_etag(http_resp_t *r, const char *etag);
int http_resp_set_cache_control(http_resp_t *r, const char *value);
int http_resp_set_vary_accept_encoding(http_resp_t *r);
int http_resp_set_retry_after(http_resp_t *r, long seconds);
int http_resp_set_allow(http_resp_t *r, const char *methods);
int http_resp_set_content_disposition(http_resp_t *r, const char *value);

/*
 * Attach a buffer body. Exactly one of these two should be used.
 *
 * OWNERSHIP: http_resp_set_body() does NOT copy. The connection driver
 * calls free() on resp.body once the response has been written, so `data`
 * MUST be heap memory obtained from malloc(). Passing a string literal, a
 * static array, or the address of a local is a bad-free that aborts the
 * worker. Use http_resp_set_body_fd() for descriptor-backed bodies; those
 * are closed by http_resp_write() and resp.body stays NULL.
 */
void http_resp_set_body(http_resp_t *r, const char *data, size_t len);
void http_resp_set_body_fd(http_resp_t *r, int fd, long long off, long long end);

/*
 * Emit Date, Server, Via, Content-Length, Connection and the added
 * headers into r->wire (status line + headers + CRLF), without the body.
 * Always sends Date in IMF-fixdate (RFC 9112 §6). Returns 0 on success.
 */
int http_resp_finalize(http_resp_t *r, const cfg_t *cfg);

/*
 * Write the full response (wire + body) to fd. Honors head_only by
 * suppressing the body but still sending the finalized Content-Length.
 * Returns 0 on success, -1 on write error/EPIPE.
 */
int http_resp_write(http_resp_t *r, int fd, int timeout_ms);

/* Default reason phrases for the statuses the plan implements (Q121).
 * Returns NULL for unknown codes. */
const char *http_resp_status_text(int status);

/*
 * Emit a plain-text error response with full headers (Q114/Q115) and write
 * it. Convenience for the router and the error paths. `reason` is the
 * status text. Returns 0 on success.
 */
int http_resp_error(int fd, int status, const char *reason, const cfg_t *cfg,
                    int head_only, int keep_alive);

#endif /* NRHD_HTTP_RESP_H */
