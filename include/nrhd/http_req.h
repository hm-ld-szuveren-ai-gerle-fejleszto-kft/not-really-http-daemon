/*
 * nrhd — include/nrhd/http_req.h
 * Step 6 HTTP request parser. Strict, smuggling-hardened.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_HTTP_REQ_H
#define NRHD_HTTP_REQ_H

#include <stddef.h>

#include <nrhd/config.h>

#define NRHD_MAX_METHOD 16
#define NRHD_MAX_HEADER_NAME 128

/* One parsed header field. Values are never NUL-terminated-trimmed beyond
 * removing optional leading/trailing OWS; obs-fold is rejected upstream. */
typedef struct http_header {
  char *name;    /* lowercased for lookup, original case preserved here */
  char *value;
} http_header_t;

typedef struct http_req {
  /* Request line (RFC 9112 §3). */
  char  method[NRHD_MAX_METHOD + 1];
  char *target;          /* raw origin-form target, NUL-terminated */
  char *query;           /* part after '?', or NULL */
  char *path_raw;        /* percent-encoded path, before decoding */
  char *path;             /* decoded, dot-segments removed, NFC-normalized */
  char  version[16];      /* "HTTP/1.1" or "HTTP/1.0" */
  float major_minor;      /* 1.1 / 1.0 convenience */

  /* Headers. */
  http_header_t *headers;
  size_t         nheaders;

  /* Extracted, commonly used fields. NULL when absent. */
  const char *host;
  const char *range;
  const char *if_none_match;
  const char *if_modified_since;
  const char *accept_encoding;
  const char *connection;
  long long   content_length;   /* -1 when absent */

  /* Connection-management state. */
  int keep_alive;            /* computed per RFC 9112 §9.3 */
  long long body_len;       /* bytes of body available to skip; wide, since
                             * a body may legitimately exceed INT_MAX */

  /* Socket peer, filled by the transport layer. */
  char peer[128];
} http_req_t;

/*
 * Parse errors, mapped straight onto status codes by the caller:
 *  NRHD_REQ_OK        - parsed
 *  NRHD_REQ_EBAD      - malformed request line/headers -> 400
 *  NRHD_REQ_ELINE     - request line too long           -> 414
 *  NRHD_REQ_EHEADERS  - header block too large          -> 414 (plan Step 9)
 *  NRHD_REQ_ETOOBIG  - Content-Length over max_file_size -> 413
 *  NRHD_REQ_ECLOSE    - client closed mid-request       -> no response
 */
typedef enum {
  NRHD_REQ_OK = 0,
  NRHD_REQ_EBAD,
  NRHD_REQ_ELINE,
  NRHD_REQ_EHEADERS,
  NRHD_REQ_ETOOBIG,
  NRHD_REQ_ECLOSE
} http_req_err_t;

/*
 * http_req_parse consumes from an already-buffered byte range. It does no
 * I/O; the caller (transport vertical) is responsible for buffering up to
 * and including the blank line. `total` is the number of buffered bytes
 * including the terminating CRLF pair.
 *
 * On NRHD_REQ_OK the req is fully populated and http_req_free() releases
 * it. On error, http_req_free() is still safe.
 */
http_req_err_t http_req_parse(const char *buf, size_t total, const cfg_t *cfg,
                              http_req_t **out);

void http_req_free(http_req_t *r);

/* Look up a header case-insensitively. Returns NULL when absent. */
const char *http_req_header(const http_req_t *r, const char *name);

/*
 * True when the buffered range holds a complete header block (i.e. contains
 * CRLFCRLF, or ends at EOF). Used by the transport vertical to decide
 * whether to read more. Returns the index just past the blank line, or -1.
 */
long http_req_block_end(const char *buf, size_t total);

/* Compute keep-alive for a parsed request per RFC 9112 §9.3. Exposed for
 * the response writer and tests. */
int http_req_wants_keepalive(const http_req_t *r);

#endif /* NRHD_HTTP_REQ_H */
