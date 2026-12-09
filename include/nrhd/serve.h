/*
 * nrhd — include/nrhd/serve.h
 * Step 10 static file serving: ranges, conditionals, compression, transfer.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_SERVE_H
#define NRHD_SERVE_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>

/*
 * Serve a regular file identified by `st` (already stat'd by the security
 * layer) at root-relative path `rel`, opened on `fd`.
 *
 * Implements, in this order:
 *   - index.html is never preferred for a directory; an explicit
 *     /index.html URL is an ordinary file (Q20)
 *   - size 0 -> 200 + Content-Length: 0 (Q157)
 *   - max_file_size exceeded -> 413 (Q137)
 *   - strong ETag from st_ino + st_mtim + st_size, "<hex>" (Q100)
 *   - Last-Modified IMF-fixdate from st_mtim; future mtime as-is (Q156)
 *   - conditionals: If-None-Match then If-Modified-Since -> 304 (Q99,
 *     RFC 9110 §13)
 *   - Range: single bytes=start-end -> 206 + Content-Range (Q97/TB1);
 *     unsatisfiable -> 416; multiple/multipart -> ignore Range, full 200
 *   - compression per cfg->compression (Step 11), always Vary
 *   - transfer: sendfile(2) on Linux, read/write loop elsewhere
 *   - HEAD -> same headers as GET, empty body (Q96)
 *
 * Returns 0 on success (resp filled), non-zero when the request could not
 * be answered.
 */
int serve_file(int root_fd, const cfg_t *cfg, const char *rel, int fd,
               const struct stat *st, const http_req_t *req, http_resp_t *resp);

/* Format the strong ETag for a stat into buf ("<hex>"). */
void serve_format_etag(const struct stat *st, char *buf, size_t sz);

/* Evaluate a Range header. Returns:
 *   1  single satisfiable range; start and end are inclusive
 *   0  no usable Range header (serve full)
 *  -1  present but unsatisfiable (caller sends 416)
 *  -2  multiple/multipart ranges (caller ignores Range, serves full — TB1)
 * `total` is the resource length. */
int serve_parse_range(const char *range, long long total, long long *start,
                      long long *end);

#endif /* NRHD_SERVE_H */
