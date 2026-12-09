/*
 * nrhd — include/nrhd/compress.h
 * Step 11 compression: precomputed .gz lookup + on-the-fly gzip via zlib.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_COMPRESS_H
#define NRHD_COMPRESS_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/util.h>

/* Result of deciding how to serve one resource. */
typedef enum {
  NRHD_COMP_NONE = 0,     /* serve the original bytes */
  NRHD_COMP_GZIP_PRE,    /* serve sibling file.gz */
  NRHD_COMP_GZIP_ONTHEFLY /* gzip the original at response time */
} compress_mode_t;

/*
 * Decide the compression mode for a resource.
 *  `path`      — root-relative path of the original resource
 *  `st`        — stat of the original
 *  `accept_enc`— value of Accept-Encoding (may be NULL)
 *  `ctype`     — resolved Content-Type (NULL = not compressible)
 * `gz_path` receives the root-relative path of the sibling .gz when the
 * mode is NRHD_COMP_GZIP_PRE (caller must free). NULL otherwise.
 * `gz_st` receives the stat of the sibling when precomputed was chosen.
 */
compress_mode_t compress_decide(const cfg_t *cfg, const char *path,
                                const struct stat *st, const char *accept_enc,
                                const char *ctype, char **gz_path,
                                struct stat *gz_st);

/*
 * True when Accept-Encoding advertises gzip at all (identity is always
 * acceptable, q=0 excluded — RFC 9110 §12.3).
 */
int compress_accepts_gzip(const char *accept_encoding);

/*
 * Gzip `data` into a fresh buf_t. Returns 0 on success; *out is owned by
 * the caller (buf_free). -1 on zlib failure.
 */
int compress_gzip_buffer(const void *data, size_t len, buf_t *out);

/*
 * Gzip a whole file from `fd` into `out`. Returns 0/-1.
 */
int compress_gzip_fd(int fd, buf_t *out);

/*
 * Streaming gzip writer for the serve path: open with compress_stream_open,
 * feed chunks with compress_stream_chunk, finish with compress_stream_close.
 * Emits the gzip header/footer and deflates through zlib.
 */
typedef struct compress_stream {
  void   *z;          /* z_stream* */
  int     started;
  int     failed;
  buf_t   out;
} compress_stream_t;

int  compress_stream_open(compress_stream_t *s);
/* Appends the deflated form of the next chunk. Returns 0/-1. */
int  compress_stream_chunk(compress_stream_t *s, const void *data, size_t n, int final);
/* Finishes the stream. Returns 0/-1; s->out holds the gzip bytes. */
int  compress_stream_close(compress_stream_t *s);
void compress_stream_free(compress_stream_t *s);

#endif /* NRHD_COMPRESS_H */
