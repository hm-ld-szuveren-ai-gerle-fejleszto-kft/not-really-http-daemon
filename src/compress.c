/*
 * nrhd — src/compress.c
 * Step 11 compression: precomputed .gz lookup plus on-the-fly gzip via
 * zlib. Always emits Vary: Accept-Encoding (Q117).
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <zlib.h>

#include <nrhd/compress.h>
#include <nrhd/log.h>
#include <nrhd/mime.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Accept-Encoding parsing                                            */
/* ------------------------------------------------------------------ */

/*
 * True when Accept-Encoding advertises gzip. A "gzip;q=0" (or any q of 0)
 * means the client explicitly does not want it (RFC 9110 §12.3). Identity
 * is always acceptable, so its absence is not an error.
 */
int compress_accepts_gzip(const char *accept_encoding)
{
  const char *p;

  if (!accept_encoding)
    return 0;

  p = accept_encoding;
  while (*p) {
    char token[64];
    size_t n = 0;
    double q = 1.0;
    int saw_gzip = 0;

    while (*p == ' ' || *p == '\t' || *p == ',')
      p++;
    if (!*p)
      break;

    /* Read the coding token. */
    while (*p && *p != ';' && *p != ',' && n + 1 < sizeof(token))
      token[n++] = *p++;
    token[n] = '\0';
    while (n > 0 && (token[n - 1] == ' ' || token[n - 1] == '\t'))
      token[--n] = '\0';

    /* Read parameters for a q value. */
    while (*p && *p != ',' ) {
      if (*p == ';') {
        p++;
        while (*p == ' ' || *p == '\t')
          p++;
        if (strncmp(p, "q=", 2) == 0) {
          p += 2;
          q = strtod(p, (char **)&p);
        } else {
          while (*p && *p != ';' && *p != ',')
            p++;
        }
        continue;
      }
      p++;
    }

    if (strcasecmp(token, "gzip") == 0)
      saw_gzip = 1;

    if (saw_gzip && q > 0.0)
      return 1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Decision                                                          */
/* ------------------------------------------------------------------ */

compress_mode_t compress_decide(const cfg_t *cfg, const char *path,
                                const struct stat *st, const char *accept_enc,
                                const char *ctype, char **gz_path,
                                struct stat *gz_st)
{
  char *sibling = NULL;
  struct stat sst;

  if (gz_path)
    *gz_path = NULL;
  if (gz_st)
    memset(gz_st, 0, sizeof(*gz_st));

  if (!cfg || !cfg->compression.enabled)
    return NRHD_COMP_NONE;
  if (!compress_accepts_gzip(accept_enc))
    return NRHD_COMP_NONE;
  if (!ctype)
    return NRHD_COMP_NONE;

  /* Never compress something that is already compressed (Q117). */
  if (mime_already_compressed(ctype))
    return NRHD_COMP_NONE;
  if (!mime_compressible(cfg, ctype))
    return NRHD_COMP_NONE;

  /* Precomputed sibling wins when present and not older (Q66/Q116). */
  if (cfg->compression.precomputed && path) {
    size_t n = strlen(path) + 4;
    sibling = malloc(n);
    if (sibling) {
      snprintf(sibling, n, "%s.gz", path);
      if (stat(sibling, &sst) == 0 && S_ISREG(sst.st_mode)) {
        /* Serve the .gz when it is at least as fresh as the original. */
        if (sst.st_mtime >= st->st_mtime) {
          if (gz_path)
            *gz_path = sibling;
          else
            free(sibling);
          if (gz_st)
            *gz_st = sst;
          return NRHD_COMP_GZIP_PRE;
        }
      }
      free(sibling);
    }
  }

  /* On-the-fly, bounded by max_onfly_size (Q116/Q117). */
  if (cfg->compression.on_the_fly) {
    uintmax_t cap = cfg->compression.max_onfly_size;
    if (cap == 0 || (uintmax_t)st->st_size <= cap)
      return NRHD_COMP_GZIP_ONTHEFLY;
  }

  return NRHD_COMP_NONE;
}

/* ------------------------------------------------------------------ */
/* One-shot gzip                                                     */
/* ------------------------------------------------------------------ */

int compress_gzip_buffer(const void *data, size_t len, buf_t *out)
{
  z_stream zs;
  int ret;
  unsigned char outbuf[16384];

  if (!out)
    return -1;
  buf_init(out);

  memset(&zs, 0, sizeof(zs));
  if (deflateInit(&zs, Z_DEFAULT_COMPRESSION) != Z_OK)
    return -1;

  zs.next_in = (Bytef *)data;
  zs.avail_in = (uInt)len;

  for (;;) {
    zs.next_out = outbuf;
    zs.avail_out = sizeof(outbuf);
    ret = deflate(&zs, Z_FINISH);
    if (zs.total_out < out->len + sizeof(outbuf)) {
      /* nothing meaningful; keep looping */
    }
    if (buf_append(out, outbuf, sizeof(outbuf) - zs.avail_out) != 0) {
      deflateEnd(&zs);
      buf_free(out);
      return -1;
    }
    if (ret == Z_STREAM_END)
      break;
    if (ret != Z_OK) {
      deflateEnd(&zs);
      buf_free(out);
      return -1;
    }
    if (zs.avail_out == 0)
      continue;
    break;
  }

  deflateEnd(&zs);
  return 0;
}

int compress_gzip_fd(int fd, buf_t *out)
{
  buf_t raw;
  char buf[16384];
  ssize_t n;

  if (!out)
    return -1;
  buf_init(&raw);

  for (;;) {
    n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      buf_free(&raw);
      return -1;
    }
    if (n == 0)
      break;
    if (buf_append(&raw, buf, (size_t)n) != 0) {
      buf_free(&raw);
      return -1;
    }
  }

  {
    int rc = compress_gzip_buffer(raw.p ? raw.p : "", raw.len, out);
    buf_free(&raw);
    return rc;
  }
}

/* ------------------------------------------------------------------ */
/* Streaming gzip writer                                              */
/* ------------------------------------------------------------------ */

int compress_stream_open(compress_stream_t *s)
{
  if (!s)
    return -1;
  memset(s, 0, sizeof(*s));
  buf_init(&s->out);
  s->z = calloc(1, sizeof(z_stream));
  if (!s->z)
    return -1;
  if (deflateInit((z_stream *)s->z, Z_DEFAULT_COMPRESSION) != Z_OK) {
    free(s->z);
    s->z = NULL;
    return -1;
  }
  s->started = 1;
  return 0;
}

int compress_stream_chunk(compress_stream_t *s, const void *data, size_t n,
                          int final)
{
  z_stream *zs;
  int ret;
  unsigned char outbuf[16384];

  if (!s || !s->z)
    return -1;
  zs = (z_stream *)s->z;

  zs->next_in = (Bytef *)data;
  zs->avail_in = (uInt)n;

  for (;;) {
    zs->next_out = outbuf;
    zs->avail_out = sizeof(outbuf);
    ret = deflate(zs, final ? Z_FINISH : Z_NO_FLUSH);
    if (buf_append(&s->out, outbuf, sizeof(outbuf) - zs->avail_out) != 0) {
      s->failed = 1;
      return -1;
    }
    if (ret == Z_STREAM_END)
      break;
    if (ret != Z_OK) {
      s->failed = 1;
      return -1;
    }
    if (zs->avail_out != 0)
      break;
  }
  return 0;
}

int compress_stream_close(compress_stream_t *s)
{
  if (!s || !s->z)
    return -1;
  (void)compress_stream_chunk(s, NULL, 0, 1);
  deflateEnd((z_stream *)s->z);
  free(s->z);
  s->z = NULL;
  s->started = 0;
  return s->failed ? -1 : 0;
}

void compress_stream_free(compress_stream_t *s)
{
  if (!s)
    return;
  if (s->z) {
    deflateEnd((z_stream *)s->z);
    free(s->z);
    s->z = NULL;
  }
  buf_free(&s->out);
}