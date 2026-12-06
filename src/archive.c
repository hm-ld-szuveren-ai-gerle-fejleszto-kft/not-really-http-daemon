/*
 * nrhd — src/archive.c
 * Step 13 on-demand directory archives: .tar.gz and .zip.
 *
 * Both formats are buffered in memory because chunked transfer is
 * disallowed (Q118): a response must carry a Content-Length. Above the cap
 * the caller sends 413.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include <nrhd/archive.h>
#include <nrhd/compress.h>
#include <nrhd/log.h>
#include <nrhd/mime.h>
#include <nrhd/security.h>
#include <nrhd/util.h>

/* Default in-memory cap when the config does not set one (Q165/Q166). */
#define ARCHIVE_DEFAULT_CAP ((size_t)64u * 1024u * 1024u)

/* ------------------------------------------------------------------ */
/* Query parsing                                                      */
/* ------------------------------------------------------------------ */

int archive_query_requested(const char *query, archive_kind_t *kind)
{
  const char *p;

  if (!query)
    return 0;

  /* Recognise ?archive=targz and ?archive=zip wherever they appear. */
  p = query;
  while (*p) {
    const char *amp = strchr(p, '&');
    size_t n = amp ? (size_t)(amp - p) : strlen(p);

    if (n > 8 && strncmp(p, "archive=", 8) == 0) {
      const char *v = p + 8;
      size_t vl = n - 8;
      if (vl == 5 && strncmp(v, "targz", 5) == 0) {
        if (kind)
          *kind = NRHD_ARCHIVE_TARGZ;
        return 1;
      }
      if (vl == 3 && strncmp(v, "zip", 3) == 0) {
        if (kind)
          *kind = NRHD_ARCHIVE_ZIP;
        return 1;
      }
    }
    if (!amp)
      break;
    p = amp + 1;
  }
  return 0;
}

const char *archive_content_type(archive_kind_t kind)
{
  return kind == NRHD_ARCHIVE_ZIP ? "application/zip" : "application/gzip";
}

char *archive_filename(const cfg_t *cfg, archive_kind_t kind, const char *rel)
{
  const char *base;
  const char *end, *p;
  size_t clen;
  char comp[256];
  char *name;
  size_t n;

  (void)cfg;
  base = rel && *rel ? rel : "/";

  /*
   * The last path component, ignoring any trailing slashes. "/sub/" and
   * "/sub" both yield "sub"; "/" and "" yield "index".
   */
  end = base + strlen(base);
  while (end > base && end[-1] == '/')
    end--;
  p = end;
  while (p > base && p[-1] != '/')
    p--;
  clen = (size_t)(end - p);
  if (clen >= sizeof(comp))
    clen = sizeof(comp) - 1;
  memcpy(comp, p, clen);
  comp[clen] = '\0';
  if (clen == 0) {
    /* "/" or "" — no meaningful last component. */
    strcpy(comp, "index");
  }

  n = strlen(comp) + 16;
  name = malloc(n);
  if (!name)
    return NULL;
  snprintf(name, n, "%s.%s", comp,
           kind == NRHD_ARCHIVE_ZIP ? "zip" : "tar.gz");
  return name;
}

unsigned long archive_crc32(const void *data, size_t len)
{
  if (!data || len == 0)
    return 0;
  return (unsigned long)crc32(0L, (const Bytef *)data, (uInt)len);
}

/* ------------------------------------------------------------------ */
/* ustar header                                                       */
/* ------------------------------------------------------------------ */

/*
 * Write an octal field into `field` (n bytes), NUL-terminated within n
 * bytes, most-significant digit first — the POSIX ustar layout. A zero
 * value is a single '0' followed by NULs.
 */
static void put_octal(char *field, size_t n, unsigned long long v)
{
  char tmp[32];
  char rev[32];
  size_t t = 0;
  size_t r = 0;
  size_t i;

  if (v == 0) {
    tmp[t++] = '0';
  } else {
    while (v && t < sizeof(tmp)) {
      tmp[t++] = (char)('0' + (v & 7u));
      v >>= 3;
    }
  }
  /* tmp holds the digits least-significant first; reverse into rev so the
   * most-significant digit comes first, then right-align in the field. */
  for (i = t; i > 0; i--)
    rev[r++] = tmp[i - 1];

  i = n;
  while (r > 0 && i > 0)
    field[--i] = rev[--r];
  while (i > 0)
    field[--i] = '0';
}

int archive_ustar_header(buf_t *out, const char *name, long long size,
                         long long mtime, int is_dir, unsigned long mode,
                         unsigned long uid, unsigned long gid)
{
  char h[512];
  size_t nlen;

  if (!out || !name)
    return -1;

  memset(h, 0, sizeof(h));

  nlen = strlen(name);
  if (nlen > 100) {
    /* Long names are not representable in ustar; the caller skips them. */
    return -1;
  }
  memcpy(h, name, nlen);

  put_octal(h + 100, 8, (unsigned long long)mode);   /* mode */
  put_octal(h + 108, 8, uid);                        /* uid */
  put_octal(h + 116, 8, gid);                        /* gid */
  put_octal(h + 124, 12, (unsigned long long)size);  /* size */
  put_octal(h + 136, 12, (unsigned long long)mtime); /* mtime */
  put_octal(h + 148, 12, 0);                         /* chksum, filled below */

  h[156] = is_dir ? '5' : '0';                      /* typeflag */

  memcpy(h + 257, "ustar", 5);                      /* magic */
  h[262] = '0';
  h[263] = '0';                                     /* version */

  /*
   * Checksum: the header treated as unsigned chars with the chksum field
   * read as spaces.
   */
  {
    unsigned long sum = 0;
    size_t i;

    memset(h + 148, ' ', 8);
    for (i = 0; i < 512; i++)
      sum += (unsigned char)h[i];
    put_octal(h + 148, 7, sum);
    h[155] = ' ';
  }

  return buf_append(out, h, sizeof(h));
}

/* ------------------------------------------------------------------ */
/* Directory walk                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
  char *name;      /* archive-relative name */
  int is_dir;
  long long size;
  long long mtime;
  unsigned long mode;
  int fd;          /* -1 for directories */
} arch_ent_t;

typedef struct {
  arch_ent_t *v;
  size_t n, cap;
} arch_list_t;

static int arch_add(arch_list_t *l, arch_ent_t e)
{
  if (l->n == l->cap) {
    size_t nc = l->cap ? l->cap * 2 : 32;
    arch_ent_t *nv = realloc(l->v, nc * sizeof(*nv));
    if (!nv)
      return -1;
    l->v = nv;
    l->cap = nc;
  }
  l->v[l->n++] = e;
  return 0;
}

static void arch_free(arch_list_t *l)
{
  size_t i;

  for (i = 0; i < l->n; i++) {
    free(l->v[i].name);
    if (l->v[i].fd >= 0)
      close(l->v[i].fd);
  }
  free(l->v);
  l->v = NULL;
  l->n = l->cap = 0;
}

/*
 * Recursively collect the directory tree rooted at `rel`. `prefix` is the
 * archive-relative path of the current directory ("" at the top, ending in
 * "/" for children).
 *
 * openat(2) IGNORES the directory descriptor when `path` is absolute, so a
 * leading "/" would escape the anchored root and walk the whole filesystem.
 * `rel` is root-relative by contract; strip any leading slash defensively
 * rather than trusting the caller. An empty path means the root itself,
 * which openat spells ".".
 */
static int arch_walk(int root_fd, const char *rel, const char *prefix,
                     arch_list_t *l, int depth)
{
  char path[4096];
  DIR *d;
  struct dirent *de;
  int dfd;

  if (depth > 32)
    return 0;

  {
    const char *r = rel ? rel : "";
    while (*r == '/')
      r++;
    snprintf(path, sizeof(path), "%s", *r ? r : ".");
  }

  dfd = openat(root_fd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0)
    return -1;
  d = fdopendir(dfd);
  if (!d) {
    close(dfd);
    return -1;
  }

  while ((de = readdir(d)) != NULL) {
    struct stat st;
    char childrel[4096];
    char childprefix[4096];
    arch_ent_t e;

    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
      continue;

    /*
     * Build the root-relative and archive-relative child paths. Both are
     * checked for truncation: a path longer than the buffer would otherwise
     * be silently shortened into a name that does not exist, and GCC's
     * -Wformat-truncation rejects the unchecked form under -Werror.
     */
    {
      int n1, n2;

      if (path[0] == '.' && path[1] == '\0')
        n1 = snprintf(childrel, sizeof(childrel), "%s", de->d_name);
      else
        n1 = snprintf(childrel, sizeof(childrel), "%s/%s", path, de->d_name);
      if (n1 < 0 || (size_t)n1 >= sizeof(childrel))
        continue;

      n2 = snprintf(childprefix, sizeof(childprefix), "%s%s",
                    prefix, de->d_name);
      if (n2 < 0 || (size_t)n2 >= sizeof(childprefix))
        continue;
    }

    /* Follow symlinks for classification; skip special files (Q144). */
    if (fstatat(dirfd(d), de->d_name, &st, 0) != 0)
      continue;
    if (sec_is_special(st.st_mode))
      continue;

    memset(&e, 0, sizeof(e));
    e.name = xstrdup(childprefix);
    e.is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    e.size = (long long)st.st_size;
    e.mtime = st.st_mtime;
    e.mode = (unsigned long)(st.st_mode & 07777);
    e.fd = -1;
    if (!e.name)
      continue;

    if (e.is_dir) {
      char subprefix[4096];
      size_t pl;

      if (arch_add(l, e) != 0) {
        free(e.name);
        closedir(d);
        return -1;
      }
      /*
       * Recurse into the subdirectory. The archive-relative prefix gains a
       * trailing slash so children land at "dir/child", not "dirchild".
       */
      pl = strlen(childprefix);
      if (pl + 1 < sizeof(subprefix)) {
        memcpy(subprefix, childprefix, pl);
        subprefix[pl] = '/';
        subprefix[pl + 1] = '\0';
      } else {
        subprefix[0] = '\0';
      }
      (void)arch_walk(root_fd, childrel, subprefix, l, depth + 1);
      continue;
    }

    e.fd = openat(dirfd(d), de->d_name, O_RDONLY | O_CLOEXEC);
    if (e.fd < 0) {
      free(e.name);
      continue;
    }
    if (arch_add(l, e) != 0) {
      free(e.name);
      close(e.fd);
      closedir(d);
      return -1;
    }
  }

  closedir(d);
  return 0;
}

/* ------------------------------------------------------------------ */
/* tar.gz                                                             */
/* ------------------------------------------------------------------ */

static int build_targz(int root_fd, const cfg_t *cfg, const char *rel,
                        buf_t *out)
{
  arch_list_t l;
  size_t i;
  buf_t raw;
  size_t cap;

  (void)cfg;
  memset(&l, 0, sizeof(l));

  if (arch_walk(root_fd, rel, "", &l, 0) != 0) {
    arch_free(&l);
    return -1;
  }

  cap = cfg && cfg->compression.max_onfly_size
          ? (size_t)cfg->compression.max_onfly_size
          : ARCHIVE_DEFAULT_CAP;

  buf_init(&raw);

  for (i = 0; i < l.n; i++) {
    arch_ent_t *e = &l.v[i];

    if (archive_ustar_header(&raw, e->name, e->is_dir ? 0 : e->size,
                             e->mtime, e->is_dir, e->mode, 0, 0) != 0)
      continue;

    if (!e->is_dir && e->fd >= 0 && e->size > 0) {
      char buf[16384];
      ssize_t n;
      long long remaining = e->size;

      while (remaining > 0) {
        size_t want = remaining > (long long)sizeof(buf)
                        ? sizeof(buf) : (size_t)remaining;
        n = read(e->fd, buf, want);
        if (n <= 0)
          break;
        if (buf_append(&raw, buf, (size_t)n) != 0)
          break;
        remaining -= n;
      }
      /* Pad to a 512-byte boundary. */
      {
        size_t pad = (512 - ((size_t)e->size % 512)) % 512;
        char zeros[512];
        memset(zeros, 0, sizeof(zeros));
        if (pad)
          buf_append(&raw, zeros, pad);
      }
    }
  }

  /* Two 512-byte zero blocks terminate the archive. */
  {
    char zeros[1024];
    memset(zeros, 0, sizeof(zeros));
    buf_append(&raw, zeros, sizeof(zeros));
  }

  arch_free(&l);

  /* The cap applies to the in-memory archive; gzip shrinks it further. */
  if (raw.len > cap) {
    buf_free(&raw);
    return -2;
  }

  {
    int rc = compress_gzip_buffer(raw.p ? raw.p : "", raw.len, out);
    buf_free(&raw);
    return rc;
  }
}

/* ------------------------------------------------------------------ */
/* zip                                                                */
/* ------------------------------------------------------------------ */

static void put_le16(buf_t *b, unsigned v)
{
  unsigned char t[2];
  t[0] = (unsigned char)(v & 0xFF);
  t[1] = (unsigned char)((v >> 8) & 0xFF);
  buf_append(b, t, 2);
}

static void put_le32(buf_t *b, unsigned long v)
{
  unsigned char t[4];
  t[0] = (unsigned char)(v & 0xFF);
  t[1] = (unsigned char)((v >> 8) & 0xFF);
  t[2] = (unsigned char)((v >> 16) & 0xFF);
  t[3] = (unsigned char)((v >> 24) & 0xFF);
  buf_append(b, t, 4);
}

/* DOS time/date from a time_t (UTC). */
static void dos_datetime(time_t t, unsigned *dostime, unsigned *dosdate)
{
  struct tm tm;
  time_t tt = t;

  gmtime_r(&tt, &tm);
  *dostime = (unsigned)((tm.tm_hour << 11) | (tm.tm_min << 5) |
                        (tm.tm_sec / 2));
  *dosdate = (unsigned)(((tm.tm_year - 80) << 9) | ((tm.tm_mon + 1) << 5) |
                        tm.tm_mday);
}

static int build_zip(int root_fd, const cfg_t *cfg, const char *rel, buf_t *out)
{
  arch_list_t l;
  buf_t raw;
  size_t i;
  unsigned long *cd_offsets = NULL;
  unsigned long *cd_crc = NULL;
  unsigned long *cd_sizes = NULL;
  size_t cd_count = 0;
  size_t cap;
  unsigned long cd_start;

  (void)cfg;
  memset(&l, 0, sizeof(l));

  if (arch_walk(root_fd, rel, "", &l, 0) != 0) {
    arch_free(&l);
    return -1;
  }

  cap = cfg && cfg->compression.max_onfly_size
          ? (size_t)cfg->compression.max_onfly_size
          : ARCHIVE_DEFAULT_CAP;

  buf_init(&raw);
  cd_offsets = calloc(l.n ? l.n : 1, sizeof(*cd_offsets));
  cd_crc = calloc(l.n ? l.n : 1, sizeof(*cd_crc));
  cd_sizes = calloc(l.n ? l.n : 1, sizeof(*cd_sizes));
  if (!cd_offsets || !cd_crc || !cd_sizes) {
    free(cd_offsets);
    free(cd_crc);
    free(cd_sizes);
    arch_free(&l);
    buf_free(&raw);
    return -1;
  }

  for (i = 0; i < l.n; i++) {
    arch_ent_t *e = &l.v[i];
    unsigned long crc = 0;
    unsigned long csize = 0;
    unsigned dostime = 0, dosdate = 0;

    dos_datetime(e->mtime, &dostime, &dosdate);
    cd_offsets[cd_count] = (unsigned long)raw.len;

    /* Local file header. */
    put_le32(&raw, 0x04034b50);
    put_le16(&raw, 20);        /* version needed */
    put_le16(&raw, 0);        /* flags */
    put_le16(&raw, 0);        /* method: store */
    put_le16(&raw, dostime);
    put_le16(&raw, dosdate);
    put_le32(&raw, 0);        /* crc, filled in the central directory */
    put_le32(&raw, 0);        /* compressed size */
    put_le32(&raw, 0);        /* uncompressed size */
    put_le16(&raw, (unsigned short)strlen(e->name));
    put_le16(&raw, 0);        /* extra len */

    buf_append_str(&raw, e->name);

    if (!e->is_dir && e->fd >= 0 && e->size > 0) {
      char buf[16384];
      ssize_t n;
      long long remaining = e->size;

      while (remaining > 0) {
        size_t want = remaining > (long long)sizeof(buf)
                        ? sizeof(buf) : (size_t)remaining;
        n = read(e->fd, buf, want);
        if (n <= 0)
          break;
        crc = (unsigned long)crc32((unsigned long)crc,
                                   (const Bytef *)buf, (uInt)n);
        if (buf_append(&raw, buf, (size_t)n) != 0)
          break;
        remaining -= n;
        csize += (unsigned long)n;
      }
    }

    cd_crc[cd_count] = crc;
    cd_sizes[cd_count] = csize;
    cd_count++;
  }

  cd_start = (unsigned long)raw.len;

  /* Central directory. */
  for (i = 0; i < cd_count; i++) {
    arch_ent_t *e = &l.v[i];
    unsigned dostime = 0, dosdate = 0;

    dos_datetime(e->mtime, &dostime, &dosdate);

    put_le32(&raw, 0x02014b50);
    put_le16(&raw, 20);        /* version made by */
    put_le16(&raw, 20);        /* version needed */
    put_le16(&raw, 0);        /* flags */
    put_le16(&raw, 0);        /* method: store */
    put_le16(&raw, dostime);
    put_le16(&raw, dosdate);
    put_le32(&raw, cd_crc[i]);
    put_le32(&raw, cd_sizes[i]);
    put_le32(&raw, cd_sizes[i]);
    put_le16(&raw, (unsigned short)strlen(e->name));
    put_le16(&raw, 0);        /* extra len */
    put_le16(&raw, 0);        /* comment len */
    put_le16(&raw, 0);        /* disk number start */
    put_le16(&raw, 0);        /* internal attrs */
    put_le32(&raw, e->is_dir ? 0x10 : 0);   /* external attrs: dir bit */
    put_le32(&raw, cd_offsets[i]);
    buf_append_str(&raw, e->name);
  }

  /* End of central directory. */
  {
    unsigned long cd_size = (unsigned long)(raw.len - cd_start);
    put_le32(&raw, 0x06054b50);
    put_le16(&raw, 0);        /* disk number */
    put_le16(&raw, 0);        /* disk with central directory */
    put_le16(&raw, (unsigned short)cd_count);
    put_le16(&raw, (unsigned short)cd_count);
    put_le32(&raw, cd_size);
    put_le32(&raw, cd_start);
    put_le16(&raw, 0);        /* comment len */
  }

  arch_free(&l);
  free(cd_offsets);
  free(cd_crc);
  free(cd_sizes);

  if (raw.len > cap) {
    buf_free(&raw);
    return -2;
  }
  if (buf_append(out, raw.p, raw.len) != 0) {
    buf_free(&raw);
    return -1;
  }
  buf_free(&raw);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                       */
/* ------------------------------------------------------------------ */

int archive_build(int root_fd, const cfg_t *cfg, archive_kind_t kind,
                  const char *rel, buf_t *out)
{
  if (!out)
    return -3;
  buf_init(out);

  switch (kind) {
  case NRHD_ARCHIVE_TARGZ:
    return build_targz(root_fd, cfg, rel, out);
  case NRHD_ARCHIVE_ZIP:
    return build_zip(root_fd, cfg, rel, out);
  default:
    buf_free(out);
    return -3;
  }
}
