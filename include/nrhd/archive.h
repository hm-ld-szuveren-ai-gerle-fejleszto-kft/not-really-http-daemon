/*
 * nrhd — include/nrhd/archive.h
 * Step 13 on-demand directory archives: .tar.gz and .zip.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_ARCHIVE_H
#define NRHD_ARCHIVE_H

#include <stddef.h>
#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/util.h>

typedef enum {
  NRHD_ARCHIVE_TARGZ = 0,
  NRHD_ARCHIVE_ZIP
} archive_kind_t;

/*
 * Build a whole archive of the directory `rel` into memory.
 *
 * The plan (Q165/Q166 + Q118) forbids chunked transfer, so an archive is
 * buffered in memory up to a cap and sent with a known Content-Length.
 * The cap is cfg->compression.max_onfly_size when set, else 64 MiB.
 *
 * Returns:
 *   0   success; *out holds the archive bytes, *len its size
 *   -1  directory could not be read
 *   -2  archive exceeds the in-memory cap (caller sends 413)
 *   -3  unsupported/unknown kind
 */
int archive_build(int root_fd, const cfg_t *cfg, archive_kind_t kind,
                  const char *rel, buf_t *out);

/*
 * True when the query string requests an archive, filling *kind.
 * Recognises ?archive=targz and ?archive=zip (Step 13). Returns 1 when an
 * archive was requested, 0 otherwise.
 */
int archive_query_requested(const char *query, archive_kind_t *kind);

/* Default filename for Content-Disposition, e.g. "dirname.tar.gz". Caller
 * frees. `rel` is the directory path. */
char *archive_filename(const cfg_t *cfg, archive_kind_t kind, const char *rel);

/* Content-Type for the archive: "application/gzip" or "application/zip". */
const char *archive_content_type(archive_kind_t kind);

/*
 * Minimal ustar/zip primitives, exposed for the unit tests.
 * `out` receives the 512-byte ustar header for one file.
 */
int archive_ustar_header(buf_t *out, const char *name, long long size,
                         long long mtime, int is_dir, unsigned long mode,
                         unsigned long uid, unsigned long gid);

/* CRC-32 of a buffer (zlib crc32). Used by both archive formats. */
unsigned long archive_crc32(const void *data, size_t len);

#endif /* NRHD_ARCHIVE_H */
