/*
 * nrhd — include/nrhd/security.h
 * Step 7 path security / resolution. This is the trust boundary.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_SECURITY_H
#define NRHD_SECURITY_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <nrhd/config.h>

/*
 * Open the document root once at startup and keep it as a descriptor so
 * every resolution is anchored (openat-style component walking). A symlink
 * component that escapes the root is rejected, not followed out (Q135/Q136/
 * Q159). `rel` is the already-normalized, percent-decoded, dot-segment-free
 * request path from http_req_t::path.
 *
 * Returns:
 *   0   resolved; `out` holds the path relative to root (for logs/listing)
 *   -1  denied (traversal, denylist, symlink escape) — caller sends 403
 *   -2  not found — caller sends 404
 *   -3  not a regular file (special file: FIFO/socket/device) — 404 (Q144)
 *   -4  permission denied on the final component — 403 (Q158)
 *   -5  ELOOP / too many symbolic links — 404 (Q160)
 *   -6  internal error
 *
 * `out` receives a NUL-terminated path relative to the root when 0.
 * `st` receives the stat of the final component when non-NULL and the
 * result is 0.
 */
int sec_resolve(int root_fd, const char *rel, char *out, size_t sz, struct stat *st);

/*
 * Resolve and open. Returns the fd (>=0) on success, or the same negative
 * codes as sec_resolve. The caller closes the fd. This is the variant the
 * serve vertical uses.
 */
int sec_open(int root_fd, const char *rel, int flags, char *out, size_t sz,
              struct stat *st);

/*
 * True when the basename of `rel` matches any of cfg->index.deny_hidden_patterns
 * (".git", ".env", ".ht*", "*.key", "*.pem" — TB3). Such paths are 403 even
 * when requested directly, and are omitted from listings.
 */
int sec_is_denied(const cfg_t *cfg, const char *rel);

/*
 * True when a name beginning with '.' should be hidden from listings under
 * index.hidden (Q127). Does not consider the denylist.
 */
int sec_is_hidden(const cfg_t *cfg, const char *name);

/* Open the document root itself and resolve it through symlinks once.
 * Returns the fd, or -1 with errno set. */
int sec_open_root(const char *root);

/* True when the mode marks a non-regular file (FIFO, socket, device). */
int sec_is_special(mode_t mode);

#endif /* NRHD_SECURITY_H */
