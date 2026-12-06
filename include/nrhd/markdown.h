/*
 * nrhd — include/nrhd/markdown.h
 * /md/ markdown rendering endpoint.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Files under markdown.dir are mirrored at /md/ with the .md suffix stripped
 * and the body rendered to HTML. The original directory keeps serving the raw
 * sources, unchanged.
 *
 * The URL and the on-disk path differ, so /md/ cannot be dispatched through
 * the ordinary file path: the request path is mapped to a source path first,
 * and that mapped path then goes through sec_resolve like anything else.
 */
#ifndef NRHD_MARKDOWN_H
#define NRHD_MARKDOWN_H

#include <stddef.h>
#include <sys/stat.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>

/* The URL prefix this module owns. */
#define NRHD_MD_PREFIX "/md/"

/*
 * True when `path` is a /md/ request (the prefix, or exactly "/md").
 */
int md_is_request(const char *path);

/*
 * Map a /md/ request path to the source path relative to the document root.
 *
 *   /md/foo      -> markdown/foo.md
 *   /md/a/b      -> markdown/a/b      (a directory listing)
 *   /md/         -> markdown         (the root listing)
 *
 * Returns 0 and fills `out`, or -1 when the path cannot be mapped (for
 * example an empty suffix that would resolve to the directory itself).
 * `out` receives a path relative to root, with no leading slash.
 */
int md_map_path(const char *url_path, const cfg_t *cfg, char *out, size_t sz);

/*
 * Map a /md/ URL to its directory form, ignoring any .md suffix. Used to
 * decide whether a suffix-less URL names a directory or a file.
 */
int md_map_dir_path(const char *url_path, const cfg_t *cfg, char *out, size_t sz);

/*
 * Strip a trailing ".md" from `name` in place. Returns 1 when a suffix was
 * removed, 0 when the name did not carry one.
 */
int md_strip_suffix(char *name);

/*
 * Serve a /md/ request. Handles both files (rendered) and directories
 * (autoindex with hrefs rewritten into /md/).
 *
 * Returns 0 when the response was produced, non-zero when it could not be.
 */
int md_serve(int root_fd, const cfg_t *cfg, const http_req_t *req,
             http_resp_t *resp);

/*
 * The built-in stylesheet, served at /md/nrhd.css. Returns a pointer to a
 * static NUL-terminated string; the caller must not free it.
 */
const char *md_builtin_stylesheet(void);

/*
 * Cache helpers, exposed for the unit tests. The cache is process-global and
 * guarded by its own mutex; see markdown.c for the reasoning.
 */
size_t md_cache_entries(void);
size_t md_cache_bytes(void);
void   md_cache_clear(void);

/*
 * Build the cache key for a source file. Returns a heap-allocated string of
 * the form "path|mtime_nsec|size", or NULL on allocation failure.
 *
 * A plain string rather than a hash: exact comparison has no collision risk,
 * and a hash would add code to avoid a problem that cannot occur.
 */
char *md_cache_key(const char *rel, const struct stat *st);

#endif /* NRHD_MARKDOWN_H */
