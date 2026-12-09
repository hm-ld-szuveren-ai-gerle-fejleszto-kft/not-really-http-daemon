/*
 * nrhd — include/nrhd/autoindex.h
 * Step 12 autoindex: the product's reason to exist. A directory never
 * resolves to index.html (Q20); it always renders a listing.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_AUTOINDEX_H
#define NRHD_AUTOINDEX_H

#include <stddef.h>
#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/util.h>

/* One listing row. */
typedef struct ai_entry {
  char    *name;        /* on-disk basename */
  char    *href;       /* percent-encoded href, relative to the listing */
  int      is_dir;
  int      is_dot;      /* "." or ".." synthetic entry (TB5) */
  long long size;
  time_t   mtime;
  struct ai_entry *next;
} ai_entry_t;

typedef struct ai_listing {
  ai_entry_t *head;
  size_t      count;
  /* Directory metadata for the page header/breadcrumbs. */
  char       *url_path;    /* request path, trailing slash included */
} ai_listing_t;

void ai_listing_free(ai_listing_t *l);

/*
 * Build the sorted listing for `rel` (root-relative, normalized) inside
 * `root_fd`, applying index.hidden, index.deny_hidden_patterns (TB3),
 * index.dirs_first, index.sort, index.order, natural_sort and the
 * ?sort=/?order= query overrides (Q94/Q124..Q131/Q164). Dot entries "." and
 * ".." are included when index.show_dot_entries (TB5); ".." never points
 * above the root (Q128). Special files are skipped (Q144).
 * Returns 0 on success, -1 on readdir/stat failure.
 */
int ai_collect(int root_fd, const cfg_t *cfg, const char *rel,
               const char *query, ai_listing_t **out);

/*
 * Render the HTML page for `l` into `out` (a buf_t the caller frees).
 * Includes the breadcrumbs (Q129), the configured columns, human sizes
 * (Q130), the configured date format (Q131), HTML escaping (Q132), the
 * minimal inline <style> with prefers-color-scheme dark (Q133/Q134) and
 * pagination when index.paginate (Q120). Never includes JavaScript and
 * never links an external stylesheet (Q133).
 * Returns 0 on success, -1 on OOM.
 */
int ai_render(const cfg_t *cfg, const ai_listing_t *l, buf_t *out);

/*
 * Convenience: collect + render in one call. `url_path` is the request path
 * (with trailing slash), `query` the raw query string or NULL.
 * Returns 0 on success, -1 on failure; *html is malloc'd.
 */
int ai_render_path(int root_fd, const cfg_t *cfg, const char *rel,
                   const char *query, char **html, size_t *len);

#endif /* NRHD_AUTOINDEX_H */
