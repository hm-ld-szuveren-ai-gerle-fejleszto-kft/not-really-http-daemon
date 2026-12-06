/*
 * nrhd — src/autoindex.c
 * Step 12 autoindex: the product's reason to exist. A directory never
 * resolves to index.html (Q20); it always renders a listing.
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
#include <time.h>
#include <unistd.h>

#include <nrhd/autoindex.h>
#include <nrhd/log.h>
#include <nrhd/security.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Listing storage                                                   */
/* ------------------------------------------------------------------ */

void ai_listing_free(ai_listing_t *l)
{
  ai_entry_t *e, *n;

  if (!l)
    return;
  e = l->head;
  while (e) {
    n = e->next;
    free(e->name);
    free(e->href);
    free(e);
    e = n;
  }
  free(l->url_path);
  free(l);
}

static int listing_append(ai_listing_t *l, ai_entry_t *e)
{
  ai_entry_t **tail;

  if (!l || !e)
    return -1;
  e->next = NULL;
  if (!l->head) {
    l->head = e;
  } else {
    tail = &l->head;
    while ((*tail)->next)
      tail = &(*tail)->next;
    (*tail)->next = e;
  }
  l->count++;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Sorting                                                            */
/* ------------------------------------------------------------------ */

/*
 * The sort configuration travels through an explicit context so the sort is
 * re-entrant: the server is a thread pool, and file-scope comparator state
 * would race between concurrent listings. qsort(3) cannot carry a context,
 * so a small bottom-up merge sort is used instead (stable, O(n log n), no
 * allocator beyond the two pointer arrays).
 */
typedef struct {
  int dirs_first;   /* Q126: directories before files */
  int desc;         /* Q125: direction of the primary key */
  int natural;      /* Q164: natural_cmp for the name key */
  int key;          /* 0=name 1=size 2=mtime */
} sort_ctx_t;

static int entry_cmp(const ai_entry_t *a, const ai_entry_t *b,
                      const sort_ctx_t *ctx)
{
  /*
   * Initialized rather than assigned by the switch below. GCC's
   * -Wmaybe-uninitialized cannot prove ctx->key is always one of the handled
   * values and rejects the unchecked form under -Werror; clang accepts it,
   * so this only surfaced in CI.
   */
  int r = 0;

  /*
   * Synthetic "." / ".." entries (TB5) stay pinned to the top so the parent
   * link is always easy to find, regardless of the primary key.
   */
  if (a->is_dot != b->is_dot)
    return a->is_dot ? -1 : 1;
  if (a->is_dot) {
    r = strcmp(a->name, b->name);   /* "." before ".." */
    return r;
  }

  if (ctx->dirs_first && a->is_dir != b->is_dir)
    return a->is_dir ? -1 : 1;

  switch (ctx->key) {
  case 0:
    r = ctx->natural ? natural_cmp((const void *)&a->name,
                                   (const void *)&b->name)
                     : strcmp(a->name, b->name);
    break;
  case 1:
    r = a->size < b->size ? -1 : (a->size > b->size ? 1 : 0);
    break;
  default:
    r = a->mtime < b->mtime ? -1 : (a->mtime > b->mtime ? 1 : 0);
    break;
  }

  if (ctx->desc)
    r = -r;
  if (r == 0) {
    /* Deterministic tiebreak on the name, always ascending. */
    r = strcmp(a->name, b->name);
  }
  return r;
}

/*
 * Bottom-up merge sort. Each pass merges adjacent runs of length `width`
 * (1, 2, 4, ...) into sorted runs of length 2*width. Runs that overrun the
 * array are handled by clamping, so a trailing odd element is simply merged
 * against nothing. Two arrays are required because a merge must read from
 * one while writing to the other; they are swapped each pass.
 */
static void merge_sort(ai_entry_t **arr, ai_entry_t **tmp, size_t n,
                       const sort_ctx_t *ctx)
{
  size_t width;

  for (width = 1; width < n; width *= 2) {
    size_t lo = 0;
    while (lo < n) {
      size_t mid = lo + width;
      size_t hi = mid + width;
      size_t i, j, k;

      if (mid > n)
        mid = n;
      if (hi > n)
        hi = n;

      i = lo;
      j = mid;
      k = lo;
      while (i < mid && j < hi) {
        if (entry_cmp(arr[i], arr[j], ctx) <= 0)
          tmp[k++] = arr[i++];
        else
          tmp[k++] = arr[j++];
      }
      while (i < mid)
        tmp[k++] = arr[i++];
      while (j < hi)
        tmp[k++] = arr[j++];
      memcpy(arr + lo, tmp + lo, (hi - lo) * sizeof(*arr));

      lo += width * 2;
    }
  }
}

static void sort_entries(ai_listing_t *l, const sort_ctx_t *ctx)
{
  ai_entry_t **arr, **tmp;
  ai_entry_t *e;
  size_t i = 0;

  if (!l || !l->head || !l->head->next)
    return;

  arr = malloc(l->count * sizeof(*arr));
  tmp = malloc(l->count * sizeof(*tmp));
  if (!arr || !tmp) {
    free(arr);
    free(tmp);
    return; /* an unsorted listing is still a valid listing */
  }

  for (e = l->head; e; e = e->next)
    arr[i++] = e;

  merge_sort(arr, tmp, l->count, ctx);

  l->head = arr[0];
  for (i = 0; i + 1 < l->count; i++)
    arr[i]->next = arr[i + 1];
  arr[l->count - 1]->next = NULL;

  free(arr);
  free(tmp);
}

/* ------------------------------------------------------------------ */
/* Query overrides (Q94)                                              */
/* ------------------------------------------------------------------ */

/* Extract a parameter's value from a raw query string. Returns a malloc'd
 * copy or NULL. */
static char *query_value(const char *query, const char *key)
{
  size_t klen;
  const char *p;

  if (!query || !key)
    return NULL;
  klen = strlen(key);
  p = query;

  while (*p) {
    const char *amp;
    size_t namelen;

    amp = strchr(p, '&');
    namelen = amp ? (size_t)(amp - p) : strlen(p);

    if (namelen > klen && p[klen] == '=' &&
        strncmp(p, key, klen) == 0) {
      size_t vlen = namelen - klen - 1;
      char *v = malloc(vlen + 1);
      if (!v)
        return NULL;
      memcpy(v, p + klen + 1, vlen);
      v[vlen] = '\0';
      return v;
    }
    if (!amp)
      break;
    p = amp + 1;
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Collection                                                         */
/* ------------------------------------------------------------------ */

/* Percent-encode one entry name for an href relative to the listing. */
static char *entry_href(const char *name, int is_dir)
{
  buf_t b;
  char *enc;

  buf_init(&b);
  enc = url_encode_component(name);
  if (!enc) {
    buf_free(&b);
    return NULL;
  }
  if (buf_append_str(&b, enc) != 0) {
    free(enc);
    buf_free(&b);
    return NULL;
  }
  free(enc);

  /* A directory href carries a trailing slash so the router does not have to
   * issue a second redirect (Q95). */
  if (is_dir && buf_append_str(&b, "/") != 0) {
    buf_free(&b);
    return NULL;
  }
  return b.p; /* ownership transfers */
}

/* Build the synthetic "." or ".." entry. */
static ai_entry_t *make_dot_entry(const char *name, const char *href)
{
  ai_entry_t *e = calloc(1, sizeof(*e));

  if (!e)
    return NULL;
  e->name = xstrdup(name);
  e->href = xstrdup(href);
  if (!e->name || !e->href) {
    free(e->name);
    free(e->href);
    free(e);
    return NULL;
  }
  e->is_dir = 1;
  e->is_dot = 1;
  e->size = 0;
  e->mtime = 0;
  return e;
}

int ai_collect(int root_fd, const cfg_t *cfg, const char *rel,
               const char *query, ai_listing_t **out)
{
  ai_listing_t *l;
  DIR *d;
  struct dirent *de;
  char path[4096];
  int at_root;
  sort_ctx_t ctx;

  if (!out || !cfg)
    return -1;
  *out = NULL;

  l = calloc(1, sizeof(*l));
  if (!l)
    return -1;

  /* Resolve the sort configuration, including ?sort=/?order= overrides
   * (Q94). An invalid override is ignored, keeping the configured value. */
  {
    char *s = NULL, *o = NULL;

    ctx.dirs_first = cfg->index.dirs_first;
    ctx.natural = cfg->index.natural_sort;
    ctx.desc = (cfg->index.order && strcmp(cfg->index.order, "asc") == 0)
               ? 0 : 1;

    /*
     * Default before consulting the config. index.sort is always set by the
     * loader, but a NULL there would leave ctx.key uninitialised for the
     * comparator to read; GCC's -Wmaybe-uninitialized is right to object
     * even though a loaded config cannot reach that path.
     */
    ctx.key = 2;   /* mtime, matching the schema default */

    if (cfg->index.sort) {
      if (strcmp(cfg->index.sort, "name") == 0)
        ctx.key = 0;
      else if (strcmp(cfg->index.sort, "size") == 0)
        ctx.key = 1;
      else
        ctx.key = 2;
    }

    if (query) {
      s = query_value(query, "sort");
      o = query_value(query, "order");
    }
    if (s) {
      if (strcmp(s, "name") == 0)
        ctx.key = 0;
      else if (strcmp(s, "size") == 0)
        ctx.key = 1;
      else if (strcmp(s, "mtime") == 0)
        ctx.key = 2;
      free(s);
    }
    if (o) {
      if (strcmp(o, "asc") == 0)
        ctx.desc = 0;
      else if (strcmp(o, "desc") == 0)
        ctx.desc = 1;
      free(o);
    }
  }

  /*
   * Resolve the directory through the anchored root descriptor. A leading
   * "/" in `rel` is stripped: the path is root-relative by contract, and an
   * absolute path would make openat(2) ignore the anchor and walk the whole
   * filesystem. An empty path is the root itself, spelled ".".
   */
  {
    const char *r = rel ? rel : "";
    while (*r == '/')
      r++;
    snprintf(path, sizeof(path), "%s", *r ? r : ".");
  }
  at_root = (path[0] == '.' && path[1] == '\0');

  {
    int dfd;

    if (at_root) {
      dfd = dup(root_fd);
    } else {
      dfd = openat(root_fd, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (dfd < 0) {
      log_debug("ai_collect: open(%s): %s", path, strerror(errno));
      free(l);
      return -1;
    }
    d = fdopendir(dfd);
    if (!d) {
      close(dfd);
      free(l);
      return -1;
    }
  }

  /*
   * Synthetic entries. "." always links to the current directory; ".." links
   * to the parent but never above the root (Q128): at the root it points at
   * "." instead. Both are rendered when index.show_dot_entries (TB5), and
   * ".." additionally requires index.parent.
   */
  if (cfg->index.show_dot_entries) {
    ai_entry_t *e;

    e = make_dot_entry(".", "./");
    if (e && listing_append(l, e) != 0) {
      free(e->name);
      free(e->href);
      free(e);
    }
    if (cfg->index.parent) {
      e = make_dot_entry("..", at_root ? "./" : "../");
      if (e && listing_append(l, e) != 0) {
        free(e->name);
        free(e->href);
        free(e);
      }
    }
  }

  while ((de = readdir(d)) != NULL) {
    ai_entry_t *e;
    struct stat st;
    const char *name = de->d_name;

    /* readdir yields "." and ".."; the synthetic entries above cover them. */
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
      continue;

    /* Hide dotfiles when configured (Q127). index.hidden is the switch;
     * show_dot_entries additionally un-hides them when set. */
    if (name[0] == '.' && cfg->index.hidden && !cfg->index.show_dot_entries)
      continue;

    /* Denylist: omitted from listings entirely (TB3). */
    if (sec_is_denied(cfg, name))
      continue;

    /* Follow symlinks so a symlinked directory lists as a directory, but
     * skip anything that resolves to a special file (Q144). */
    if (fstatat(dirfd(d), name, &st, 0) != 0) {
      /* A vanished or unreachable entry is simply skipped. */
      continue;
    }
    if (sec_is_special(st.st_mode))
      continue;

    e = calloc(1, sizeof(*e));
    if (!e)
      continue;
    e->name = xstrdup(name);
    e->is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    e->is_dot = 0;
    e->size = (long long)st.st_size;
    e->mtime = st.st_mtime;
    e->href = entry_href(name, e->is_dir);

    if (!e->name || !e->href) {
      free(e->name);
      free(e->href);
      free(e);
      continue;
    }
    if (listing_append(l, e) != 0) {
      free(e->name);
      free(e->href);
      free(e);
    }
  }

  closedir(d);

  sort_entries(l, &ctx);

  l->url_path = rel ? xstrdup(rel) : xstrdup("/");
  if (!l->url_path) {
    ai_listing_free(l);
    return -1;
  }
  *out = l;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                          */
/* ------------------------------------------------------------------ */

/*
 * The only CSS in the product (Q133/Q134): essentially unstyled, plus a
 * minimal inline <style> that honours prefers-color-scheme: dark. No
 * external stylesheet, no JavaScript.
 */
static const char *const page_css =
  "<style>"
  ":root{color-scheme:light dark}"
  "body{font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;"
  "margin:0;padding:2rem;background:#fff;color:#111}"
  "h1{font-size:1rem;font-weight:600;margin:0 0 1rem}"
  "nav{margin-bottom:1rem;font-size:.85rem}"
  "table{border-collapse:collapse;width:100%}"
  "th,td{text-align:left;padding:.25rem .75rem;"
  "border-bottom:1px solid #ddd}"
  "th{font-weight:600}"
  "td.size,td.mtime{white-space:nowrap}"
  "a{color:#06c;text-decoration:none}"
  "a:hover{text-decoration:underline}"
  "@media(prefers-color-scheme:dark){"
  "body{background:#111;color:#eee}"
  "th,td{border-bottom-color:#333}"
  "a{color:#6cf}"
  "}"
  "</style>";

/*
 * True when `name` is among the configured columns. An empty column list
 * (the default from cfg_defaults) falls back to the schema default
 * name+size+mtime (Q124).
 */
static int has_column(const cfg_t *cfg, const char *name)
{
  size_t i;

  if (cfg->index.ncolumns == 0)
    return strcmp(name, "name") == 0 || strcmp(name, "size") == 0 ||
           strcmp(name, "mtime") == 0;
  for (i = 0; i < cfg->index.ncolumns; i++) {
    if (cfg->index.columns[i] && strcmp(cfg->index.columns[i], name) == 0)
      return 1;
  }
  return 0;
}

/*
 * Render the breadcrumbs (Q129). Each segment is HTML-escaped in the label
 * and percent-encoded in a cumulative href, so "/a/b/" links to /, /a/ and
 * /a/b/ — every intermediate link points at a directory and carries its
 * trailing slash, avoiding a redirect hop.
 */
static int render_breadcrumbs(buf_t *b, const char *url_path)
{
  buf_t prefix;
  const char *p;
  char *seg = NULL;
  size_t i, n;
  int rc = -1;

  if (!url_path)
    return -1;
  if (buf_append_str(b, "<nav><a href=\"/\">~</a>") != 0)
    return -1;

  buf_init(&prefix);
  if (buf_append_str(&prefix, "/") != 0)
    goto done;

  n = strlen(url_path);
  seg = malloc(n + 1);
  if (!seg)
    goto done;

  p = url_path;
  while (*p) {
    char *enc, *esc;

    while (*p == '/')
      p++;
    if (!*p)
      break;
    for (i = 0; *p && *p != '/'; i++)
      seg[i] = *p++;
    seg[i] = '\0';

    /* Cumulative path for this segment, with a trailing slash. */
    if (buf_append_str(&prefix, seg) != 0 ||
        buf_append_str(&prefix, "/") != 0)
      goto done;
    enc = url_encode_component(prefix.p ? prefix.p : "/");
    esc = html_escape(seg);
    if (buf_printf(b, "<a href=\"%s\">%s</a> ",
                   enc ? enc : (prefix.p ? prefix.p : "/"),
                   esc ? esc : seg) != 0) {
      free(enc);
      free(esc);
      goto done;
    }
    free(enc);
    free(esc);

    /* Drop the trailing slash; the next iteration re-adds it. */
    prefix.len--;
    prefix.p[prefix.len] = '\0';
  }
  rc = 0;

done:
  /* The single free site for seg; the error paths above jump here. */
  free(seg);
  seg = NULL;
  buf_free(&prefix);
  if (rc == 0 && buf_append_str(b, "</nav>") != 0)
    return -1;
  return rc;
}

/* Render one table row for entry `e`, honouring index.columns (Q124). */
static int render_row(buf_t *b, const cfg_t *cfg, const ai_entry_t *e)
{
  if (buf_append_str(b, "<tr>") != 0)
    return -1;

  if (has_column(cfg, "name")) {
    char *esc = html_escape(e->name);
    if (buf_printf(b, "<td><a href=\"%s\">%s</a></td>",
                   e->href ? e->href : "", esc ? esc : "") != 0) {
      free(esc);
      return -1;
    }
    free(esc);
  }

  if (has_column(cfg, "size")) {
    if (cfg->index.human_sizes) {
      char sizebuf[32];
      fmt_size((uintmax_t)(e->size < 0 ? 0 : e->size), sizebuf,
               sizeof(sizebuf));
      if (buf_printf(b, "<td class=\"size\">%s</td>", sizebuf) != 0)
        return -1;
    } else {
      if (buf_printf(b, "<td class=\"size\">%lld</td>", e->size) != 0)
        return -1;
    }
  }

  if (has_column(cfg, "mtime")) {
    char datebuf[64];
    const char *df = cfg->index.date_format;
    if (df && strcmp(df, "rfc") == 0) {
      fmt_http_date(e->mtime, datebuf, sizeof(datebuf));
    } else if (df && strcmp(df, "relative") == 0) {
      fmt_relative_date(e->mtime, time(NULL), datebuf, sizeof(datebuf));
    } else {
      fmt_iso_date(e->mtime, datebuf, sizeof(datebuf));
    }
    if (buf_printf(b, "<td class=\"mtime\">%s</td>", datebuf) != 0)
      return -1;
  }

  return buf_append_str(b, "</tr>\n");
}

/* Header row for the configured columns. */
static int render_header(buf_t *b, const cfg_t *cfg)
{
  if (buf_append_str(b, "<table>\n<thead><tr>") != 0)
    return -1;
  if (has_column(cfg, "name") && buf_append_str(b, "<th>Name</th>") != 0)
    return -1;
  if (has_column(cfg, "size") && buf_append_str(b, "<th>Size</th>") != 0)
    return -1;
  if (has_column(cfg, "mtime") && buf_append_str(b, "<th>Modified</th>") != 0)
    return -1;
  return buf_append_str(b, "</tr></thead>\n<tbody>\n");
}

int ai_render(const cfg_t *cfg, const ai_listing_t *l, buf_t *out)
{
  const ai_entry_t *e;
  size_t rendered = 0;

  if (!cfg || !l || !out)
    return -1;

  buf_init(out);

  if (buf_append_str(out, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n") != 0)
    return -1;
  if (buf_append_str(out, "<meta charset=\"utf-8\">\n") != 0)
    return -1;
  if (buf_append_str(out, "<meta name=\"viewport\" "
                      "content=\"width=device-width,initial-scale=1\">\n") != 0)
    return -1;
  if (buf_append_str(out, "<title>Index of ") != 0)
    return -1;
  {
    char *esc = html_escape(l->url_path ? l->url_path : "/");
    if (buf_append_str(out, esc ? esc : "/") != 0) {
      free(esc);
      return -1;
    }
    free(esc);
  }
  if (buf_append_str(out, "</title>\n") != 0)
    return -1;
  if (buf_append_str(out, page_css) != 0)
    return -1;
  if (buf_append_str(out, "</head>\n<body>\n") != 0)
    return -1;

  if (buf_append_str(out, "<h1>Index of ") != 0)
    return -1;
  {
    char *esc = html_escape(l->url_path ? l->url_path : "/");
    if (buf_append_str(out, esc ? esc : "/") != 0) {
      free(esc);
      return -1;
    }
    free(esc);
  }
  if (buf_append_str(out, "</h1>\n") != 0)
    return -1;

  if (cfg->index.breadcrumbs && render_breadcrumbs(out, l->url_path) != 0)
    return -1;

  if (render_header(out, cfg) != 0)
    return -1;

  /*
   * Pagination (Q120): off by default, so every entry is rendered. When on,
   * at most index.page_size entries are rendered per page. The fixed
   * ai_render() contract carries no page offset, so pages beyond the first
   * are reached by the router re-invoking the pipeline with ?page=N; the
   * note below tells the visitor there is more.
   */
  for (e = l->head; e; e = e->next) {
    if (cfg->index.paginate &&
        rendered >= (size_t)cfg->index.page_size)
      break;
    if (render_row(out, cfg, e) != 0)
      return -1;
    rendered++;
  }

  if (buf_append_str(out, "</tbody>\n</table>\n") != 0)
    return -1;

  if (cfg->index.paginate && l->count > rendered) {
    if (buf_printf(out, "<p>Showing %zu of %zu entries.</p>\n",
                   rendered, l->count) != 0)
      return -1;
  }

  if (buf_append_str(out, "</body>\n</html>\n") != 0)
    return -1;
  return out->p ? 0 : -1;
}

int ai_render_path(int root_fd, const cfg_t *cfg, const char *rel,
                   const char *query, char **html, size_t *len)
{
  ai_listing_t *l = NULL;
  buf_t b;
  int rc;

  if (!html)
    return -1;
  *html = NULL;

  rc = ai_collect(root_fd, cfg, rel, query, &l);
  if (rc != 0)
    return -1;

  buf_init(&b);
  rc = ai_render(cfg, l, &b);
  if (rc != 0) {
    buf_free(&b);
    ai_listing_free(l);
    return -1;
  }

  *html = b.p;
  if (len)
    *len = b.len;
  else
    buf_free(&b);

  ai_listing_free(l);
  return 0;
}
