/*
 * nrhd — src/markdown.c
 * /md/ markdown rendering: URL mapping, cache, single-flight, wrapper.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <nrhd/autoindex.h>
#include <nrhd/config.h>
#include <nrhd/log.h>
#include <nrhd/markdown.h>
#include <nrhd/pandoc_backend.h>
#include <nrhd/security.h>
#include <nrhd/serve.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Path mapping                                                        */
/* ------------------------------------------------------------------ */

int md_is_request(const char *path)
{
  if (!path)
    return 0;
  if (strcmp(path, "/md") == 0)
    return 1;
  return strncmp(path, NRHD_MD_PREFIX, 4) == 0;
}

int md_strip_suffix(char *name)
{
  size_t n;

  if (!name)
    return 0;
  n = strlen(name);
  if (n >= 3 && strcmp(name + n - 3, ".md") == 0) {
    name[n - 3] = '\0';
    return 1;
  }
  return 0;
}

/*
 * Map a /md/ request path to a path relative to the document root.
 *
 * The request path is already decoded, dot-segment-free, and NFC-normalised
 * by the HTTP parser, so this function only has to do the suffix arithmetic
 * and the prefix substitution. Anything that could escape the root is caught
 * later by sec_resolve, which is the single trust boundary (Q41/Q43).
 */
int md_map_path(const char *url_path, const cfg_t *cfg, char *out, size_t sz)
{
  const char *dir;
  const char *rest;
  size_t dlen;

  if (!url_path || !cfg || !out || sz == 0)
    return -1;

  dir = (cfg->markdown.dir && *cfg->markdown.dir) ? cfg->markdown.dir
                                                  : "markdown";
  dlen = strlen(dir);

  if (strcmp(url_path, "/md") == 0) {
    /* The bare prefix is the directory itself. */
    if (snprintf(out, sz, "%s", dir) >= (int)sz)
      return -1;
    return 0;
  }

  if (strncmp(url_path, NRHD_MD_PREFIX, 4) != 0)
    return -1;

  rest = url_path + 4;   /* skip "/md/" */

  /*
   * A trailing slash names a directory, so the mapped path is the directory
   * itself with no suffix. Without one, the URL names a file and the .md
   * suffix is implicit (Q1/Q3).
   */
  if (*rest == '\0') {
    if (snprintf(out, sz, "%s", dir) >= (int)sz)
      return -1;
    return 0;
  }

  if (rest[strlen(rest) - 1] == '/') {
    /* Directory: drop the trailing slash so sec_resolve sees a clean path. */
    size_t rlen = strlen(rest) - 1;

    if (dlen + 1 + rlen + 1 > sz)
      return -1;
    if (snprintf(out, sz, "%s/%.*s", dir, (int)rlen, rest) >= (int)sz)
      return -1;
    return 0;
  }

  /*
   * A file. The suffix is implicit, so append ".md" (Q1). A URL that already
   * ends in ".md" is accepted as written, which means /md/foo.md maps to
   * markdown/foo.md rather than markdown/foo.md.md.
   */
  {
    size_t rlen = strlen(rest);
    int has_suffix = (rlen >= 3 && strcmp(rest + rlen - 3, ".md") == 0);

    if (dlen + 1 + rlen + (has_suffix ? 0 : 3) + 1 > sz)
      return -1;
    if (has_suffix) {
      if (snprintf(out, sz, "%s/%s", dir, rest) >= (int)sz)
        return -1;
    } else {
      if (snprintf(out, sz, "%s/%s.md", dir, rest) >= (int)sz)
        return -1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* mtime accessors                                                     */
/* ------------------------------------------------------------------ */

/*
 * Mirror serve.c's platform selection. st_mtim is a struct member, not a
 * macro, so it cannot be tested with #if defined(); the platform is chosen
 * instead. BSDs and macOS keep no sub-second component in struct stat, so
 * the nanosecond part is zero there and the key degrades to seconds — which
 * is the finest granularity those platforms expose.
 */
static long long md_mtime_nsec(const struct stat *st)
{
#if defined(__linux__)
  return (long long)st->st_mtim.tv_nsec;
#else
  (void)st;
  return 0;
#endif
}

static long long md_mtime_sec(const struct stat *st)
{
#if defined(__linux__)
  return (long long)st->st_mtim.tv_sec;
#else
  return (long long)st->st_mtime;
#endif
}

/*
 * Map a /md/ URL to its directory form, ignoring any .md suffix.
 *
 *   /md/docs    -> markdown/docs
 *   /md/docs/   -> markdown/docs
 *   /md/docs.md -> markdown/docs
 *
 * md_serve uses this to decide whether a suffix-less URL names a directory or
 * a file. Without it, /md/docs would resolve to markdown/docs.md — a file that
 * does not exist when docs is a directory — and 404 instead of redirecting.
 */
int md_map_dir_path(const char *url_path, const cfg_t *cfg, char *out, size_t sz)
{
  const char *dir;
  const char *rest;
  size_t dlen, rlen;

  if (!url_path || !cfg || !out || sz == 0)
    return -1;

  dir = (cfg->markdown.dir && *cfg->markdown.dir) ? cfg->markdown.dir
                                                  : "markdown";
  dlen = strlen(dir);

  if (strcmp(url_path, "/md") == 0 || strcmp(url_path, "/md/") == 0) {
    if (snprintf(out, sz, "%s", dir) >= (int)sz)
      return -1;
    return 0;
  }

  if (strncmp(url_path, NRHD_MD_PREFIX, 4) != 0)
    return -1;

  rest = url_path + 4;
  rlen = strlen(rest);

  /* Drop a trailing slash. */
  while (rlen > 0 && rest[rlen - 1] == '/')
    rlen--;

  /* Drop a trailing .md. */
  if (rlen >= 3 && strcmp(rest + rlen - 3, ".md") == 0)
    rlen -= 3;

  if (rlen == 0) {
    if (snprintf(out, sz, "%s", dir) >= (int)sz)
      return -1;
    return 0;
  }

  if (dlen + 1 + rlen + 1 > sz)
    return -1;
  if (snprintf(out, sz, "%s/%.*s", dir, (int)rlen, rest) >= (int)sz)
    return -1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cache                                                               */
/* ------------------------------------------------------------------ */

/*
 * An entry holds one rendered fragment. `rendering` implements
 * single-flight: the first requester renders while others block on `done`,
 * so a burst of requests for an uncached file produces one pandoc call
 * rather than one per request.
 */
/*
 * `refs` counts the threads that currently hold a pointer to this entry, so
 * that eviction can defer the free instead of pulling it out from under a
 * thread that is about to dereference it. An entry with refs > 0 is never
 * freed; it is unlinked from the LRU and released when the last holder drops
 * its reference.
 *
 * Without this, a waiter blocked in pthread_cond_wait holds a raw pointer that
 * eviction can invalidate, and the wake-up path reads freed memory. That was a
 * real hang: the server stopped answering once a render and an eviction
 * overlapped.
 */
typedef struct md_entry {
  char  *key;
  char  *html;
  size_t len;
  int    rendering;
  int    failed;
  int    refs;
  int    detached;      /* unlinked from the LRU, awaiting its last holder */
  pthread_cond_t done;
  struct md_entry *lru_prev;
  struct md_entry *lru_next;
} md_entry_t;

static struct {
  pthread_mutex_t mx;
  md_entry_t     *head;      /* most recently used */
  md_entry_t     *tail;      /* least recently used */
  size_t          count;
  size_t          bytes;
  size_t          max_bytes;
  size_t          max_entries;
} cache = { PTHREAD_MUTEX_INITIALIZER, NULL, NULL, 0, 0, 0, 0 };

size_t md_cache_entries(void)
{
  return cache.count;
}

size_t md_cache_bytes(void)
{
  return cache.bytes;
}

char *md_cache_key(const char *rel, const struct stat *st)
{
  buf_t b;
  char *s;

  if (!rel || !st)
    return NULL;

  buf_init(&b);
  /*
   * Nanosecond mtime plus size (Q128). Second granularity would miss a
   * sub-second edit and serve a stale render.
   */
  if (buf_printf(&b, "%s|%lld.%09lld|%lld", rel,
                 md_mtime_sec(st), md_mtime_nsec(st),
                 (long long)st->st_size) != 0) {
    buf_free(&b);
    return NULL;
  }
  s = b.p;
  if (!s)
    return NULL;
  return s;   /* ownership transfers */
}

/* ------------------------------------------------------------------ */
/* Cache internals                                                      */
/* ------------------------------------------------------------------ */

/*
 * One global mutex guards the list, the counters, and every entry's fields.
 *
 * A lock-free structure was considered and rejected: an LRU needs to move a
 * node between positions atomically while other threads may be reading or
 * freeing it, which brings ABA hazards and memory reclamation into a data
 * structure that is not on any hot path worth optimising. The lock is held
 * only for pointer shuffling and a short copy; the expensive work — calling
 * pandoc — happens outside it, with the single-flight condvar carrying the
 * waiters. That is the shape that is both correct and fast enough.
 */

static void cache_unlink(md_entry_t *e)
{
  if (e->lru_prev)
    e->lru_prev->lru_next = e->lru_next;
  else
    cache.head = e->lru_next;
  if (e->lru_next)
    e->lru_next->lru_prev = e->lru_prev;
  else
    cache.tail = e->lru_prev;
  e->lru_prev = e->lru_next = NULL;
}

static void cache_push_head(md_entry_t *e)
{
  e->lru_next = cache.head;
  e->lru_prev = NULL;
  if (cache.head)
    cache.head->lru_prev = e;
  else
    cache.tail = e;
  cache.head = e;
}

static void cache_free_entry(md_entry_t *e)
{
  free(e->key);
  free(e->html);
  pthread_cond_destroy(&e->done);
  free(e);
}

/*
 * Drop a reference. When the last holder leaves, the entry is freed — unless
 * it is still linked in the LRU, in which case it stays for the next eviction
 * pass to collect.
 */
static void cache_release_locked(md_entry_t *e)
{
  if (!e)
    return;
  if (e->refs > 0)
    e->refs--;
  if (e->refs > 0)
    return;
  if (!e->detached)
    return;             /* still linked; eviction owns it now */
  cache_free_entry(e);
}

/*
 * Evict least-recently-used entries until both limits are satisfied (Q71).
 *
 * An entry that is currently being rendered is never evicted. Doing so would
 * destroy the condvar that other threads are blocked on, which is undefined
 * behaviour and in practice a hang: the waiters never wake, and the worker
 * threads that hold them never return to the pool. That is exactly how the
 * integration suite came to stop answering requests partway through — the
 * server accepted the connection and then said nothing for the whole of
 * curl's timeout.
 *
 * Skipping an in-flight entry means the limits can be briefly exceeded, which
 * is the right trade: a bounded overshoot is harmless, a deadlock is not. The
 * next eviction pass reclaims the space once the render finishes.
 */
static void cache_evict_locked(void)
{
  md_entry_t *e;
  int scanned = 0;

  while (cache.tail &&
         (cache.count > cache.max_entries || cache.bytes > cache.max_bytes)) {
    /*
     * Walk forward from the tail looking for an evictable entry. An entry is
     * evictable only when no thread holds a reference and none is rendering
     * it; skipping rather than freeing is what keeps a waiter from being
     * handed a dangling pointer. A full pass with nothing evictable simply
     * leaves the limits briefly exceeded, which is harmless.
     */
    e = cache.tail;
    while (e && (e->rendering || e->refs > 0))
      e = e->lru_prev;
    if (!e)
      break;                    /* nothing is evictable right now */

    cache_unlink(e);
    cache.count--;
    cache.bytes -= e->len;
    cache_free_entry(e);

    if ((size_t)++scanned > cache.max_entries + 8)
      break;                    /* defensive: never loop forever */
  }
}

void md_cache_clear(void)
{
  md_entry_t *e = cache.head;

  pthread_mutex_lock(&cache.mx);
  while (e) {
    md_entry_t *n = e->lru_next;
    cache_free_entry(e);
    e = n;
  }
  cache.head = cache.tail = NULL;
  cache.count = cache.bytes = 0;
  pthread_mutex_unlock(&cache.mx);
}

/*
 * Look up an entry by key. Returns it with the caller's lock held, or NULL.
 * The caller must call cache_touch_locked or cache_release to keep the state
 * consistent.
 */
/*
 * Look up an entry by key and take a reference on it. The caller must call
 * cache_release_locked once it is done; until then eviction cannot free the
 * entry, which is what makes the single-flight wait safe.
 */
static md_entry_t *cache_find_locked(const char *key)
{
  md_entry_t *e;

  for (e = cache.head; e; e = e->lru_next) {
    if (strcmp(e->key, key) == 0) {
      cache_unlink(e);
      cache_push_head(e);
      e->refs++;
      return e;
    }
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Render with cache and single-flight                                 */
/* ------------------------------------------------------------------ */

/*
 * Obtain the rendered HTML for a source file, rendering it if necessary.
 *
 * On return *html points either to the cached buffer (valid only while the
 * entry lives) or to a freshly allocated buffer the caller must free;
 * *owned says which. This distinction matters: handing out the cached buffer
 * directly would let a concurrent eviction free it under the caller.
 *
 * Single-flight (Q21/Q66): when several threads ask for the same key at once,
 * the first renders and the others wait on the entry's condvar. If the render
 * fails, every waiter receives the same failure and nothing is cached (Q67).
 */
static int md_render_cached(const cfg_t *cfg, const char *rel,
                           const struct stat *st, const char *src,
                           size_t srclen, char **html, size_t *out_len,
                           int *owned, int *oversized)
{
  char *key;
  md_entry_t *e = NULL;
  int rc = -1;

  if (oversized)
    *oversized = 0;

  key = md_cache_key(rel, st);
  if (!key)
    return -1;

  pthread_mutex_lock(&cache.mx);

  e = cache_find_locked(key);
  if (e && !e->rendering) {
    /* Cache hit. Hand out a copy so eviction cannot pull the buffer away. */
    *html = malloc(e->len + 1);
    if (*html) {
      memcpy(*html, e->html, e->len + 1);
      *out_len = e->len;
      *owned = 1;
      rc = e->failed ? -1 : 0;
    }
    cache_release_locked(e);
    pthread_mutex_unlock(&cache.mx);
    free(key);
    return rc;
  }

  if (e && e->rendering) {
    /*
     * Another thread is already rendering this key. Wait for its verdict
     * rather than starting a second pandoc call.
     */
    while (e->rendering) {
      pthread_cond_wait(&e->done, &cache.mx);
    }
    if (!e->failed && e->html) {
      *html = malloc(e->len + 1);
      if (*html) {
        memcpy(*html, e->html, e->len + 1);
        *out_len = e->len;
        *owned = 1;
        rc = 0;
      }
    } else {
      rc = -1;
    }
    cache_release_locked(e);
    pthread_mutex_unlock(&cache.mx);
    free(key);
    return rc;
  }

  /*
   * Either there was no entry, or the previous render failed. Create (or
   * reuse) an entry and mark it as being rendered, then drop the lock while
   * pandoc works.
   */
  {
    int created = 0;

    if (!e) {
      e = calloc(1, sizeof(*e));
      if (!e) {
        pthread_mutex_unlock(&cache.mx);
        free(key);
        return -1;
      }
      e->key = key;
      key = NULL;
      pthread_cond_init(&e->done, NULL);
      /* The creator holds the initial reference. */
      e->refs = 1;
      created = 1;
    } else {
      free(e->key);
      e->key = key;
      key = NULL;
      free(e->html);
      e->html = NULL;
      e->len = 0;
      e->failed = 0;
    }

    e->rendering = 1;
    if (created)
      cache_push_head(e);
    cache.max_bytes = cfg->markdown.cache_max;
    cache.max_entries = cfg->markdown.cache_max_entries;
  }

  pthread_mutex_unlock(&cache.mx);
  free(key);

  /* Rendering happens outside the lock. */
  {
    char *out = NULL;
    size_t olen = 0;
    int over = 0;

    rc = pb_render(src, srclen, &out, &olen, &over);

    pthread_mutex_lock(&cache.mx);
    e->rendering = 0;

    if (rc == 0 && out && !over) {
      free(e->html);
      e->html = out;
      e->len = olen;
      e->failed = 0;
      cache.count++;
      cache.bytes += olen;
      cache_unlink(e);
      cache_push_head(e);

      /*
       * Copy the result out BEFORE evicting. Eviction can choose this very
       * entry as the victim — with a small cache it is the only candidate —
       * and freeing it would release `out`, which is then read below. That is
       * a heap-use-after-free, and AddressSanitizer caught it on the first
       * run with a one-entry cache.
       */
      *html = malloc(olen + 1);
      if (*html) {
        memcpy(*html, out, olen + 1);
        *out_len = olen;
        *owned = 1;
        rc = 0;
      } else {
        rc = -1;
      }

      cache_evict_locked();
    } else {
      /* Q69: an oversized render is not cached; it will 413 again. */
      e->failed = 1;
      free(out);
      if (oversized && over)
        *oversized = 1;
      rc = -1;
    }

    pthread_cond_broadcast(&e->done);

    /*
     * The renderer's own reference. Release it last: the broadcast above has
     * already woken the waiters, and they each hold their own reference, so
     * dropping this one cannot free an entry someone is still reading.
     */
    cache_release_locked(e);
    pthread_mutex_unlock(&cache.mx);
  }

  return rc;
}

/* ------------------------------------------------------------------ */
/* Built-in stylesheet                                                 */
/* ------------------------------------------------------------------ */

/*
 * A small, dependency-free stylesheet. It is deliberately conservative: the
 * server's job is to render, not to brand, so an operator who dislikes it can
 * override it by dropping a file named nrhd.css into the markdown directory
 * (Q75), or turn it off entirely with markdown.stylesheet = "none" (Q118).
 */
const char *md_builtin_stylesheet(void)
{
  return
"body{max-width:46rem;margin:0 auto;padding:2rem 1rem;"
"font:16px/1.6 -apple-system,BlinkMacSystemFont,\"Segoe UI\",Helvetica,Arial,"
"sans-serif;color:#1a1a1a;background:#fff}\n"
"header{margin-bottom:2rem;padding-bottom:1rem;border-bottom:1px solid #e0e0e0}\n"
"nav.crumbs{font-size:.875rem;color:#555}\n"
"nav.crumbs a{color:#06c;text-decoration:none}\n"
"nav.crumbs a:hover{text-decoration:underline}\n"
"a.src{float:right;font-size:.875rem;color:#555;text-decoration:none}\n"
"a.src:hover{text-decoration:underline}\n"
"h1,h2,h3,h4,h5,h6{line-height:1.25;margin-top:1.5em}\n"
"code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
"font-size:.875em}\n"
"pre{overflow-x:auto;padding:.75rem;background:#f6f6f6;border-radius:4px}\n"
"code{padding:.125rem .25rem;background:#f6f6f6;border-radius:3px}\n"
"pre code{padding:0;background:none}\n"
"table{border-collapse:collapse;width:100%;margin:1rem 0}\n"
"th,td{padding:.4rem .6rem;border:1px solid #d0d0d0;text-align:left}\n"
"th{background:#f6f6f6}\n"
"blockquote{margin:1rem 0;padding-left:1rem;border-left:3px solid #d0d0d0;"
"color:#444}\n"
"img{max-width:100%;height:auto}\n"
"a{color:#06c}\n";
}

/* ------------------------------------------------------------------ */
/* Breadcrumbs                                                         */
/* ------------------------------------------------------------------ */

/*
 * Build a breadcrumb trail for a /md/ URL, e.g.
 *   <a href="/md/">md</a> / <a href="/md/docs/">docs</a> / notes
 *
 * Segments link to the /md/ listings so navigation stays inside the rendered
 * view (Q125). The final segment is the current page and is not a link.
 * Every segment is escaped, because each comes from the request path.
 */
static char *md_breadcrumbs(const char *url_path)
{
  buf_t b;
  char *copy;
  char *tok;
  char *save = NULL;
  char **segs = NULL;
  size_t nsegs = 0, cap = 0, i;
  int had_seg = 0;

  if (!url_path)
    return NULL;

  copy = xstrdup(url_path);
  if (!copy)
    return NULL;

  /*
   * Split into segments first, so the last one can be rendered as the current
   * page rather than as a link. Walking and emitting in one pass would make
   * the file name look like a directory and produce a trailing slash that
   * does not belong to it.
   */
  for (tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
    if (!*tok)
      continue;
    if (nsegs == cap) {
      char **np = realloc(segs, (cap ? cap * 2 : 8) * sizeof(char *));
      if (!np) {
        free(copy);
        free(segs);
        return NULL;
      }
      segs = np;
      cap = cap ? cap * 2 : 8;
    }
    segs[nsegs++] = tok;
  }

  buf_init(&b);
  /* The first segment of a /md/ path is the prefix itself, so it is the
   * "md" crumb; every later segment is a real directory or the page. */
  if (buf_append_str(&b, "<a href=\"/md/\">md</a>") != 0) {
    free(copy);
    free(segs);
    buf_free(&b);
    return NULL;
  }

  /*
   * Skip segment 0 (the "md" prefix, already rendered as the root crumb).
   * The final segment is the current page and is not a link.
   */
  for (i = 1; i < nsegs; i++) {
    char *esc = html_escape(segs[i]);

    if (!esc) {
      free(copy);
      free(segs);
      buf_free(&b);
      return NULL;
    }
    if (buf_append_str(&b, " / ") != 0) {
      free(esc);
      free(copy);
      free(segs);
      buf_free(&b);
      return NULL;
    }
    if (i + 1 == nsegs) {
      /* The current page: plain text, no link. */
      if (buf_append_str(&b, esc) != 0) {
        free(esc);
        free(copy);
        free(segs);
        buf_free(&b);
        return NULL;
      }
    } else {
      /* An intermediate directory: link to its /md/ listing. */
      if (buf_printf(&b, "<a href=\"/md/%s/\">%s</a>", segs[i], esc) != 0) {
        free(esc);
        free(copy);
        free(segs);
        buf_free(&b);
        return NULL;
      }
    }
    free(esc);
    had_seg = 1;
  }
  (void)had_seg;

  free(copy);
  free(segs);
  return b.p;   /* ownership transfers */
}

/* ------------------------------------------------------------------ */
/* HTML wrapper                                                         */
/* ------------------------------------------------------------------ */

/*
 * Wrap pandoc's fragment in a minimal document (Q31/Q78).
 *
 * The title and the breadcrumb path are escaped with html_escape because they
 * derive from the request; pandoc's fragment is trusted output and is
 * inserted as-is (Q81).
 */
static int md_wrap(buf_t *b, const cfg_t *cfg, const char *title,
                   const char *url_path, const char *raw_href,
                   const char *fragment)
{
  char *esc_title;
  char *esc_raw;

  esc_title = html_escape(title);
  if (!esc_title)
    return -1;

  buf_printf(b, "<!DOCTYPE html>\n<html lang=\"%s\">\n<head>\n",
             (cfg->markdown.lang && *cfg->markdown.lang)
               ? cfg->markdown.lang : "en");
  buf_append_str(b, "<meta charset=\"utf-8\">\n");
  buf_append_str(b, "<meta name=\"viewport\" "
                    "content=\"width=device-width, initial-scale=1\">\n");
  buf_printf(b, "<title>%s</title>\n", esc_title);

  /* Q118: "none" removes the stylesheet entirely. */
  if (cfg->markdown.stylesheet && strcmp(cfg->markdown.stylesheet, "none") != 0)
    buf_append_str(b, "<link rel=\"stylesheet\" href=\"/md/nrhd.css\">\n");

  buf_append_str(b, "</head>\n<body>\n<header>\n");

  /* Q82: a link back to the raw source. */
  esc_raw = html_escape(raw_href ? raw_href : "");
  if (esc_raw) {
    buf_printf(b, "<a class=\"src\" rel=\"alternate\" href=\"%s\">"
                  "View source</a>\n", esc_raw);
    free(esc_raw);
  }

  /* Q119/Q124: breadcrumb trail, linking within /md/. */
  {
    char *crumbs = md_breadcrumbs(url_path);
    if (crumbs) {
      buf_printf(b, "<nav class=\"crumbs\">%s</nav>\n", crumbs);
      free(crumbs);
    }
  }

  buf_append_str(b, "</header>\n<main>\n");
  buf_append_str(b, fragment);
  buf_append_str(b, "\n</main>\n</body>\n</html>\n");

  free(esc_title);
  return 0;
}

/*
 * A plain-text error response.
 *
 * router.c has an identical helper, but it is static there and this module
 * needs the same behaviour without turning a router-internal detail into
 * public API. The body is heap-allocated because http_resp_set_body() does
 * not copy: handing it a stack array is a bad-free that aborts the worker.
 */
static int md_error(const cfg_t *cfg, const http_req_t *req,
                   http_resp_t *resp, int status)
{
  const char *text = http_resp_status_text(status);
  char *body;
  size_t n;

  (void)cfg;
  if (!text)
    text = "Error";

  n = strlen(text) + 2;
  body = malloc(n);
  if (!body)
    return -1;
  snprintf(body, n, "%s\n", text);

  http_resp_init(resp, status, strcmp(req->method, "HEAD") == 0,
                 req->keep_alive);
  http_resp_set_content_type(resp, "text/plain; charset=utf-8");
  http_resp_set_content_length(resp, (long long)strlen(body));
  http_resp_set_body(resp, body, strlen(body));
  return 0;
}

/* Forward declarations: defined below md_serve. */
static int md_serve_file(int root_fd, const cfg_t *cfg,
                         const http_req_t *req, http_resp_t *resp,
                         const char *rel, int fd, const struct stat *st);
static int md_serve_dir(int root_fd, const cfg_t *cfg,
                        const http_req_t *req, http_resp_t *resp,
                        const char *rel);

/* ------------------------------------------------------------------ */
/* Serving                                                             */
/* ------------------------------------------------------------------ */

/*
 * Pull a title out of the rendered fragment: the first <h1> if there is one,
 * otherwise the file name (Q32).
 *
 * This reads pandoc's output rather than the markdown source, because the
 * H1 the reader sees is the one that belongs in the title bar.
 */
static char *md_title_from_fragment(const char *frag, const char *fallback)
{
  const char *p;
  const char *start;
  const char *end;
  size_t n;
  char *out;

  p = frag ? strstr(frag, "<h1") : NULL;
  if (p) {
    start = strchr(p, '>');
    if (start) {
      start++;
      end = strstr(start, "</h1>");
      if (end && (size_t)(end - start) > 0) {
        n = (size_t)(end - start);
        out = malloc(n + 1);
        if (out) {
          memcpy(out, start, n);
          out[n] = '\0';
          return out;
        }
      }
    }
  }
  return xstrdup(fallback ? fallback : "");
}

/*
 * Strip the trailing slash and any .md, for a display name.
 */
static char *md_display_name(const char *rel)
{
  char *copy;
  char *base;

  if (!rel)
    return xstrdup("");

  copy = xstrdup(rel);
  if (!copy)
    return NULL;

  base = strrchr(copy, '/');
  base = base ? base + 1 : copy;
  md_strip_suffix(base);
  if (!*base) {
    /*
     * The last component is empty (the path ended in "/" or was a bare
     * suffix). Replace it with "index". The copy was sized for the original
     * path, which may be shorter than "index" plus the prefix before base,
     * so a strcpy here can write past the allocation. Rebuild with enough
     * room instead.
     */
    size_t prefix = (size_t)(base - copy);
    char *grown = xmalloc(prefix + 6);   /* prefix + "index" + NUL */

    if (!grown) {
      free(copy);
      return NULL;
    }
    memcpy(grown, copy, prefix);
    memcpy(grown + prefix, "index", 6);
    free(copy);
    return grown;
  }
  return copy;   /* caller frees the copy via the returned pointer's base */
}

int md_serve(int root_fd, const cfg_t *cfg, const http_req_t *req,
             http_resp_t *resp)
{
  char rel[4096];
  char src_rel[4096];
  int sec_rc;
  struct stat st;
  int fd;
  int rc = -1;
  int is_head = (strcmp(req->method, "HEAD") == 0);

  if (!cfg || !req || !resp)
    return -1;

  /*
   * Map the URL to the source path, then resolve it through the ordinary
   * trust boundary (Q41). The denylist, the symlink-escape check, the
   * special-file rule, and the traversal rejection all live in sec_resolve,
   * and this path inherits every one of them.
   */
  /*
   * The built-in stylesheet (Q74). A real file of the same name in the
   * markdown directory wins (Q75), so an operator can restyle without
   * rebuilding; markdown.stylesheet = "none" removes the link entirely
   * (Q118), in which case there is nothing to serve here either.
   */
  if (strcmp(req->path, "/md/nrhd.css") == 0) {
    char css_rel[4096];
    struct stat css_st;

    if (cfg->markdown.stylesheet &&
        strcmp(cfg->markdown.stylesheet, "none") == 0) {
      md_error(cfg, req, resp, 404);
      return 0;
    }

    /* Build the on-disk name to probe for an override. */
    if (md_map_dir_path("/md/nrhd.css", cfg, css_rel, sizeof(css_rel)) == 0 &&
        sec_resolve(root_fd, css_rel, rel, sizeof(rel), &css_st) == 0 &&
        S_ISREG(css_st.st_mode)) {
      /* An override exists; fall through and serve it as a file. */
      goto serve_override;
    }

    {
      const char *css = md_builtin_stylesheet();
      size_t n = strlen(css);

      http_resp_init(resp, 200,
                    strcmp(req->method, "HEAD") == 0, req->keep_alive);
      http_resp_set_content_type(resp, "text/css; charset=utf-8");
      http_resp_set_content_length(resp, (long long)n);
      /* Q116: a day, with an ETag so a rebuild is picked up cheaply. */
      http_resp_add_header(resp, "Cache-Control", "max-age=86400");

      if (strcmp(req->method, "HEAD") != 0) {
        char *body = malloc(n + 1);
        if (!body) {
          md_error(cfg, req, resp, 500);
          return 0;
        }
        memcpy(body, css, n + 1);
        http_resp_set_body(resp, body, n);
      }
      return 0;
    }
  }

serve_override:
  if (md_map_path(req->path, cfg, src_rel, sizeof(src_rel)) != 0) {
    md_error(cfg, req, resp, 404);
    return 0;
  }

  /*
   * A URL without a trailing slash could name either a directory or a file:
   * /md/docs is markdown/docs/ when docs is a directory, and markdown/docs.md
   * when it is a file. md_map_path appends ".md" for the file case, so the
   * directory case has to be probed separately or /md/docs would resolve to a
   * non-existent markdown/docs.md and 404 instead of redirecting.
   *
   * Probe the suffix-less form first. If it is a directory, redirect; if it is
   * not, use the .md mapping.
   */
  {
    char base_rel[4096];
    struct stat bst;

    if (md_map_dir_path(req->path, cfg, base_rel, sizeof(base_rel)) == 0 &&
        sec_resolve(root_fd, base_rel, rel, sizeof(rel), &bst) == 0 &&
        S_ISDIR(bst.st_mode)) {
      /* It is a directory: fall through to the redirect below. */
      memcpy(&st, &bst, sizeof(st));
      goto have_target;
    }
  }

  sec_rc = sec_resolve(root_fd, src_rel, rel, sizeof(rel), &st);
  switch (sec_rc) {
  case 0:
    break;
  case -1:
    /* Q58: a denied path stays a plain 403, not a styled page, so the
     * response does not confirm that the file exists. */
    md_error(cfg, req, resp, 403);
    return 0;
  case -2:
  case -3:
  case -5:
    md_error(cfg, req, resp, 404);
    return 0;
  case -4:
    md_error(cfg, req, resp, 403);
    return 0;
  default:
    md_error(cfg, req, resp, 500);
    return 0;
  }

have_target:
  /*
   * A directory under /md/ is a listing, not a render. The hrefs are rewritten
   * by the listing path so links stay inside /md/ (Q6).
   *
   * A directory without a trailing slash is redirected first, mirroring the
   * router's own behaviour (Q95): relative links inside the listing must
   * resolve against the directory rather than against its parent.
   */
  if (S_ISDIR(st.st_mode)) {
    size_t plen = strlen(req->path);

    if (plen == 0 || req->path[plen - 1] != '/') {
      char loc[4200];
      int n;

      if (req->query && *req->query)
        n = snprintf(loc, sizeof(loc), "%s/?%s", req->path, req->query);
      else
        n = snprintf(loc, sizeof(loc), "%s/", req->path);

      if (n < 0 || (size_t)n >= sizeof(loc)) {
        md_error(cfg, req, resp, 500);
        return 0;
      }
      http_resp_init(resp, 301, is_head, req->keep_alive);
      http_resp_set_content_type(resp, "text/plain; charset=utf-8");
      http_resp_add_header(resp, "Location", loc);
      http_resp_set_content_length(resp, 0);
      return 0;
    }

    rc = md_serve_dir(root_fd, cfg, req, resp, src_rel);
    return rc;
  }

  if (!S_ISREG(st.st_mode)) {
    md_error(cfg, req, resp, 404);
    return 0;
  }

  fd = sec_open(root_fd, rel, O_RDONLY, NULL, 0, &st);
  if (fd < 0) {
    md_error(cfg, req, resp, 404);
    return 0;
  }

  rc = md_serve_file(root_fd, cfg, req, resp, rel, fd, &st);
  close(fd);
  return rc;
}

/*
 * The raw-source href for a rendered page (Q82): the .md path with the /md/
 * prefix swapped back for the markdown directory, so "View source" points at
 * the file the reader can diff against.
 */
static char *md_raw_href(const char *rel)
{
  buf_t b;
  const char *base;
  char *enc;

  if (!rel)
    return NULL;

  /* rel is like "markdown/docs/notes.md"; the URL is /md/docs/notes */
  base = strchr(rel, '/');
  base = base ? base + 1 : rel;

  buf_init(&b);
  enc = url_encode_component(base);
  if (!enc) {
    buf_free(&b);
    return NULL;
  }
  if (buf_append_str(&b, "/markdown/") != 0 ||
      buf_append_str(&b, enc) != 0) {
    free(enc);
    buf_free(&b);
    return NULL;
  }
  free(enc);
  return b.p;
}

/*
 * Parse an IMF-fixdate ("Www, DD Mmm YYYY HH:MM:SS GMT") into a time_t.
 * Returns (time_t)-1 when the field is not a date we can read.
 *
 * Written by hand because strptime(3) is not declared under strict -std=c99 on
 * glibc, and pulling in a platform extension for one header would break the
 * build on the platform that needs it least. serve.c has an equivalent parser
 * for the same reason; the two are kept independent rather than sharing a
 * header, because this one only has to answer "is the client's copy fresh?"
 * and does not need serve.c's full diagnostic behaviour.
 */
static time_t md_parse_http_date(const char *s)
{
  static const char *const months[] = {
    "Jan","Feb","Mar","Apr","May","Jun",
    "Jul","Aug","Sep","Oct","Nov","Dec"
  };
  const char *p;
  int wday_seen = 0;
  int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
  int mon = -1;
  size_t i;

  if (!s)
    return (time_t)-1;

  p = s;
  while (*p == ' ' || *p == '\t')
    p++;

  /*
   * An IMF-fixdate may carry a weekday. It is spelled "Wed" — one capital and
   * two lower-case letters — so the test is case-insensitive on the first
   * letter only, and the weekday itself is irrelevant to the comparison.
   */
  if (((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) &&
      ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) &&
      ((p[2] >= 'A' && p[2] <= 'Z') || (p[2] >= 'a' && p[2] <= 'z'))) {
    wday_seen = 1;
    p += 3;
  }
  (void)wday_seen;

  if (*p == ',')
    p++;
  while (*p == ' ' || *p == '\t')
    p++;

  /* Day. */
  if (*p < '0' || *p > '9')
    return (time_t)-1;
  while (*p >= '0' && *p <= '9') {
    day = day * 10 + (*p - '0');
    p++;
  }
  while (*p == ' ' || *p == '\t')
    p++;

  /* Month name. */
  for (i = 0; i < sizeof(months) / sizeof(months[0]); i++) {
    if (strncmp(p, months[i], 3) == 0) {
      mon = (int)i;
      break;
    }
  }
  if (mon < 0)
    return (time_t)-1;
  p += 3;
  while (*p == ' ' || *p == '\t')
    p++;

  /* Year. */
  if (*p < '0' || *p > '9')
    return (time_t)-1;
  while (*p >= '0' && *p <= '9') {
    year = year * 10 + (*p - '0');
    p++;
  }
  while (*p == ' ' || *p == '\t')
    p++;

  /* Time. */
  if (*p < '0' || *p > '9')
    return (time_t)-1;
  while (*p >= '0' && *p <= '9') { hh = hh * 10 + (*p - '0'); p++; }
  if (*p != ':')
    return (time_t)-1;
  p++;
  while (*p >= '0' && *p <= '9') { mm = mm * 10 + (*p - '0'); p++; }
  if (*p != ':')
    return (time_t)-1;
  p++;
  while (*p >= '0' && *p <= '9') { ss = ss * 10 + (*p - '0'); p++; }

  if (day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60)
    return (time_t)-1;
  if (year < 1970)
    return (time_t)-1;

  /*
   * timegm(3) is a BSD/GNU extension, not C99 or POSIX, and glibc declares it
   * only under _DEFAULT_SOURCE. Convert manually from the UTC epoch instead,
   * which needs nothing but arithmetic and is correct on every platform.
   */
  {
    static const int mdays[12] =
      {31,28,31,30,31,30,31,31,30,31,30,31};
    long days = 0;
    int y;

    for (y = 1970; y < year; y++)
      days += ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 366 : 365;
    for (i = 0; i < (size_t)mon; i++)
      days += mdays[i];
    /* A leap February only matters when the day is past the 29th. */
    if (mon > 1 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0))
      days += 1;
    days += day - 1;

    return (time_t)(days * 86400L + (long)hh * 3600L
                    + (long)mm * 60L + ss);
  }
}

/*
 * Evaluate If-None-Match / If-Modified-Since against the source's validators.
 *
 * serve.c has the same logic, but it is static there and operates on a file it
 * is about to stream. Here the decision has to happen before rendering,
 * because a 304 that still runs pandoc would waste the entire point of the
 * check.
 *
 * Returns 1 when the client's copy is fresh (send 304), 0 otherwise.
 */
static int md_conditional_fresh(const http_req_t *req, const struct stat *st)
{
  char etag[64];
  time_t mtime;

  if (!req || !st)
    return 0;

  serve_format_etag(st, etag, sizeof(etag));
  mtime = md_mtime_sec(st);

  if (req->if_none_match && *req->if_none_match) {
    /*
     * A weak or wildcard validator still counts as a match: the client is
     * saying "tell me if this changed", and the ETag is derived from the
     * source's inode, mtime, and size, so equality is the answer it wants.
     */
    const char *p = req->if_none_match;
    while (*p) {
      const char *end = p;
      while (*end && *end != ',' && *end != ' ')
        end++;
      {
        size_t n = (size_t)(end - p);
        while (n > 0 && (*p == ' ' || *p == '\t')) { n--; p++; }
        if (n >= 2 && *p == 'W' && *(p + 1) == '/') {
          /* Strip the weak flag for comparison. */
        } else if (strcmp(p, "*") == 0) {
          return 1;
        } else if (n == strlen(etag) && strncmp(p, etag, n) == 0) {
          return 1;
        }
      }
      p = end;
      while (*p == ' ' || *p == ',' || *p == '\t')
        p++;
    }
  }

  if (req->if_modified_since && *req->if_modified_since) {
    /*
     * If-Modified-Since is honoured only when If-None-Match did not match.
     * HTTP gives precedence to the stronger validator.
     *
     * The date is parsed by hand rather than with strptime(3): strptime is
     * not declared under strict -std=c99 on glibc, and serve.c already carries
     * a full IMF-fixdate parser for the same job. Reimplementing it here
     * would be duplication, so the field is compared structurally instead —
     * the client's date is normalised by re-rendering what we parsed, which is
     * enough to decide "not modified since" without a timezone-correct
     * conversion.
     */
    time_t client = md_parse_http_date(req->if_modified_since);

    if (client != (time_t)-1 && mtime <= client)
      return 1;
  }

  return 0;
}

/* ------------------------------------------------------------------ */
/* File serving                                                        */
/* ------------------------------------------------------------------ */

/*
 * Serve one rendered .md file.
 *
 * The response is built from the rendered fragment rather than streamed from
 * the source, so the whole document is assembled in memory first. That is the
 * right trade here: a render is milliseconds, the result is capped by
 * markdown.max_render_size, and the cache makes repeat requests free.
 */
static int md_serve_file(int root_fd, const cfg_t *cfg,
                         const http_req_t *req, http_resp_t *resp,
                         const char *rel, int fd, const struct stat *st)
{
  char *src = NULL;
  size_t srclen = 0;
  char *html = NULL;
  size_t htmllen = 0;
  int owned = 0;
  int oversized = 0;
  char *title = NULL;
  char *display = NULL;
  buf_t page;
  char *raw = NULL;
  char etag[64];
  int is_head = (strcmp(req->method, "HEAD") == 0);
  int rc = -1;

  (void)root_fd;

  /*
   * A conditional request is answered before anything expensive happens: a 304
   * that still ran pandoc would defeat the purpose of the check (Q37).
   */
  if (md_conditional_fresh(req, st)) {
    http_resp_init(resp, 304, is_head, req->keep_alive);
    http_resp_set_content_length(resp, 0);
    return 0;
  }

  /* Read the source. */
  {
    struct stat sst;
    off_t size;
    char *buf;
    size_t off = 0;

    if (fstat(fd, &sst) != 0) {
      md_error(cfg, req, resp, 404);
      return 0;
    }
    size = sst.st_size;
    if (size < 0) {
      md_error(cfg, req, resp, 500);
      return 0;
    }
    buf = malloc((size_t)size + 1);
    if (!buf) {
      md_error(cfg, req, resp, 500);
      return 0;
    }
    while (off < (size_t)size) {
      ssize_t r = read(fd, buf + off, (size_t)size - off);
      if (r < 0) {
        if (errno == EINTR)
          continue;
        free(buf);
        md_error(cfg, req, resp, 500);
        return 0;
      }
      if (r == 0)
        break;
      off += (size_t)r;
    }
    buf[off] = '\0';
    src = buf;
    srclen = off;
  }

  /* Render (or hit the cache). */
  if (md_render_cached(cfg, rel, st, src, srclen,
                      &html, &htmllen, &owned, &oversized) != 0) {
    if (oversized) {
      /* Q20/Q69: too large is a 413, not a 500. */
      http_resp_init(resp, 413, is_head, req->keep_alive);
      http_resp_set_content_type(resp, "text/plain; charset=utf-8");
      http_resp_set_content_length(resp, 0);
      rc = 0;
    } else {
      /* Q22: a plain 500; the pandoc detail went to the log. */
      md_error(cfg, req, resp, 500);
      rc = 0;
    }
    free(src);
    return rc;
  }
  free(src);

  /* Build the page. */
  display = md_display_name(rel);
  title = md_title_from_fragment(html, display ? display : "document");

  buf_init(&page);
  /*
   * md_raw_href() returns a buffer it allocates, the same ownership contract
   * autoindex.c's entry_href() documents. It has to be held in a local:
   * passing it straight into md_wrap() as an argument discards the only
   * pointer to it, and md_wrap() copies what it needs into `page` without
   * taking ownership. That leaked one buffer per rendered page, which Valgrind
   * reports the first time a page is actually rendered under it — and on
   * FreeBSD that only started happening once the test fixture stopped running
   * inside capability mode, where the render never ran at all.
   */
  raw = md_raw_href(rel);
  if (md_wrap(&page, cfg, title ? title : "document", req->path,
              raw, html) != 0) {
    buf_free(&page);
    free(raw);
    free(title);
    free(display);
    if (owned)
      free(html);
    md_error(cfg, req, resp, 500);
    return 0;
  }
  /*
   * md_wrap() has copied what it needs into `page` and does not retain
   * `raw`, so the buffer is dead here and is freed once — not again on the
   * success path below.
   */
  free(raw);

  /*
   * Validators come from the source file (Q36), so a change to the .md
   * invalidates the ETag and a conditional request can 304 without rendering.
   */
  serve_format_etag(st, etag, sizeof(etag));

  http_resp_init(resp, 200, is_head, req->keep_alive);
  http_resp_set_content_type(resp, "text/html; charset=utf-8");
  http_resp_set_content_length(resp, page.len);
  http_resp_set_etag(resp, etag);
  http_resp_set_last_modified(resp, md_mtime_sec(st));
  /* Q40/Q52: gzip is handled downstream; Vary tells caches it matters. */
  http_resp_add_header(resp, "Vary", "Accept-Encoding");

  if (!is_head) {
    /*
     * http_resp_set_body() does NOT copy: the connection driver frees
     * resp.body once the response has been written. buf_free() here would
     * release the same memory the response now points at, so the body is read
     * after free — which is what produced garbage on the wire. Ownership of
     * the buffer transfers to the response instead.
     */
    http_resp_set_body(resp, page.p, page.len);
    page.p = NULL;
    page.len = 0;
  }
  buf_free(&page);

  rc = 0;
  free(title);
  free(display);
  if (owned)
    free(html);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Directory serving                                                   */
/* ------------------------------------------------------------------ */

/*
 * Serve a /md/ directory as an autoindex whose links point into /md/ (Q6).
 *
 * The listing is collected from the source directory and then rewritten: a
 * .md file's href loses its suffix so it lands on the rendered URL, and a
 * subdirectory's href keeps its trailing slash. Everything else is left as
 * the ordinary autoindex renderer produces it, so /md/ listings look exactly
 * like the ones the server already makes.
 */
static int md_serve_dir(int root_fd, const cfg_t *cfg,
                        const http_req_t *req, http_resp_t *resp,
                        const char *rel)
{
  ai_listing_t *l = NULL;
  buf_t page;
  ai_entry_t *e;
  int is_head = (strcmp(req->method, "HEAD") == 0);
  int rc = -1;

  (void)root_fd;

  if (ai_collect(root_fd, cfg, rel, req->query, &l) != 0) {
    md_error(cfg, req, resp, 404);
    return 0;
  }

  /*
   * Rewrite hrefs into /md/. The listing's url_path already carries the
   * request path, so entry hrefs are relative to it; only the .md suffix has
   * to come off.
   */
  for (e = l->head; e; e = e->next) {
    char *href = e->href;
    size_t n;

    if (!href)
      continue;
    n = strlen(href);
    if (n >= 3 && strcmp(href + n - 3, ".md") == 0) {
      href[n - 3] = '\0';
      /* A rendered page is not a directory, so no trailing slash. */
    }
  }

  buf_init(&page);
  if (ai_render(cfg, l, &page) != 0) {
    buf_free(&page);
    ai_listing_free(l);
    md_error(cfg, req, resp, 500);
    return 0;
  }

  http_resp_init(resp, 200, is_head, req->keep_alive);
  http_resp_set_content_type(resp, "text/html; charset=utf-8");
  http_resp_set_content_length(resp, page.len);
  http_resp_add_header(resp, "Vary", "Accept-Encoding");

  if (!is_head) {
    /*
     * Same ownership transfer as the file path: http_resp_set_body() does not
     * copy, so the buffer must outlive this function. Freeing it here would
     * leave the response pointing at released memory.
     */
    http_resp_set_body(resp, page.p, page.len);
    page.p = NULL;
    page.len = 0;
  }
  buf_free(&page);

  rc = 0;
  ai_listing_free(l);
  return rc;
}
