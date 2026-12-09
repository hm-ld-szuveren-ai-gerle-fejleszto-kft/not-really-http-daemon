/*
 * nrhd — src/router.c
 * Step 8 router / method dispatch. Turns a parsed request into a response
 * (plan Step 8, Q89/Q90/Q94/Q95/Q161/Q162/Q167/TB2/TB6).
 *
 * The router is the only place that decides what a request *means*: which
 * method is acceptable, whether the target names a file or a directory,
 * whether a query parameter changes the rendering. Everything downstream —
 * security, serve, autoindex, archive — is a mechanism; the policy lives
 * here.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/archive.h>
#include <nrhd/autoindex.h>
#include <nrhd/config.h>
#include <nrhd/endpoints.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>
#include <nrhd/log.h>
#include <nrhd/markdown.h>
#include <nrhd/router.h>
#include <nrhd/security.h>
#include <nrhd/serve.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Methods (Q89/Q90/TB6)                                               */
/* ------------------------------------------------------------------ */

int router_method_supported(const char *method)
{
  if (!method)
    return 0;
  return strcmp(method, "GET") == 0 ||
         strcmp(method, "HEAD") == 0 ||
         strcmp(method, "OPTIONS") == 0;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/*
 * Answer with a plain-text error and the headers a well-behaved origin
 * sends with one (Q114/Q115). Returns 0 when the response went out.
 */
static int simple_error(int root_fd, const cfg_t *cfg, const http_req_t *req,
                        http_resp_t *resp, int status)
{
  const char *text = http_resp_status_text(status);
  /*
   * The error body must live on the heap. http_resp_set_body() does not
   * copy, and the connection driver frees resp.body once the response has
   * been written — freeing the address of a stack array is a bad-free that
   * aborts the worker. AddressSanitizer caught this on the first request.
   */
  char *body;
  size_t n;

  (void)root_fd;
  (void)cfg;
  (void)req;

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

/*
 * True when the query string carries ?sort= or ?order= (Q94). The autoindex
 * layer honours those; the router only has to notice them so that a listing
 * is regenerated rather than served from a cache the server does not have.
 */
static int query_has_sort(const char *q)
{
  if (!q)
    return 0;
  return strstr(q, "sort=") != NULL || strstr(q, "order=") != NULL;
}

/* ------------------------------------------------------------------ */
/* Dispatch                                                           */
/* ------------------------------------------------------------------ */

int router_dispatch(int root_fd, const cfg_t *cfg, const http_req_t *req,
                   http_resp_t *resp)
{
  const char *path;
  const char *method;
  int is_head;
  int sec_rc;
  char rel[4096];
  struct stat st;
  int keep_alive;

  if (!cfg || !req || !resp)
    return -1;

  path = req->path ? req->path : "/";
  method = req->method;
  is_head = (strcmp(method, "HEAD") == 0);
  keep_alive = req->keep_alive;

  /* ---- method (Q89/Q90/TB6) ---- */
  if (!router_method_supported(method)) {
    /*
     * TB6: an unsupported method is a 501, not a 405. The server does not
     * claim to allow the method at all, so "Not Implemented" is the honest
     * answer; 405 stays defined in the status table but never fires for a
     * static resource.
     */
    http_resp_init(resp, 501, is_head, 0);
    http_resp_set_allow(resp, "GET, HEAD, OPTIONS");
    http_resp_set_content_type(resp, "text/plain; charset=utf-8");
    http_resp_set_content_length(resp, 0);
    return 0;
  }

  /* ---- OPTIONS (Q89) ---- */
  if (strcmp(method, "OPTIONS") == 0) {
    http_resp_init(resp, 200, is_head, keep_alive);
    http_resp_set_allow(resp, "GET, HEAD, OPTIONS");
    http_resp_set_content_type(resp, "text/plain; charset=utf-8");
    http_resp_set_content_length(resp, 0);
    return 0;
  }

  /* ---- /healthz (Q167) ---- */
  if (endpoints_is_healthz(path)) {
    if (!cfg->features.healthz) {
      simple_error(root_fd, cfg, req, resp, 404);
      return 0;
    }
    return endpoints_healthz(resp, is_head, keep_alive);
  }

  /*
   * ---- /md/ markdown rendering ----
   *
   * This branch sits before sec_resolve because the request path and the
   * on-disk path differ: /md/foo is served from markdown/foo.md. md_serve
   * does the mapping itself and then resolves the mapped path through the
   * ordinary trust boundary, so the denylist, the symlink-escape check, the
   * special-file rule, and traversal rejection all still apply.
   *
   * When the feature is off, /md/ falls through to the normal file path and
   * 404s like any other unknown prefix, which is the quiet behaviour
   * auto-detection is meant to produce.
   */
  if (md_is_request(path) && cfg_markdown_enabled(cfg)) {
    int md_rc = md_serve(root_fd, cfg, req, resp);
    if (md_rc == 0)
      return 0;
    /* A mapping failure is a 404, not a fall-through. */
    simple_error(root_fd, cfg, req, resp, 404);
    return 0;
  }

  /*
   * ---- security: resolve the target before anything else touches it ----
   *
   * The denylist (TB3), the symlink-escape check (Q136), the special-file
   * rule (Q144) and the EACCES rule (Q158) all live in the security layer,
   * and every branch below trusts its verdict.
   */
  sec_rc = sec_resolve(root_fd, path, rel, sizeof(rel), &st);
  switch (sec_rc) {
  case 0:
    break;
  case -1:
    simple_error(root_fd, cfg, req, resp, 403);
    return 0;
  case -2:
    simple_error(root_fd, cfg, req, resp, 404);
    return 0;
  case -3:
    simple_error(root_fd, cfg, req, resp, 404);
    return 0;
  case -4:
    simple_error(root_fd, cfg, req, resp, 403);
    return 0;
  case -5:
    simple_error(root_fd, cfg, req, resp, 404);
    return 0;
  default:
    simple_error(root_fd, cfg, req, resp, 500);
    return 0;
  }

  /* ---- robots.txt (Q161/TB2) ---- */
  if (endpoints_is_robots(path)) {
    /*
     * Serve the file when it is there, 404 when it is not, and never
     * synthesize one. sec_resolve() has already established that the path
     * exists and is a regular file, so this is the ordinary file path.
     */
    int fd;
    fd = sec_open(root_fd, rel, O_RDONLY, NULL, 0, &st);
    if (fd < 0) {
      simple_error(root_fd, cfg, req, resp, 404);
      return 0;
    }
    return serve_file(root_fd, cfg, rel, fd, &st, req, resp);
  }

  /* ---- directory (Q95/Q124..Q131) ---- */
  if (S_ISDIR(st.st_mode)) {
    archive_kind_t kind;
    int wants_archive;
    char *html = NULL;
    size_t htmllen = 0;
    int rc;

    /*
     * A directory without a trailing slash is redirected so that relative
     * links inside the listing resolve against the directory rather than
     * against its parent (Q95). The Location is the same path with a '/'
     * appended; the query, if any, is carried across.
     */
    {
      size_t plen = strlen(path);
      if (plen == 0 || path[plen - 1] != '/') {
        char loc[4200];
        int n;
        /*
         * The redirect target is the same path with a '/' appended, and
         * the query carried across verbatim so that ?archive=targz on a
         * directory without a trailing slash still archives rather than
         * bouncing to a plain listing.
         */
        if (req->query && *req->query)
          n = snprintf(loc, sizeof(loc), "%s/?%s", path, req->query);
        else
          n = snprintf(loc, sizeof(loc), "%s/", path);
        if (n < 0 || (size_t)n >= sizeof(loc)) {
          simple_error(root_fd, cfg, req, resp, 500);
          return 0;
        }
        http_resp_init(resp, 301, is_head, keep_alive);
        http_resp_set_content_type(resp, "text/plain; charset=utf-8");
        http_resp_add_header(resp, "Location", loc);
        http_resp_set_content_length(resp, 0);
        return 0;
      }
    }

    wants_archive = archive_query_requested(req->query, &kind);
    if (wants_archive) {
      buf_t out;
      char *fname;
      int arc_rc;
      size_t out_len_saved = 0;

      /*
       * Archives are gated on the feature flags (Q165/Q166). Because Q118
       * forbids chunked transfer, an archive is buffered in memory up to a
       * cap and sent with a known Content-Length; above the cap the
       * archive layer reports -2 and the server answers 413.
       */
      if ((kind == NRHD_ARCHIVE_TARGZ && !cfg->features.tar_gz) ||
          (kind == NRHD_ARCHIVE_ZIP && !cfg->features.zip)) {
        simple_error(root_fd, cfg, req, resp, 404);
        return 0;
      }

      buf_init(&out);
      arc_rc = archive_build(root_fd, cfg, kind, rel, &out);
      out_len_saved = out.len;
      if (arc_rc == -2) {
        buf_free(&out);
        simple_error(root_fd, cfg, req, resp, 413);
        return 0;
      }
      if (arc_rc != 0) {
        buf_free(&out);
        simple_error(root_fd, cfg, req, resp, 500);
        return 0;
      }

      fname = archive_filename(cfg, kind, rel);
      http_resp_init(resp, 200, is_head, keep_alive);
      http_resp_set_content_type(resp, archive_content_type(kind));
      http_resp_set_content_length(resp, (long long)out.len);
      if (fname) {
        char disp[512];
        snprintf(disp, sizeof(disp), "attachment; filename=\"%s\"", fname);
        http_resp_set_content_disposition(resp, disp);
        free(fname);
      }
      /*
       * The response holds a pointer into `out`, and `out` is a local. The
       * bytes are copied into the response's own body before the buffer is
       * released, so the response stays valid after this frame returns.
       * http_resp_set_body() does not copy, so the copy is made here and
       * the buffer is freed once the response owns the bytes.
       */
      {
        char *copy = xmalloc(out.len ? out.len : 1);
        if (!copy) {
          buf_free(&out);
          simple_error(root_fd, cfg, req, resp, 500);
          return 0;
        }
        if (out.len)
          memcpy(copy, out.p, out.len);
        buf_free(&out);
        http_resp_set_body(resp, copy, out_len_saved);
        /* `copy` is now owned by the response's caller, which frees it
         * after http_resp_write(); it is not freed here. */
      }
      (void)htmllen;
      return 0;
    }

    /*
     * Plain autoindex. A directory never resolves to index.html (Q20): the
     * listing is always rendered, whether or not an index.html sits beside
     * it. ai_render_path() applies the sort/order query overrides (Q94)
     * and the hidden/deny/special rules (Q127/Q144/TB3) itself.
     */
    (void)query_has_sort(req->query);
    rc = ai_render_path(root_fd, cfg, rel, req->query, &html, &htmllen);
    if (rc != 0 || !html) {
      simple_error(root_fd, cfg, req, resp, 500);
      return 0;
    }

    /*
     * ai_render_path() hands back a buffer it owns and http_resp_set_body()
     * stores the pointer without copying. The response outlives this frame,
     * so the bytes are copied into storage the response keeps and the
     * original is released. Copying is the safe direction: a dangling
     * pointer would be read by http_resp_write() after the buffer is gone.
     */
    {
      char *copy = xmalloc(htmllen ? htmllen : 1);
      if (!copy) {
        free(html);
        simple_error(root_fd, cfg, req, resp, 500);
        return 0;
      }
      if (htmllen)
        memcpy(copy, html, htmllen);
      free(html);
      http_resp_init(resp, 200, is_head, keep_alive);
      http_resp_set_content_type(resp, "text/html; charset=utf-8");
      http_resp_set_content_length(resp, (long long)htmllen);
      http_resp_set_vary_accept_encoding(resp);
      http_resp_set_body(resp, copy, htmllen);
      /*
       * `copy` is owned by the caller of router_dispatch(), which frees it
       * with free() after http_resp_write() has read it. The response
       * struct has no owner field and the header is fixed, so the contract
       * is documented here rather than encoded in the type.
       */
      return 0;
    }
  }

  /* ---- regular file (Q96..Q100/Q137/Q155..Q157) ---- */
  {
    int fd;
    int serve_rc;

    fd = sec_open(root_fd, rel, O_RDONLY, NULL, 0, &st);
    if (fd < 0) {
      switch (fd) {
      case -1: simple_error(root_fd, cfg, req, resp, 403); break;
      case -4: simple_error(root_fd, cfg, req, resp, 403); break;
      default: simple_error(root_fd, cfg, req, resp, 404); break;
      }
      return 0;
    }

    serve_rc = serve_file(root_fd, cfg, rel, fd, &st, req, resp);
    /*
     * serve_file() attaches the descriptor to the response as an fd-backed
     * body. The response owns it from here: http_resp_write() reads it and
     * the connection driver closes it once the response is on the wire.
     * Closing it here would pull the descriptor out from under the
     * response, so the close belongs to the writer.
     */
    (void)serve_rc;
    return serve_rc;
  }
}
