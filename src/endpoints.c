/*
 * nrhd — src/endpoints.c
 * Step 13 non-archive endpoints: /healthz and robots.txt.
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
#include <sys/stat.h>
#include <unistd.h>

#include <nrhd/endpoints.h>
#include <nrhd/mime.h>
#include <nrhd/security.h>
#include <nrhd/util.h>

int endpoints_is_healthz(const char *path)
{
  return path && strcmp(path, "/healthz") == 0;
}

int endpoints_is_robots(const char *path)
{
  return path && strcmp(path, "/robots.txt") == 0;
}

int endpoints_healthz(http_resp_t *resp, int head_only, int keep_alive)
{
  /*
   * Heap-allocated: http_resp_set_body() does not copy and the connection
   * driver frees resp.body after writing. A static array here is a bad-free.
   */
  static const char text[] = "ok\n";
  char *body;

  if (!resp)
    return -1;

  body = malloc(sizeof(text));
  if (!body)
    return -1;
  memcpy(body, text, sizeof(text));

  http_resp_init(resp, 200, head_only, keep_alive);
  http_resp_set_content_type(resp, "text/plain; charset=utf-8");
  http_resp_set_body(resp, body, sizeof(text) - 1);
  http_resp_set_content_length(resp, (long long)(sizeof(text) - 1));
  return 0;
}

int endpoints_robots(int root_fd, const cfg_t *cfg, const http_req_t *req,
                     http_resp_t *resp)
{
  char rel[4096];
  struct stat st;
  int fd;
  int rc;

  if (!resp || !req)
    return -1;

  /*
   * Serve the file if present, else 404. Never synthesized (TB2/Q161): a
   * server that invents a robots.txt would be advertising a policy nobody
   * wrote.
   */
  {
    const char *p = req->path && req->path[0] == '/' ? req->path + 1
                                                     : (req->path ? req->path : "");
    snprintf(rel, sizeof(rel), "%s", p);
  }

  rc = sec_open(root_fd, rel, O_RDONLY, NULL, 0, &st);
  if (rc != 0) {
    /* Any failure — missing, denied, special — is a plain 404 here. */
    http_resp_init(resp, 404, req->method[0] == 'H' ? 1 : 0,
                  http_req_wants_keepalive(req));
    http_resp_set_content_type(resp, "text/plain; charset=utf-8");
    {
      /* Heap, for the same reason as endpoints_healthz above. */
      static const char text[] = "404 Not Found\n";
      char *b404 = malloc(sizeof(text));
      if (b404) {
        memcpy(b404, text, sizeof(text));
        http_resp_set_body(resp, b404, sizeof(text) - 1);
      }
    }
    http_resp_set_content_length(resp, 13);
    return 0;
  }
  fd = rc;

  http_resp_init(resp, 200, req->method[0] == 'H' ? 1 : 0,
                 http_req_wants_keepalive(req));
  http_resp_set_content_type(resp, mime_lookup(cfg, rel));
  http_resp_set_body_fd(resp, fd, 0, (long long)st.st_size);
  http_resp_set_content_length(resp, (long long)st.st_size);
  http_resp_set_last_modified(resp, st.st_mtime);
  return 0;
}
