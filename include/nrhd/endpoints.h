/*
 * nrhd — include/nrhd/endpoints.h
 * Step 13 non-archive endpoints: /healthz and robots.txt.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_ENDPOINTS_H
#define NRHD_ENDPOINTS_H

#include <stddef.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>

/*
 * True when `path` is the health endpoint ("/healthz").
 */
int endpoints_is_healthz(const char *path);

/*
 * True when `path` is the robots endpoint ("/robots.txt").
 */
int endpoints_is_robots(const char *path);

/*
 * Handle /healthz: 200 + text/plain "ok\n" when features.healthz, else
 * the router should 404. Returns 0 on success.
 */
int endpoints_healthz(http_resp_t *resp, int head_only, int keep_alive);

/*
 * Handle /robots.txt: serve the file from the document root if present,
 * else 404. Never synthesizes a robots.txt (TB2/Q161).
 * Returns 0 on success (resp filled), non-zero when unanswerable.
 */
int endpoints_robots(int root_fd, const cfg_t *cfg, const http_req_t *req,
                     http_resp_t *resp);

#endif /* NRHD_ENDPOINTS_H */
