/*
 * nrhd — include/nrhd/router.h
 * Step 8 router / method dispatch. Turns a parsed request into a response.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_ROUTER_H
#define NRHD_ROUTER_H

#include <sys/types.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>

/*
 * Dispatch one request. `root_fd` is the pre-opened document root.
 * The response is fully formed in `resp` (headers finalized, body attached
 * or fd-backed) when this returns 0; the caller writes it with
 * http_resp_write(). A non-zero return means the request could not be
 * answered at all (client vanished) and the caller should just close.
 *
 * Routing rules (Step 8):
 *   GET/HEAD/OPTIONS accepted; anything else -> 501 (Q90/TB6)
 *   OPTIONS -> 200 + Allow: GET, HEAD, OPTIONS, no body
 *   /healthz -> 200 when features.healthz (Q167)
 *   robots.txt -> serve if present else 404 (Q161/TB2); never synthesized
 *   directory -> 301 to add trailing slash (Q95), then autoindex or archive
 *   file      -> serve (Step 10)
 *   query ?sort=/?order= honored for listings (Q94)
 *   query ?archive=targz|zip honored for directories (Step 13)
 */
int router_dispatch(int root_fd, const cfg_t *cfg, const http_req_t *req,
                   http_resp_t *resp);

/* True when the method is one of GET/HEAD/OPTIONS (Q89). */
int router_method_supported(const char *method);

#endif /* NRHD_ROUTER_H */
