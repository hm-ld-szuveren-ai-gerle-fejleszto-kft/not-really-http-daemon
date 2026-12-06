/*
 * nrhd — include/nrhd/pandoc_backend.h
 * pandoc rendering backend for the /md/ endpoint.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two backends, in order of preference:
 *
 *   1. `pandoc server`, a long-lived child that accepts JSON over loopback
 *      HTTP. Fast: one process, warm, no fork per request.
 *   2. `pandoc -f ... -t html` per request via fork+exec. Slower, but needs
 *      no listener and works even when the server cannot be started.
 *
 * The server is preferred but never required. Any failure — spawn failure,
 * connection failure, timeout, non-200, or a pandoc error — falls through to
 * the subprocess path, so a broken or missing pandoc-server degrades rendering
 * speed rather than availability.
 */
#ifndef NRHD_PANDOC_BACKEND_H
#define NRHD_PANDOC_BACKEND_H

#include <stddef.h>

#include <nrhd/config.h>

/*
 * Initialise the backend. Spawns pandoc-server when the configuration allows
 * it and records whether the server is usable. Never fails: a backend that
 * cannot start the server simply stays in subprocess mode, because refusing
 * to start would take /md/ down over something the fallback handles.
 *
 * Returns 0 on success (the backend is ready in some mode), -1 on an
 * allocation failure.
 */
int pb_init(const cfg_t *cfg);

/*
 * Shut the backend down. Stops accepting, drains in-flight renders, then
 * terminates pandoc-server and reaps it. Safe to call when pb_init failed or
 * was never called.
 */
void pb_shutdown(void);

/*
 * True when the server backend is live. Purely informational: rendering works
 * either way.
 */
int pb_server_available(void);

/*
 * Record that pandoc-server is gone, so later renders do not keep paying for
 * a connection that cannot succeed. The subprocess path takes over.
 *
 * Exposed mainly so tests can force the fallback deterministically; in
 * production the render path calls this itself when a request fails.
 */
void pb_mark_server_dead(void);

/*
 * Render markdown to an HTML fragment.
 *
 * On success *out receives a heap-allocated NUL-terminated fragment and
 * *out_len its length in bytes; the caller frees *out. On failure returns -1
 * and leaves *out untouched.
 *
 * The failure modes the caller must distinguish:
 *   -1  rendering failed (pandoc errored, or both backends failed)
 *    0  success
 *
 * A render that exceeds the configured size limit is reported as -1 with
 * *oversized set to 1, which the caller turns into a 413 rather than a 500.
 */
int pb_render(const char *src, size_t len, char **out, size_t *out_len,
              int *oversized);

/*
 * Acquire a subprocess slot, blocking up to `wait_ms` for one to free. Returns
 * 1 when a slot was acquired (the caller must call pb_release_subprocess), or
 * 0 when the cap was reached and the caller should answer 503.
 *
 * The server path does not consume a slot; only fork+exec does, because the
 * cap exists to stop a pandoc-server outage turning into a fork bomb.
 */
int pb_acquire_subprocess(long wait_ms);
void pb_release_subprocess(void);

#endif /* NRHD_PANDOC_BACKEND_H */
