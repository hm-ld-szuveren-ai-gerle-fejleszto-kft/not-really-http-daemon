/*
 * nrhd — include/nrhd/net.h
 * Step 5 network core: listeners, poll loop, thread pool, signals.
 * Step 14 daemon/lifecycle entry points live here too.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_NET_H
#define NRHD_NET_H

#include <stddef.h>

#include <nrhd/config.h>

/*
 * One bound listener. `fd` is -1 before net_start(). `unix` is non-zero
 * for a unix-socket listener, in which case bind/port are meaningless.
 */
typedef struct net_listener {
  char  name[64];
  int   fd;
  int   unix;
  char *bind;
  int   port;
  int   proxy_protocol;
  struct net_listener *next;
} net_listener_t;

/*
 * Owned by the running server. net_start() fills it from cfg.
 */
typedef struct net_server {
  const cfg_t    *cfg;
  net_listener_t *listeners;
  int            draining;      /* SIGTERM seen: stop accepting */
  int            running;
} net_server_t;

/*
 * net_start binds every listener in cfg->listeners, opens the self-pipe,
 * spawns the worker pool and returns without serving. *out must be freed
 * with net_stop().
 * Returns 0 on success, -1 with errno/log message on failure.
 */
int net_start(const cfg_t *cfg, net_server_t **out);

/*
 * net_run blocks in the poll/accept loop until a stop signal arrives
 * (SIGTERM = graceful drain, SIGINT = immediate). On graceful drain it
 * closes the listeners, waits for in-flight connections to finish, then
 * returns 0. net_stop() reaps the worker threads.
 */
int net_run(net_server_t *srv);

/* Stop accepting, join workers, close listeners, free everything. */
void net_stop(net_server_t *srv);

/*
 * net_reload_config replaces the reload-safe part of the running config
 * after a successful SIGHUP parse (Q53/Q54). The listeners keep their
 * existing bind/port; restart-required changes are logged by the caller.
 */
void net_reload_config(net_server_t *srv, const cfg_t *next);

/* ------------------------------------------------------------------ */
/* Per-connection driver (owned by src/net.c, exposed for http_req.c
 * and router.c so the transport vertical can drive a connection).       */
/* ------------------------------------------------------------------ */

/*
 * net_conn_readline / net_conn_read_exact are the only I/O primitives a
 * connection handler should use; they enforce read_timeout and return 0
 * on success, -1 on timeout/close/error (setting *timed_out when the
 * read timed out, which is how 408 is produced — Q122).
 */
int net_conn_readline(int fd, char *buf, size_t cap, int timeout_ms, int *timed_out);
int net_conn_read_exact(int fd, char *buf, size_t n, int timeout_ms, int *timed_out);
/* Drain a request body so the next pipelined request starts aligned. */
int net_conn_skip_body(int fd, long long n, int timeout_ms, int *timed_out);

/* Write all of n bytes; 0 on success, -1 on error/EPIPE. */
int net_conn_write_all(int fd, const void *buf, size_t n, int timeout_ms, int *timed_out);

/* Recover the real client address from a PROXY protocol v1/v2 header.
 * `peer` is the socket peer. On success fills `addr`/`addrlen` and returns
 * the number of header bytes consumed. Returns -1 when the header is
 * malformed or absent (caller then treats the stream as plain HTTP). */
int net_parse_proxy_protocol(int fd, char *addr, size_t addrlen, int timeout_ms);

/* Format a socket address as "ip:port" into buf. */
void net_fmt_peer(int fd, char *buf, size_t sz);

/* ------------------------------------------------------------------ */
/* Step 14: daemonize / privilege drop / chroot                        */
/* ------------------------------------------------------------------ */

/* fork + setsid + stdio redirect + pidfile. Returns 0 in the child. */
int net_daemonize(const char *pidfile);

/* setgid(group) then setuid(user); NULL entries are skipped. Must run
 * after bind() so privileged ports are already open. */
int net_drop_privileges(const char *user, const char *group);

/* chroot(path) then chdir("/"); "" is a no-op. */
int net_chroot(const char *path);

#endif /* NRHD_NET_H */
