/*
 * nrhd — include/nrhd/log.h
 * Step 4 logging. Thread-safe; the worker pool calls log_access() from
 * many threads at once.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_LOG_H
#define NRHD_LOG_H

#include <stddef.h>

#include <nrhd/config.h>

enum {
  NRHD_LOG_DEBUG = 0,
  NRHD_LOG_INFO  = 1,
  NRHD_LOG_WARN  = 2,
  NRHD_LOG_ERROR = 3
};

/* Per-request context handed to log_access(). */
typedef struct log_req {
  const char *client;        /* socket peer "ip:port" — never X-Forwarded-* */
  const char *method;
  const char *target;        /* raw request target as received */
  const char *version;       /* "HTTP/1.1" */
  int         status;
  long long   bytes;         /* body bytes written, or total bytes served */
  const char *referer;       /* NULL when absent */
  const char *user_agent;    /* NULL when absent */
  /* Configured forwarded headers, in the order of log.forwarded. Each is
   * NULL when the client did not send it. Logged, never trusted (Q141). */
  const char *const *forwarded;
  size_t             nforwarded;
} log_req_t;

/*
 * log_init installs destinations and the level from cfg. Safe to call
 * again after cfg_reload() to pick up a changed log subtree; the previous
 * destination is closed.
 */
int  log_init(const cfg_t *c);

/* Release resources. Safe with no prior log_init(). */
void log_shutdown(void);

/* Diagnostics, gated on log.level. `fmt` is printf-style. */
void log_msg(int level, const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 2, 3)))
#endif
    ;

void log_debug(const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 1, 2)))
#endif
    ;
void log_info(const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 1, 2)))
#endif
    ;
void log_warn(const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 1, 2)))
#endif
    ;
void log_error(const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 1, 2)))
#endif
    ;

/* One access-log line in the configured format (combined/common/json). */
void log_access(const log_req_t *r);

/* Reopen the file destinations (SIGHUP/SIGUSR1, Q142). */
void log_reopen(void);

/* Exposed for tests: render one access line without writing it. */
char *log_format_line(const cfg_t *c, const log_req_t *r);

#endif /* NRHD_LOG_H */
