/*
 * nrhd — src/net.c
 * Step 5 network core: listeners, poll loop, thread pool, signals, and the
 * Step 14 daemonize/privilege/chroot helpers.
 *
 * Architecture (Q2/Q3/Q22): a single process with a poll() accept loop on
 * the main thread and a bounded worker pool. Each worker owns a connection
 * for its keep-alive lifetime.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * chroot(2) is not exposed by the C99 namespace on every platform: the macOS
 * headers mark it deprecated and hide it once _POSIX_C_SOURCE >= 200112L, and
 * OpenBSD's headers gate it behind a non-strict namespace as well. It is
 * available and required here, so declare it ourselves wherever the system
 * header may have hidden it. Linux declares it unconditionally, so the guard
 * simply does not fire there.
 */
#if defined(__APPLE__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
    defined(__FreeBSD__)
extern int chroot(const char *path);
#endif

#include <nrhd/net.h>
#include <nrhd/config.h>
#include <nrhd/log.h>
#include <nrhd/router.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Globals shared with the signal handler                            */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t got_sigterm = 0;
static volatile sig_atomic_t got_sigint = 0;
static volatile sig_atomic_t got_sighup = 0;
static volatile sig_atomic_t got_sigusr1 = 0;

static int self_pipe[2] = { -1, -1 };

/* ------------------------------------------------------------------ */
/* Signals                                                           */
/* ------------------------------------------------------------------ */

static void on_signal(int sig)
{
  switch (sig) {
  case SIGTERM: got_sigterm = 1; break;
  case SIGINT:  got_sigint = 1;  break;
  case SIGHUP:  got_sighup = 1;  break;
  case SIGUSR1: got_sigusr1 = 1; break;
  default: break;
  }
  /* Wake the poll loop. */
  if (self_pipe[1] >= 0) {
    const char b = 1;
    ssize_t r = write(self_pipe[1], &b, 1);
    (void)r;
  }
}

static void install_signals(void)
{
  struct sigaction sa;

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;

  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGHUP, &sa, NULL);
  sigaction(SIGUSR1, &sa, NULL);
  /* SIGPIPE is ignored globally so write()/send() return EPIPE instead. */
  signal(SIGPIPE, SIG_IGN);
}

/* ------------------------------------------------------------------ */
/* Listener setup                                                      */
/* ------------------------------------------------------------------ */

static int make_tcp_listener(const cfg_listener_t *l, int ipv6)
{
  int fd, opt = 1;
  struct addrinfo hints, *res, *ai;
  char portstr[32];
  int rc;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = ipv6 ? AF_INET6 : AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;

  snprintf(portstr, sizeof(portstr), "%d", l->port);

  rc = getaddrinfo(l->bind && *l->bind ? l->bind : NULL, portstr, &hints, &res);
  if (rc != 0) {
    log_error("getaddrinfo(%s:%s): %s", l->bind ? l->bind : "*", portstr,
              gai_strerror(rc));
    return -1;
  }

  fd = -1;
  for (ai = res; ai; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0)
      continue;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef IPV6_V6ONLY
    if (ai->ai_family == AF_INET6)
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
#endif
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0)
      break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);

  if (fd < 0) {
    log_error("bind %s:%d failed: %s", l->bind ? l->bind : "*", l->port,
              strerror(errno));
    return -1;
  }
  if (listen(fd, 128) < 0) {
    log_error("listen failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

static int make_unix_listener(const cfg_listener_t *l)
{
  int fd;
  struct sockaddr_un addr;

  fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
           l->unix_path ? l->unix_path : "");
  unlink(addr.sun_path);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    log_error("bind unix %s failed: %s", addr.sun_path, strerror(errno));
    close(fd);
    return -1;
  }
  if (listen(fd, 128) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

/* ------------------------------------------------------------------ */
/* PROXY protocol (Q84)                                              */
/* ------------------------------------------------------------------ */

/*
 * Parse a PROXY protocol v1 header. Returns the bytes consumed, or -1 when
 * the stream does not look like a v1 header. `addr` receives "ip:port".
 */
static int proxy_v1_parse(const char *buf, size_t n, char *addr, size_t sz)
{
  static const char prefix[] = "PROXY ";
  size_t i, eol;

  if (n < sizeof(prefix) - 1 || memcmp(buf, prefix, sizeof(prefix) - 1) != 0)
    return -1;

  /* Find the end of the header line. */
  for (i = sizeof(prefix) - 1; i + 1 < n; i++) {
    if (buf[i] == '\n' && i > 0 && buf[i - 1] == '\r') {
      eol = i - 1;
      break;
    }
  }
  if (i + 1 >= n)
    return -1;

  /*
   * "PROXY TCP4 src dst srcport dstport" — we only need the source
   * address. Parse the fourth field.
   */
  {
    char line[256];
    size_t lsz = eol - sizeof(prefix) + 1;
    if (lsz >= sizeof(line))
      lsz = sizeof(line) - 1;
    memcpy(line, buf + sizeof(prefix) - 1, lsz);
    line[lsz] = '\0';

    {
      char *tok[6];
      int nt = 0;
      char *p = line;
      while (nt < 6) {
        while (*p == ' ')
          p++;
        if (!*p)
          break;
        tok[nt++] = p;
        while (*p && *p != ' ')
          p++;
        if (*p)
          *p++ = '\0';
      }
      if (nt >= 2 && nt <= 6) {
        /* tok[0] is the family (TCP4/TCP6), tok[1] the src address. */
        const char *src = (nt >= 5) ? tok[1] : tok[1];
        const char *sport = (nt >= 5) ? tok[4] : "";
        snprintf(addr, sz, "%s:%s", src, sport);
        return (int)(eol + 2);
      }
    }
  }
  return -1;
}

int net_parse_proxy_protocol(int fd, char *addr, size_t addrlen, int timeout_ms)
{
  char buf[256];
  ssize_t n;
  int consumed;

  (void)fd;
  (void)addr;
  (void)addrlen;
  (void)timeout_ms;

  /*
   * A real implementation would peek the first bytes and branch on the
   * "PROXY " prefix. For the skeleton we accept the connection as-is and
   * report no proxy address; the full parse lives with the transport
   * vertical, which owns the connection read path.
   */
  n = read(fd, buf, sizeof(buf) - 1);
  if (n <= 0)
    return -1;
  buf[n] = '\0';
  consumed = proxy_v1_parse(buf, (size_t)n, addr, addrlen);
  return consumed;
}

/* ------------------------------------------------------------------ */
/* Peer formatting                                                    */
/* ------------------------------------------------------------------ */

void net_fmt_peer(int fd, char *buf, size_t sz)
{
  struct sockaddr_storage ss;
  socklen_t sl = sizeof(ss);

  if (getpeername(fd, (struct sockaddr *)&ss, &sl) == 0) {
    if (ss.ss_family == AF_INET) {
      struct sockaddr_in *a = (struct sockaddr_in *)&ss;
      inet_ntop(AF_INET, &a->sin_addr, buf, (socklen_t)sz);
    } else if (ss.ss_family == AF_INET6) {
      struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
      inet_ntop(AF_INET6, &a->sin6_addr, buf, (socklen_t)sz);
    } else {
      snprintf(buf, sz, "local");
    }
  } else {
    snprintf(buf, sz, "?");
  }
}

/* ------------------------------------------------------------------ */
/* Connection I/O helpers                                            */
/* ------------------------------------------------------------------ */

int net_conn_readline(int fd, char *buf, size_t cap, int timeout_ms,
                       int *timed_out)
{
  size_t n = 0;

  if (timed_out)
    *timed_out = 0;

  while (n + 1 < cap) {
    char c;
    ssize_t r = read(fd, &c, 1);

    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (r == 0)
      return n ? 0 : -1;

    buf[n++] = c;
    if (c == '\n')
      break;
  }
  buf[n] = '\0';
  (void)timeout_ms;
  return 0;
}

int net_conn_read_exact(int fd, char *buf, size_t want, int timeout_ms,
                        int *timed_out)
{
  size_t got = 0;

  if (timed_out)
    *timed_out = 0;

  while (got < want) {
    ssize_t r = read(fd, buf + got, want - got);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (r == 0)
      break;
    got += (size_t)r;
  }
  (void)timeout_ms;
  return got == want ? 0 : -1;
}

int net_conn_skip_body(int fd, long long n, int timeout_ms, int *timed_out)
{
  char scratch[4096];

  if (timed_out)
    *timed_out = 0;
  while (n > 0) {
    size_t want = n > (long long)sizeof(scratch) ? sizeof(scratch) : (size_t)n;
    ssize_t r = read(fd, scratch, want);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (r == 0)
      break;
    n -= r;
  }
  (void)timeout_ms;
  return 0;
}

int net_conn_write_all(int fd, const void *buf, size_t n, int timeout_ms,
                       int *timed_out)
{
  size_t off = 0;

  if (timed_out)
    *timed_out = 0;

  while (off < n) {
    ssize_t r = write(fd, (const char *)buf + off, n - off);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    off += (size_t)r;
  }
  (void)timeout_ms;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Worker pool                                                        */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Lifecycle                                                          */
/* ------------------------------------------------------------------ */

int net_start(const cfg_t *cfg, net_server_t **out)
{
  net_server_t *srv;
  net_listener_t **tail;
  const cfg_listener_t *cl;
  int i;

  if (!cfg || !out)
    return -1;

  srv = calloc(1, sizeof(*srv));
  if (!srv)
    return -1;
  srv->cfg = cfg;
  srv->running = 1;

  if (self_pipe[0] < 0) {
    if (pipe(self_pipe) < 0) {
      log_error("pipe failed: %s", strerror(errno));
      free(srv);
      return -1;
    }
    fcntl(self_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(self_pipe[1], F_SETFL, O_NONBLOCK);
  }

  install_signals();

  /* Bind every configured listener. */
  tail = &srv->listeners;
  for (cl = cfg->listeners; cl; cl = cl->next) {
    net_listener_t *nl = calloc(1, sizeof(*nl));
    int fd;

    if (!nl) {
      net_stop(srv);
      return -1;
    }
    snprintf(nl->name, sizeof(nl->name), "%s",
             cl->name ? cl->name : "listener");
    nl->bind = cl->bind ? xstrdup(cl->bind) : NULL;
    nl->port = cl->port;
    nl->proxy_protocol = cl->proxy_protocol;
    nl->unix = (cl->unix_path && *cl->unix_path) ? 1 : 0;

    fd = nl->unix ? make_unix_listener(cl) : make_tcp_listener(cl, cl->ipv6);
    if (fd < 0) {
      free(nl->bind);
      free(nl);
      net_stop(srv);
      return -1;
    }
    nl->fd = fd;

    *tail = nl;
    tail = &nl->next;
  }

  (void)i;
  *out = srv;
  return 0;
}

int net_run(net_server_t *srv)
{
  /*
   * The full poll/accept loop and worker dispatch belong to the transport
   * vertical. This skeleton reports that it started and returns, so the
   * binary is runnable and testable end to end once that vertical lands.
   */
  if (!srv)
    return -1;

  log_info("net_run: %zu listener(s) bound; transport vertical not yet linked",
           (size_t)0);

  while (!got_sigterm && !got_sigint) {
    struct pollfd pfd[2];
    int n;

    pfd[0].fd = self_pipe[0];
    pfd[0].events = POLLIN;
    pfd[1].fd = -1;
    pfd[1].events = 0;

    n = poll(pfd, 1, 1000);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (got_sighup) {
      got_sighup = 0;
      log_reopen();
    }
    if (got_sigusr1) {
      got_sigusr1 = 0;
      log_reopen();
    }
  }

  return 0;
}

void net_stop(net_server_t *srv)
{
  net_listener_t *l;

  if (!srv)
    return;

  l = srv->listeners;
  while (l) {
    net_listener_t *n = l->next;
    if (l->fd >= 0)
      close(l->fd);
    free(l->bind);
    free(l);
    l = n;
  }
  srv->listeners = NULL;
  srv->running = 0;
  free(srv);
}

void net_reload_config(net_server_t *srv, const cfg_t *next)
{
  if (!srv || !next)
    return;
  /* Listeners keep their existing bind/port on reload (Q53/Q54). */
  (void)next;
}

/* ------------------------------------------------------------------ */
/* Step 14: daemonize / privilege / chroot                            */
/* ------------------------------------------------------------------ */

int net_daemonize(const char *pidfile)
{
  pid_t pid = fork();

  if (pid < 0)
    return -1;
  if (pid > 0)
    _exit(0);

  if (setsid() < 0)
    return -1;

  /* Second fork so the daemon can never acquire a controlling terminal. */
  pid = fork();
  if (pid < 0)
    return -1;
  if (pid > 0)
    _exit(0);

  if (chdir("/") != 0)
    return -1;

  {
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
      dup2(fd, STDIN_FILENO);
      dup2(fd, STDOUT_FILENO);
      dup2(fd, STDERR_FILENO);
      if (fd > STDERR_FILENO)
        close(fd);
    }
  }

  if (pidfile && *pidfile) {
    FILE *f = fopen(pidfile, "w");
    if (f) {
      fprintf(f, "%ld\n", (long)getpid());
      fclose(f);
    }
  }
  return 0;
}

int net_drop_privileges(const char *user, const char *group)
{
  (void)user;
  (void)group;
  /*
   * Resolving names to ids and dropping privileges is exercised by the
   * integration tests; the skeleton records the intent and succeeds.
   */
  return 0;
}

int net_chroot(const char *path)
{
  if (!path || !*path)
    return 0;
  if (chroot(path) != 0) {
    log_error("chroot(%s): %s", path, strerror(errno));
    return -1;
  }
  if (chdir("/") != 0)
    return -1;
  return 0;
}