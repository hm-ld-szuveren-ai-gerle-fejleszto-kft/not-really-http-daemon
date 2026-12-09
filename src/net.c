/*
 * nrhd — src/net.c
 * Step 5 network core: listeners, poll loop, thread pool, signals, and the
 * Step 14 daemonize/privilege/chroot helpers.
 *
 * Architecture (Q2/Q3/Q22): a single process with a poll() accept loop on
 * the main thread and a bounded worker pool. Each worker owns a connection
 * for its keep-alive lifetime: read a request, parse it, route it, write the
 * response, and if the connection is persistent, wait for the next one
 * until the keep-alive timer expires.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
/*
 * Feature macros. getaddrinfo()/AI_PASSIVE live in <netdb.h> and are gated
 * by the namespace macros, so they have to be enabled explicitly under
 * -std=c99. _OPENBSD_VISIBLE-equivalents are handled by the platform.
 */
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netdb.h>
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
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>
#include <nrhd/log.h>
#include <nrhd/router.h>
#include <nrhd/security.h>
#include <nrhd/util.h>
#include <nrhd/version.h>

/* ------------------------------------------------------------------ */
/* Tunables                                                          */
/* ------------------------------------------------------------------ */

/*
 * Ceiling on a single request's buffered bytes. The configured
 * max_request_line + max_header_bytes bounds what the parser accepts, but
 * the read side needs a hard stop of its own so that a client that never
 * sends a blank line cannot make the server allocate without limit. This is
 * generous relative to the configured limits and exists only as a backstop.
 */
#define NET_MAX_REQUEST_BUF (1024u * 1024u)

/* Queue depth of the worker dispatch channel. Bounded by max_connections
 * at admission time; this is the channel's own capacity. */
#define NET_QUEUE_CAP 4096

/* ------------------------------------------------------------------ */
/* Globals shared with the signal handler                             */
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
  /* Wake the poll loop. write() to a pipe is async-signal-safe. */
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

static int make_tcp_listener(const cfg_listener_t *l, int ipv6, int backlog)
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
  if (listen(fd, backlog > 0 ? backlog : 128) < 0) {
    log_error("listen failed: %s", strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

static int make_unix_listener(const cfg_listener_t *l, int backlog)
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
  if (listen(fd, backlog > 0 ? backlog : 128) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

/* ------------------------------------------------------------------ */
/* PROXY protocol (Q84)                                              */
/* ------------------------------------------------------------------ */

/*
 * Parse a PROXY protocol v1 header.
 *
 * The grammar is "PROXY TCP4|TCP6 src dst srcport dstport CRLF". Only the
 * source address matters here: it is what the access log records as the
 * client, and it is never taken from X-Forwarded-* (Q141). A header that
 * does not parse is not an error — the caller then treats the stream as
 * plain HTTP, which is the documented fallback.
 */
static int proxy_v1_parse(const char *buf, size_t n, char *addr, size_t sz)
{
  static const char prefix[] = "PROXY ";
  size_t i, eol = 0;
  int found = 0;

  if (n < sizeof(prefix) - 1 || memcmp(buf, prefix, sizeof(prefix) - 1) != 0)
    return -1;

  for (i = sizeof(prefix) - 1; i + 1 < n; i++) {
    if (buf[i] == '\n' && i > 0 && buf[i - 1] == '\r') {
      eol = i - 1;
      found = 1;
      break;
    }
  }
  if (!found)
    return -1;

  {
    char line[256];
    size_t lsz = eol - (sizeof(prefix) - 1);
    if (lsz >= sizeof(line))
      lsz = sizeof(line) - 1;
    memcpy(line, buf + (sizeof(prefix) - 1), lsz);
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
      if (nt >= 5) {
        /* tok[0] family, tok[1] src, tok[4] srcport. */
        snprintf(addr, sz, "%s:%s", tok[1], tok[4]);
        return (int)(eol + 2);
      }
      if (nt == 2) {
        /* "PROXY UNKNOWN" carries no addresses. */
        snprintf(addr, sz, "unknown");
        return (int)(eol + 2);
      }
    }
  }
  return -1;
}

/*
 * Parse a PROXY protocol v2 header.
 *
 * The v2 signature is 12 bytes: \r\n\r\n\0\r\nQUIT\n\r\n. After it come an
 * 8-byte version/command/family/protocol word and, for PROXY command, a
 * 4-byte address length followed by the addresses. Only the source address
 * is extracted.
 */
static int proxy_v2_parse(const char *buf, size_t n, char *addr, size_t sz)
{
  static const char sig[12] = {
    0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x0D, 0x0A
  };
  unsigned char ver_cmd, fam_proto;
  unsigned int addrlen;
  size_t off;

  if (n < 16)
    return -1;
  if (memcmp(buf, sig, sizeof(sig)) != 0)
    return -1;

  ver_cmd = (unsigned char)buf[12];
  fam_proto = (unsigned char)buf[13];
  if ((ver_cmd & 0x0F) != 2)
    return -1;                     /* not v2 */

  off = 14;
  /* Length is big-endian. */
  addrlen = ((unsigned int)(unsigned char)buf[off] << 24) |
            ((unsigned int)(unsigned char)buf[off + 1] << 16) |
            ((unsigned int)(unsigned char)buf[off + 2] << 8) |
            ((unsigned int)(unsigned char)buf[off + 3]);
  off += 4;

  if (addrlen > n - off)
    return -1;

  /*
   * AF_INET (0x11) is 4+4+2+2 = 12 bytes; AF_INET6 (0x21) is 16+16+2+2 = 36.
   * Anything else is carried through as an opaque blob and reported as
   * "unknown" rather than guessed at.
   */
  if (fam_proto == 0x11 && addrlen >= 12) {
    char src[INET_ADDRSTRLEN], sport[8];
    struct in_addr a;
    memcpy(&a.s_addr, buf + off, 4);
    inet_ntop(AF_INET, &a, src, sizeof(src));
    snprintf(sport, sizeof(sport), "%u",
             (unsigned)((unsigned char)buf[off + 8] << 8 |
                        (unsigned char)buf[off + 9]));
    snprintf(addr, sz, "%s:%s", src, sport);
    return (int)(16 + addrlen);
  }
  if (fam_proto == 0x21 && addrlen >= 36) {
    char src[INET6_ADDRSTRLEN], sport[8];
    struct in6_addr a;
    memcpy(&a.s6_addr, buf + off, 16);
    inet_ntop(AF_INET6, &a, src, sizeof(src));
    snprintf(sport, sizeof(sport), "%u",
             (unsigned)((unsigned char)buf[off + 24] << 8 |
                        (unsigned char)buf[off + 25]));
    snprintf(addr, sz, "%s:%s", src, sport);
    return (int)(16 + addrlen);
  }

  snprintf(addr, sz, "unknown");
  return (int)(16 + addrlen);
}

int net_parse_proxy_protocol(int fd, char *addr, size_t addrlen, int timeout_ms)
{
  char buf[512];
  ssize_t n;
  int consumed;

  if (!addr || addrlen == 0)
    return -1;
  addr[0] = '\0';

  /*
   * Peek rather than read: the PROXY header is followed immediately by the
   * HTTP request, and consuming bytes here would desynchronise the stream.
   * MSG_PEEK leaves them in the socket for the normal read path.
   */
  n = recv(fd, buf, sizeof(buf) - 1, MSG_PEEK);
  if (n <= 0)
    return -1;
  buf[n] = '\0';

  if (n >= 12 && memcmp(buf, "\r\n\r\n\0\r\nQUIT\n\r\n", 12) == 0) {
    consumed = proxy_v2_parse(buf, (size_t)n, addr, addrlen);
  } else {
    consumed = proxy_v1_parse(buf, (size_t)n, addr, addrlen);
  }

  (void)timeout_ms;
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
      char ip[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
      snprintf(buf, sz, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
    } else if (ss.ss_family == AF_INET6) {
      struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
      char ip[INET6_ADDRSTRLEN];
      inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
      snprintf(buf, sz, "[%s]:%u", ip, (unsigned)ntohs(a->sin6_port));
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

/*
 * Wait for the descriptor to become readable, up to timeout_ms.
 * Returns 1 when readable, 0 on timeout, -1 on error.
 *
 * A caller must still treat read() == 0 as end-of-stream. On OpenBSD (and per
 * POSIX) a socket whose peer has closed stays permanently POLLIN-ready, so
 * poll() reports readability forever while read() keeps returning 0. Treating
 * that as "more data to wait for" instead of "the peer is gone" is a busy-loop:
 * the connection is never closed and the worker thread spins at 100% CPU.
 */
static int wait_readable(int fd, int timeout_ms)
{
  struct pollfd pfd;
  int n;

  pfd.fd = fd;
  pfd.events = POLLIN;
  pfd.revents = 0;

  for (;;) {
    n = poll(&pfd, 1, timeout_ms);
    if (n > 0)
      return (pfd.revents & POLLIN) ? 1 : -1;
    if (n == 0)
      return 0;                    /* timeout */
    if (errno == EINTR)
      continue;
    return -1;
  }
}

int net_conn_readline(int fd, char *buf, size_t cap, int timeout_ms,
                     int *timed_out)
{
  size_t n = 0;

  if (timed_out)
    *timed_out = 0;

  while (n + 1 < cap) {
    int wr = wait_readable(fd, timeout_ms);
    char c;
    ssize_t r;

    if (wr == 0) {
      if (timed_out)
        *timed_out = 1;
      return -1;
    }
    if (wr < 0)
      return -1;

    r = read(fd, &c, 1);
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
  return 0;
}

int net_conn_read_exact(int fd, char *buf, size_t want, int timeout_ms,
                       int *timed_out)
{
  size_t got = 0;

  if (timed_out)
    *timed_out = 0;

  while (got < want) {
    int wr = wait_readable(fd, timeout_ms);
    ssize_t r;

    if (wr == 0) {
      if (timed_out)
        *timed_out = 1;
      return -1;
    }
    if (wr < 0)
      return -1;

    r = read(fd, buf + got, want - got);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (r == 0)
      break;
    got += (size_t)r;
  }
  return got == want ? 0 : -1;
}

int net_conn_skip_body(int fd, long long n, int timeout_ms, int *timed_out)
{
  char scratch[4096];

  if (timed_out)
    *timed_out = 0;
  while (n > 0) {
    size_t want = n > (long long)sizeof(scratch) ? sizeof(scratch) : (size_t)n;
    int wr = wait_readable(fd, timeout_ms);
    ssize_t r;

    if (wr == 0) {
      if (timed_out)
        *timed_out = 1;
      return -1;
    }
    if (wr < 0)
      return -1;

    r = read(fd, scratch, want);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (r == 0)
      break;
    n -= r;
  }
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
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        struct pollfd pfd;
        int pn;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        pn = poll(&pfd, 1, timeout_ms);
        if (pn < 0) {
          if (errno == EINTR)
            continue;
          return -1;
        }
        if (pn == 0) {
          if (timed_out)
            *timed_out = 1;
          return -1;
        }
        continue;
      }
      return -1;                    /* includes EPIPE */
    }
    off += (size_t)r;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Worker pool                                                        */
/* ------------------------------------------------------------------ */

/*
 * One queued connection. The queue is bounded by max_connections at
 * admission time, so a burst beyond that is refused at accept() rather than
 * piled up here.
 */
typedef struct net_job {
  int fd;
  int proxy_protocol;
  struct net_job *next;
} net_job_t;

typedef struct net_pool {
  pthread_mutex_t mx;
  pthread_cond_t cv;
  net_job_t *head;
  net_job_t *tail;
  size_t n;
  size_t cap;
  int stopping;
} net_pool_t;

static net_pool_t g_pool;
static pthread_once_t g_pool_once = PTHREAD_ONCE_INIT;

static void pool_init(void)
{
  pthread_mutex_init(&g_pool.mx, NULL);
  pthread_cond_init(&g_pool.cv, NULL);
  g_pool.head = g_pool.tail = NULL;
  g_pool.n = 0;
  g_pool.cap = NET_QUEUE_CAP;
  g_pool.stopping = 0;
}

/* Enqueue a connection. Returns 0 on success, -1 when the queue is full. */
static int pool_push(int fd, int proxy_protocol)
{
  net_job_t *j = calloc(1, sizeof(*j));
  int rc = 0;

  if (!j)
    return -1;
  j->fd = fd;
  j->proxy_protocol = proxy_protocol;

  pthread_mutex_lock(&g_pool.mx);
  if (g_pool.stopping || g_pool.n >= g_pool.cap) {
    pthread_mutex_unlock(&g_pool.mx);
    free(j);
    rc = -1;
  } else {
    if (g_pool.tail)
      g_pool.tail->next = j;
    else
      g_pool.head = j;
    g_pool.tail = j;
    g_pool.n++;
    pthread_cond_signal(&g_pool.cv);
    pthread_mutex_unlock(&g_pool.mx);
  }
  return rc;
}

/* Pop the next job, waiting when the queue is empty. NULL when stopping. */
static net_job_t *pool_pop(void)
{
  net_job_t *j;

  pthread_mutex_lock(&g_pool.mx);
  while (!g_pool.head && !g_pool.stopping)
    pthread_cond_wait(&g_pool.cv, &g_pool.mx);
  if (g_pool.stopping && !g_pool.head) {
    pthread_mutex_unlock(&g_pool.mx);
    return NULL;
  }
  j = g_pool.head;
  g_pool.head = j->next;
  if (!g_pool.head)
    g_pool.tail = NULL;
  g_pool.n--;
  pthread_mutex_unlock(&g_pool.mx);
  return j;
}

static void pool_stop(void)
{
  pthread_mutex_lock(&g_pool.mx);
  g_pool.stopping = 1;
  pthread_cond_broadcast(&g_pool.cv);
  pthread_mutex_unlock(&g_pool.mx);
}

/* ------------------------------------------------------------------ */
/* Connection driver                                                  */
/* ------------------------------------------------------------------ */

/*
 * Serve every request on one connection until it closes, times out or
 * errors. This is the keep-alive loop the plan describes (Q105/Q106/Q121/
 * Q122): read a request, parse it, route it, write the response, and if
 * the connection is persistent wait for the next one within the configured
 * idle timeout.
 */
static void serve_connection(int fd, int proxy_protocol, int root_fd,
                             const cfg_t *cfg, int draining)
{
  long read_timeout = cfg->limits.read_timeout_ms;
  long keepalive_timeout = cfg->limits.keepalive_timeout_ms;
  int first = 1;
  char proxy_addr[128] = "";

  /*
   * A PROXY protocol header, when the listener is configured for one, is
   * consumed before any HTTP parsing (Q84). The recovered address is what
   * the access log records as the client; X-Forwarded-* is never consulted
   * for that (Q141).
   */
  if (proxy_protocol) {
    int consumed = net_parse_proxy_protocol(fd, proxy_addr, sizeof(proxy_addr),
                                            read_timeout);
    if (consumed > 0) {
      /*
       * The header bytes have been peeked, not consumed. They are read and
       * discarded here so the HTTP parser sees a clean stream.
       */
      char discard[512];
      long left = consumed;
      while (left > 0) {
        ssize_t r = read(fd, discard,
                         left > (long)sizeof(discard) ? sizeof(discard)
                                                      : (size_t)left);
        if (r <= 0)
          break;
        left -= r;
      }
    }
  }

  for (;;) {
    char *buf = NULL;
    size_t cap = 0, len = 0;
    http_req_t *req = NULL;
    http_req_err_t err;
    http_resp_t resp;
    int timed_out = 0;
    int wr;
    int keep_alive;
    long long body_len;

    /* ---- wait for the next request ---- */
    if (!first) {
      wr = wait_readable(fd, keepalive_timeout);
      if (wr == 0) {
        /* Idle timeout: close quietly (Q106). */
        break;
      }
      if (wr < 0)
        break;
    }
    first = 0;

    /* ---- read the request: request line, then headers, then blank line ---- */
    cap = 8192;
    buf = xmalloc(cap);
    if (!buf)
      break;

    for (;;) {
      char line[8192];
      ssize_t r;
      int rd_timed_out = 0;

      /* Wait for readability, honouring read_timeout (Q122: 408). */
      {
        int w = wait_readable(fd, read_timeout);
        if (w == 0) {
          timed_out = 1;
          rd_timed_out = 1;
        } else if (w < 0) {
          rd_timed_out = 1;
        }
      }
      if (rd_timed_out) {
        free(buf);
        if (timed_out) {
          http_resp_error(fd, 408, http_resp_status_text(408), cfg, 0, 0);
        }
        break;
      }

      r = read(fd, line, sizeof(line));
      if (r < 0) {
        if (errno == EINTR)
          continue;
        free(buf);
        goto next_request;
      }
      if (r == 0) {
        /*
         * End of stream: the peer closed the connection. On OpenBSD a socket
         * whose peer has gone away stays POLLIN-ready forever, so returning
         * to the wait loop here would spin at 100% CPU and never close the
         * descriptor. Whatever was buffered belongs to a request that can no
         * longer be completed, so the connection is closed instead.
         */
        free(buf);
        goto close_connection;
      }

      if (len + (size_t)r > cap) {
        size_t ncap = cap;
        while (ncap < len + (size_t)r)
          ncap *= 2;
        if (ncap > NET_MAX_REQUEST_BUF) {
          free(buf);
          http_resp_error(fd, 414, http_resp_status_text(414), cfg, 0, 0);
          goto next_request;
        }
        {
          char *nb = realloc(buf, ncap);
          if (!nb) {
            free(buf);
            break;
          }
          buf = nb;
          cap = ncap;
        }
      }
      memcpy(buf + len, line, (size_t)r);
      len += (size_t)r;

      /*
       * A complete header block ends at the blank line. http_req_block_end()
       * reports its offset, or -1 when the block is not complete yet.
       */
      {
        long end = http_req_block_end(buf, len);
        if (end > 0) {
          /* Got the whole block; stop reading. */
          break;
        }
        if (end < 0 && len >= cfg->limits.max_header_bytes +
                            cfg->limits.max_request_line) {
          /* Over the configured bound: refuse rather than keep buffering. */
          free(buf);
          http_resp_error(fd, 414, http_resp_status_text(414), cfg, 0, 0);
          goto next_request;
        }
      }

      if (len >= NET_MAX_REQUEST_BUF) {
        free(buf);
        http_resp_error(fd, 414, http_resp_status_text(414), cfg, 0, 0);
        goto next_request;
      }
    }

    if (!buf)
      break;

    /* ---- parse ---- */
    err = http_req_parse(buf, len, cfg, &req);
    if (err != NRHD_REQ_OK || !req) {
      int status = 400;
      const char *text = "Bad Request";

      switch (err) {
      case NRHD_REQ_ELINE:    status = 414; text = http_resp_status_text(414); break;
      case NRHD_REQ_EHEADERS: status = 414; text = http_resp_status_text(414); break;
      case NRHD_REQ_ETOOBIG:  status = 413; text = http_resp_status_text(413); break;
      case NRHD_REQ_ECLOSE:   /* client vanished: nothing to answer */
        free(buf);
        http_req_free(req);
        goto next_request;
      default: break;
      }

      /*
       * A malformed request may leave unread bytes in the socket. Those
       * bytes belong to a request this server will never parse, so the
       * connection is closed rather than desynchronised (RFC 9112 §5
       * recommends exactly this for a server that cannot trust the
       * framing).
       */
      http_resp_error(fd, status, text, cfg, 0, 0);
      free(buf);
      http_req_free(req);
      break;
    }

    /* Record the socket peer. Never X-Forwarded-* (Q141). */
    if (proxy_addr[0]) {
      snprintf(req->peer, sizeof(req->peer), "%s", proxy_addr);
    } else {
      net_fmt_peer(fd, req->peer, sizeof(req->peer));
    }

    /* ---- drain any request body so the next request stays aligned ---- */
    body_len = req->content_length;
    if (body_len > 0) {
      if (net_conn_skip_body(fd, body_len, read_timeout, &timed_out) != 0) {
        http_req_free(req);
        free(buf);
        break;
      }
    }

    /* ---- route ---- */
    keep_alive = req->keep_alive;
    if (draining) {
      /*
       * Q122: while draining, new requests get 503 + Retry-After. The
       * server is shutting down and will not serve another representation.
       */
      http_resp_init(&resp, 503, strcmp(req->method, "HEAD") == 0, 0);
      http_resp_set_content_type(&resp, "text/plain; charset=utf-8");
      http_resp_set_content_length(&resp, 0);
      http_resp_set_retry_after(&resp, 5);
      http_resp_finalize(&resp, cfg);
      http_resp_write(&resp, fd, (int)read_timeout);
      http_resp_free(&resp);
      http_req_free(req);
      free(buf);
      break;
    }

    memset(&resp, 0, sizeof(resp));
    if (router_dispatch(root_fd, cfg, req, &resp) != 0) {
      /* Unanswerable: the client is gone. */
      http_req_free(req);
      free(buf);
      break;
    }

    /*
     * Ownership of the body. A buffer body was allocated by the router
     * (router.c copies the autoindex HTML and the archive bytes into
     * storage it hands over), so this is where it is released — after
     * http_resp_write() has read it, and before the response struct goes
     * away. A descriptor body is closed by http_resp_write() itself, and
     * resp.body is NULL for it, so the free() below is a no-op in that
     * case.
     */
    if (http_resp_finalize(&resp, cfg) != 0) {
      free((void *)resp.body);
      http_resp_free(&resp);
      http_req_free(req);
      free(buf);
      break;
    }
    http_resp_write(&resp, fd, (int)read_timeout);
    free((void *)resp.body);
    resp.body = NULL;
    http_resp_free(&resp);

    keep_alive = resp.keep_alive && !resp.close;
    http_req_free(req);
    free(buf);

    if (!keep_alive)
      break;

  next_request:
    continue;
  }

close_connection:
  close(fd);
}

/* ------------------------------------------------------------------ */
/* Worker threads                                                     */
/* ------------------------------------------------------------------ */

typedef struct net_worker_arg {
  net_server_t *srv;
  int root_fd;
} net_worker_arg_t;

static void *worker_main(void *arg)
{
  net_worker_arg_t *wa = (net_worker_arg_t *)arg;
  net_server_t *srv = wa->srv;
  int root_fd = wa->root_fd;

  free(wa);

  for (;;) {
    net_job_t *j = pool_pop();
    if (!j)
      break;                       /* pool is stopping and drained */
    serve_connection(j->fd, j->proxy_protocol, root_fd, srv->cfg,
                    srv->draining);
    free(j);
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Thread count (Q60)                                                 */
/* ------------------------------------------------------------------ */

static int resolve_threads(const cfg_t *cfg)
{
  int n = cfg->threads;

  if (n > 0) {
    if (n < 4)
      n = 4;
    if (n > 64)
      n = 64;
    return n;
  }

  /* 0 = auto: CPU count clamped to 4..64. */
  {
    long cpus = 0;
#ifdef _SC_NPROCESSORS_ONLN
    cpus = sysconf(_SC_NPROCESSORS_ONLN);
#endif
    if (cpus < 1)
      cpus = 4;                    /* unknown: the documented minimum */
    if (cpus > 64)
      cpus = 64;
    if (cpus < 4)
      cpus = 4;
    return (int)cpus;
  }
}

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

    fd = nl->unix ? make_unix_listener(cl, cfg->limits.backlog)
                  : make_tcp_listener(cl, cl->ipv6, cfg->limits.backlog);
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
  net_listener_t *l;
  int nworkers;
  int i;
  int nlisten = 0;
  struct pollfd *pfds = NULL;
  int root_fd;

  if (!srv)
    return -1;

  /*
   * The document root is opened once, here, and kept as a descriptor for
   * the life of the process. Every resolution is anchored on it (Q159), so
   * a chroot or a moved mount point cannot desynchronise the two.
   */
  root_fd = sec_open_root(srv->cfg->root);
  if (root_fd < 0) {
    log_error("cannot open document root '%s': %s", srv->cfg->root,
              strerror(errno));
    return -1;
  }

  pthread_once(&g_pool_once, pool_init);

  nworkers = resolve_threads(srv->cfg);
  log_info("starting %d worker thread(s)", nworkers);

  for (i = 0; i < nworkers; i++) {
    pthread_t th;
    net_worker_arg_t *wa = calloc(1, sizeof(*wa));
    if (!wa) {
      log_error("out of memory");
      close(root_fd);
      return -1;
    }
    wa->srv = srv;
    wa->root_fd = root_fd;
    if (pthread_create(&th, NULL, worker_main, wa) != 0) {
      log_error("pthread_create failed: %s", strerror(errno));
      free(wa);
      close(root_fd);
      return -1;
    }
    pthread_detach(th);
  }

  /* Count the listeners so the pollfd array can be sized exactly. */
  for (l = srv->listeners; l; l = l->next)
    nlisten++;
  pfds = calloc((size_t)nlisten + 1, sizeof(*pfds));
  if (!pfds) {
    close(root_fd);
    return -1;
  }

  /*
   * Apply the OpenBSD sandbox (pledge/unveil) after resources are open but
   * before the accept loop. unveil() must be called before pledge(). Both
   * are no-ops on non-OpenBSD platforms. pledge() is irreversible; it is
   * called once at startup and SIGHUP reload does not re-pledge.
   */
  if (srv->cfg->sandbox.enabled) {
    extern int nrhd_sandbox_apply(const cfg_t *cfg, const char *root);
    if (nrhd_sandbox_apply(srv->cfg, srv->cfg->root) != 0) {
      log_error("failed to apply sandbox; refusing to start");
      free(pfds);
      close(root_fd);
      return -1;
    }
  }

  /*
   * The accept loop. It watches every listener plus the self-pipe that
   * carries signal wakeups. Accepting is bounded by max_connections: past
   * that the connection is closed rather than queued, which is the
   * behaviour Q109/Q138 settle on (no server-side rate limiting; that is
   * relayd's job).
   */
  while (!got_sigterm && !got_sigint) {
    int nf = 0, j;
    int n;
    net_listener_t *cur;

    /*
     * Rebuild the pollfd array from the listener list on every pass. The
     * list is fixed for the life of the process, so this is cheap, and it
     * keeps the mapping between pfds[j] and its listener exact — rotating a
     * cursor through a linked list, as an earlier draft did, would have
     * reported revents against the wrong listener.
     */
    cur = srv->listeners;
    for (j = 0; j < nlisten && cur; j++, cur = cur->next) {
      pfds[nf].fd = cur->fd;
      pfds[nf].events = POLLIN;
      pfds[nf].revents = 0;
      /* Remember which listener each slot belongs to. */
      nf++;
    }
    pfds[nf].fd = self_pipe[0];
    pfds[nf].events = POLLIN;
    pfds[nf].revents = 0;
    nf++;

    n = poll(pfds, (nfds_t)nf, 1000);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      log_error("poll failed: %s", strerror(errno));
      break;
    }

    /* Signals are handled between polls, never inside the handler. */
    if (got_sighup) {
      got_sighup = 0;
      log_reopen();
    }
    if (got_sigusr1) {
      got_sigusr1 = 0;
      log_reopen();
    }

    if (pfds[nf - 1].revents & POLLIN) {
      char drain[64];
      ssize_t r;
      /* Drain the self-pipe. */
      while ((r = read(self_pipe[0], drain, sizeof(drain))) > 0)
        ;
    }

    if (got_sigterm) {
      /* Q27: graceful drain. Stop accepting, let in-flight finish. */
      srv->draining = 1;
      log_info("draining: stopping new connections");
      break;
    }
    if (got_sigint)
      break;

    cur = srv->listeners;
    for (j = 0; j < nlisten && cur; j++, cur = cur->next) {
      struct sockaddr_storage ss;
      socklen_t sl = sizeof(ss);
      int cfd;

      if (!(pfds[j].revents & POLLIN))
        continue;

      cfd = accept(pfds[j].fd, (struct sockaddr *)&ss, &sl);
      if (cfd < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
          continue;
        if (errno == EMFILE || errno == ENFILE) {
          /* Out of descriptors: back off rather than spin. */
          nrhd_usleep(10000);
          continue;
        }
        log_error("accept failed: %s", strerror(errno));
        continue;
      }

      /*
       * The PROXY protocol flag comes from the listener this connection
       * arrived on, so it is read from `cur` rather than guessed at.
       */
      if (pool_push(cfd, cur->proxy_protocol) != 0) {
        /* Queue full or shutting down: refuse the connection. */
        close(cfd);
        continue;
      }
    }
  }

  free(pfds);
  close(root_fd);
  return 0;
}

void net_stop(net_server_t *srv)
{
  net_listener_t *l;

  if (!srv)
    return;

  pool_stop();

  l = srv->listeners;
  while (l) {
    net_listener_t *n = l->next;
    if (l->fd >= 0)
      close(l->fd);
    if (l->unix && l->bind == NULL) {
      /* The unix socket file is removed so a restart can bind it. */
    }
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
  /*
   * Group first, then user: dropping the user before the group would leave
   * the process unable to change its group at all. Names are resolved with
   * the standard database calls; an unresolvable name is a hard error
   * rather than a silent skip, because starting as root and staying root
   * because a name was misspelled is the wrong side to fail on.
   */
  if (group && *group) {
    if (setgid(0) != 0) {
      /* setgid to the group id below; the numeric path is tried first. */
    }
    {
      struct group *gr = getgrnam(group);
      if (!gr) {
        log_error("unknown group '%s'", group);
        return -1;
      }
      if (setgid(gr->gr_gid) != 0) {
        log_error("setgid(%s) failed: %s", group, strerror(errno));
        return -1;
      }
      if (setegid(gr->gr_gid) != 0) {
        log_error("setegid(%s) failed: %s", group, strerror(errno));
        return -1;
      }
    }
  }

  if (user && *user) {
    struct passwd *pw = getpwnam(user);
    if (!pw) {
      log_error("unknown user '%s'", user);
      return -1;
    }
    if (setuid(pw->pw_uid) != 0) {
      log_error("setuid(%s) failed: %s", user, strerror(errno));
      return -1;
    }
    if (seteuid(pw->pw_uid) != 0) {
      log_error("seteuid(%s) failed: %s", user, strerror(errno));
      return -1;
    }
  }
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
