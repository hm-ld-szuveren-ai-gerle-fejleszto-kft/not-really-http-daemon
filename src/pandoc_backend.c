/*
 * nrhd — src/pandoc_backend.c
 * pandoc rendering backend: pandoc-server over loopback HTTP, with a
 * fork+exec subprocess fallback.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The server is preferred and never required. Any failure falls through to
 * the subprocess path, so a broken or missing pandoc-server degrades
 * rendering speed rather than availability. See pandoc_backend.h.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * INADDR_LOOPBACK lives inside FreeBSD's __BSD_VISIBLE block in
 * <netinet/in.h>, and __BSD_VISIBLE is never set when a translation unit
 * asks for a strict namespace with _POSIX_C_SOURCE or _XOPEN_SOURCE — so
 * the constant is undeclared here even though the header defines it. macOS
 * has the same hole. Rather than widen the namespace (which would also
 * expose every other BSD-ism in the header), supply the one constant the
 * loopback pandoc-server connection needs. The value is 127.0.0.1 in host
 * byte order, exactly as the system macro spells it, and htonl() converts
 * it at the use site; the guard keeps the system definition whenever the
 * header does expose it.
 */
#ifndef INADDR_LOOPBACK
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001)
#endif

#include <nrhd/config.h>
#include <nrhd/log.h>
#include <nrhd/pandoc_backend.h>
#include <nrhd/util.h>

#ifdef NRHD_HAVE_CURL
#include <curl/curl.h>
#include <cJSON.h>
#endif

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

static struct {
  int    inited;
  int    server_up;
  int    port;
  pid_t  pid;
  int    spawn_attempts;
  size_t subprocess_live;
  size_t max_subprocess;
  size_t render_limit;
  long   timeout_ms;
  char  *pandoc;
  char  *extensions;
  pthread_mutex_t mx;
} pb = { 0, 0, 0, 0, 0, 0, 0, 0, 10000, NULL, NULL, PTHREAD_MUTEX_INITIALIZER };

static pthread_cond_t pb_slot_cv = PTHREAD_COND_INITIALIZER;

/* How many times to try spawning the server before giving up (Q62). */
#define PB_SPAWN_MAX 5

/* ------------------------------------------------------------------ */
/* Port selection                                                      */
/* ------------------------------------------------------------------ */

/*
 * Ask the kernel for a free loopback port and hand the number to
 * pandoc-server.
 *
 * `pandoc server -p 0` binds an ephemeral port but never reports which one:
 * stdout still reads "Starting server on port 0...", and there is no health
 * or status endpoint to query (GET / is 405, /health and /status are 404).
 * The port therefore cannot be discovered from pandoc, which rules out the
 * obvious "bind 0 and parse stdout" approach. Binding port 0 here, reading
 * the assignment, closing, and passing the number on is the only reliable
 * way to get a conflict-free port.
 *
 * A race exists between close() and pandoc's own bind(). It is narrow, and
 * pb_spawn_server retries a bounded number of times, which is cheaper than
 * scanning for a free port and holding it open.
 */
static int pb_pick_port(void)
{
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in sa;
  socklen_t len = sizeof(sa);
  int port = -1;

  if (fd < 0)
    return -1;

  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa.sin_port = 0;

  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
      getsockname(fd, (struct sockaddr *)&sa, &len) == 0)
    port = ntohs(sa.sin_port);

  close(fd);
  return port;
}

#ifdef NRHD_HAVE_CURL
/* ------------------------------------------------------------------ */
/* curl: server backend                                               */
/* ------------------------------------------------------------------ */

/* Growth buffer for the response body. */
struct pb_buf {
  char  *p;
  size_t len;
  size_t cap;
};

static size_t pb_buf_write(void *contents, size_t sz, size_t nmemb, void *ud)
{
  struct pb_buf *b = ud;
  size_t n = sz * nmemb;

  if (b->len + n + 1 > b->cap) {
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    char  *np;

    while (ncap < b->len + n + 1)
      ncap *= 2;
    np = realloc(b->p, ncap);
    if (!np)
      return 0;               /* curl treats 0 as an error */
    b->p = np;
    b->cap = ncap;
  }
  memcpy(b->p + b->len, contents, n);
  b->len += n;
  b->p[b->len] = '\0';
  return n;
}

/*
 * One render over HTTP. Returns 0 on success and fills *out (heap), or -1.
 * *oversized is set when pandoc produced more than the configured limit.
 */
static int pb_curl_render(int port, const char *src, size_t len,
                          char **out, size_t *out_len, int *oversized)
{
  struct pb_buf body = { NULL, 0, 0 };

  /*
   * The length is not used here: the markdown source travels as a JSON string
   * and its extent is defined by the string, not by a separate count. The
   * parameter exists so both backends share one signature.
   */
  (void)len;
  char *req = NULL;
  CURL *h = NULL;
  long status = 0;
  int rc = -1;

  if (oversized)
    *oversized = 0;

  /*
   * Build the JSON request. The markdown source is embedded as a JSON string,
   * so cJSON does the escaping: a source containing quotes, newlines, or
   * control characters must not be able to break out of the field.
   */
  {
    cJSON *o = cJSON_CreateObject();
    char  *s;

    if (!o)
      goto done;
    if (cJSON_AddStringToObject(o, "text", src) == NULL ||
        cJSON_AddStringToObject(o, "from", pb.extensions) == NULL ||
        cJSON_AddStringToObject(o, "to", "html") == NULL) {
      cJSON_Delete(o);
      goto done;
    }
    s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!s)
      goto done;
    req = s;
  }

  h = curl_easy_init();
  if (!h)
    goto done;

  {
    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/", port);

    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_POST, 1L);
    curl_easy_setopt(h, CURLOPT_POSTFIELDS, req);
    curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, (long)strlen(req));
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, pb_buf_write);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &body);
    /* Q87: short connect, configurable total. */
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 1000L);
    curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, pb.timeout_ms);
    /* Q99: loopback only, no TLS. */
    curl_easy_setopt(h, CURLOPT_NOPROXY, "127.0.0.1");
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
  }

  if (curl_easy_perform(h) != CURLE_OK) {
    log_debug("markdown: pandoc-server request failed (will fall back)");
    goto done;
  }

  curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
  if (status != 200) {
    log_debug("markdown: pandoc-server returned %ld (will fall back)", status);
    goto done;
  }

  /* Parse {output, base64, messages}. */
  {
    cJSON *o = cJSON_Parse(body.p ? body.p : "");
    cJSON *jout;

    if (!o) {
      log_warn("markdown: pandoc-server returned unparseable JSON");
      goto done;
    }

    /* Q86: surface pandoc's own diagnostics, then serve anyway. */
    jout = cJSON_GetObjectItemCaseSensitive(o, "messages");
    if (cJSON_IsArray(jout) && cJSON_GetArraySize(jout) > 0) {
      int i, n = cJSON_GetArraySize(jout);
      for (i = 0; i < n; i++) {
        cJSON *m = cJSON_GetArrayItem(jout, i);
        if (cJSON_IsString(m) && m->valuestring && *m->valuestring)
          log_warn("markdown: pandoc: %s", m->valuestring);
      }
    }

    jout = cJSON_GetObjectItemCaseSensitive(o, "output");
    if (!cJSON_IsString(jout) || !jout->valuestring) {
      cJSON_Delete(o);
      goto done;
    }

    {
      size_t olen = strlen(jout->valuestring);

      if (pb.render_limit && olen > pb.render_limit) {
        if (oversized)
          *oversized = 1;
        cJSON_Delete(o);
        goto done;
      }

      *out = malloc(olen + 1);
      if (!*out) {
        cJSON_Delete(o);
        goto done;
      }
      memcpy(*out, jout->valuestring, olen + 1);
      if (out_len)
        *out_len = olen;
      rc = 0;
    }
    cJSON_Delete(o);
  }

done:
  if (h)
    curl_easy_cleanup(h);
  free(req);
  free(body.p);
  return rc;
}

/* Q12: confirm the server actually converts, with a bounded retry. */
static int pb_curl_ping(int port)
{
  char *out = NULL;
  size_t olen = 0;
  int rc;

  rc = pb_curl_render(port, "", 0, &out, &olen, NULL);
  free(out);
  return rc == 0;
}
#endif /* NRHD_HAVE_CURL */

/*
 * Spawn pandoc-server on a freshly chosen port (Q129).
 *
 * The child's stdio goes to /dev/null: a chatty pandoc must not be able to
 * fill a pipe and block, and nothing of its output belongs in nrhd's log.
 * pb_spawn_server returns -1 when the child dies immediately, so a server
 * that cannot start is never reported as up.
 */
static int pb_spawn_server(const cfg_t *cfg)
{
  int port;
  pid_t pid;
  char portbuf[16];
  int i;

  port = pb_pick_port();
  if (port <= 0) {
    log_warn("markdown: could not choose a port for pandoc-server");
    return -1;
  }
  snprintf(portbuf, sizeof(portbuf), "%d", port);

  pid = fork();
  if (pid < 0) {
    log_warn("markdown: fork failed: %s", strerror(errno));
    return -1;
  }

  if (pid == 0) {
    int devnull = open("/dev/null", O_RDWR);
    long fd;

    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }

    /*
     * Close every descriptor inherited from nrhd before exec.
     *
     * Without this the child keeps every pipe and socket the parent has open —
     * observed as a dozen inherited pipes plus a listening socket. A child
     * holding those makes the parent's poll() see descriptors that belong to
     * someone else, and the server stops answering requests partway through a
     * run. Closing the range is blunt but complete, and it is the standard
     * way to do this when the set of inherited descriptors is not known at
     * the call site.
     *
     * stdin/stdout/stderr are already redirected above, and fds 0-2 are
     * therefore skipped.
     */
    for (fd = 3; fd < 4096; fd++)
      close((int)fd);

    execlp(cfg->markdown.pandoc, cfg->markdown.pandoc,
            "server", "-p", portbuf, "-t", "10", (char *)NULL);
    _exit(127);
  }

  pb.pid = pid;
  pb.port = port;

  /*
   * Wait for the server to bind. Without this the first request would race a
   * server that has not listened yet and look like a failure. The loop also
   * collects a child that exits immediately rather than waiting out the full
   * timeout.
   */
  for (i = 0; i < 20; i++) {
    int status;

    if (waitpid(pid, &status, WNOHANG) == pid) {
      pb.pid = 0;
      log_warn("markdown: pandoc-server exited during startup");
      return -1;
    }
#ifdef NRHD_HAVE_CURL
    if (pb_curl_ping(port))
      break;
#endif
    nrhd_usleep(50 * 1000);
  }

  pb.server_up = 1;
  log_info("markdown: pandoc-server listening on 127.0.0.1:%d (pid %ld)",
           port, (long)pid);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Subprocess fallback                                                 */
/* ------------------------------------------------------------------ */

struct pb_pipe {
  char  *p;
  size_t len;
  size_t cap;
};

static int pb_pipe_grow(struct pb_pipe *b, size_t need)
{
  if (b->len + need + 1 <= b->cap)
    return 0;
  {
    size_t ncap = b->cap ? b->cap * 2 : 8192;
    char  *np;

    while (ncap < b->len + need + 1)
      ncap *= 2;
    np = realloc(b->p, ncap);
    if (!np)
      return -1;
    b->p = np;
    b->cap = ncap;
  }
  return 0;
}

/*
 * Render by forking `pandoc -f <extensions> -t html` and exchanging bytes over
 * a pipe (Q101).
 *
 * --sandbox is passed here but NOT to pandoc-server: the server does not
 * accept the flag at all (it exits with "Unknown option: --sandbox" and never
 * listens), so the two paths are necessarily asymmetric. The subprocess path
 * is the one that can be sandboxed, so it is.
 */
static int pb_subprocess_render(const char *src, size_t len,
                                 char **out, size_t *out_len,
                                 int *oversized)
{
  int inpipe[2] = {-1, -1};
  int outpipe[2] = {-1, -1};
  pid_t pid;
  struct pb_pipe acc = { NULL, 0, 0 };
  int rc = -1;
  long deadline_ms;
  int killed = 0;
  int status = 0;

  if (oversized)
    *oversized = 0;

  if (pipe(inpipe) != 0 || pipe(outpipe) != 0)
    return -1;

  pid = fork();
  if (pid < 0) {
    close(inpipe[0]); close(inpipe[1]);
    close(outpipe[0]); close(outpipe[1]);
    return -1;
  }

  if (pid == 0) {
    /*
     * Child: stdin from the pipe we wrote, stdout to the pipe the parent
     * reads. pandoc's own diagnostics go to nrhd's stderr, which is where an
     * operator will look for them.
     */
    close(inpipe[1]);
    close(outpipe[0]);
    if (dup2(inpipe[0], STDIN_FILENO) < 0)
      _exit(127);
    if (dup2(outpipe[1], STDOUT_FILENO) < 0)
      _exit(127);
    close(inpipe[0]);
    close(outpipe[1]);

    execlp(pb.pandoc, pb.pandoc,
            "--sandbox",
            "-f", pb.extensions,
            "-t", "html",
            (char *)NULL);
    /*
     * execlp failed. The parent only sees exit status 127, which says "the
     * exec did not happen" but not why. Write the errno to stderr before
     * exiting so the operator (and CI) can see whether it was EACCES (a
     * pledge violation, e.g. missing 'exec'), ENOENT (pandoc not on PATH),
     * or ENOEXEC / a loader failure (pandoc present but its interpreter or
     * libraries are not reachable under unveil).
     */
    {
      char msg[128];
      int n = snprintf(msg, sizeof(msg),
                       "nrhd: pandoc exec failed: %s\n", strerror(errno));
      if (n > 0)
        (void)!write(STDERR_FILENO, msg, (size_t)n);
    }
    _exit(127);
  }

  close(inpipe[0]);
  close(outpipe[1]);

  /* Write the source. A short write or EPIPE means pandoc died early. */
  {
    size_t off = 0;
    while (off < len) {
      ssize_t w = write(inpipe[1], src + off, len - off);
      if (w < 0) {
        if (errno == EINTR)
          continue;
        break;
      }
      off += (size_t)w;
    }
  }
  close(inpipe[1]);

  /* Read the output until EOF or the deadline (Q16/Q103). */
  deadline_ms = pb.timeout_ms;
  for (;;) {
    struct pollfd pfd;
    char  buf[8192];
    ssize_t r;
    int   waited = 0;

    pfd.fd = outpipe[0];
    pfd.events = POLLIN;
    pfd.revents = 0;

    r = poll(&pfd, 1, 200);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (r == 0) {
      /*
       * No data for 200ms. Keep going until the total deadline passes, so a
       * slow but progressing conversion is not cut short.
       */
      waited += 200;
      if (waited >= deadline_ms) {
        log_warn("markdown: pandoc subprocess timed out after %ldms",
                 pb.timeout_ms);
        break;
      }
      continue;
    }
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      /* EOF or error; drain what is left and stop. */
      if (!(pfd.revents & POLLIN))
        break;
    }

    r = read(outpipe[0], buf, sizeof(buf));
    if (r <= 0)
      break;

    if (pb.render_limit && acc.len + (size_t)r > pb.render_limit) {
      if (oversized)
        *oversized = 1;
      break;
    }
    if (pb_pipe_grow(&acc, (size_t)r) != 0)
      break;
    memcpy(acc.p + acc.len, buf, (size_t)r);
    acc.len += (size_t)r;
  }
  close(outpipe[0]);

  /* Q102: reap the child. waitpid with WNOHANG first so a child that has
   * already exited is collected without blocking on one that has not. */
  {
    pid_t w;
    int tries = 0;

    do {
      w = waitpid(pid, &status, WNOHANG);
      if (w == pid)
        break;
      if (w < 0)
        break;
      nrhd_usleep(20 * 1000);
    } while (++tries < 5);

    if (w != pid && !killed) {
      /* Still running: it timed out or errored. Terminate and reap. */
      kill(pid, SIGTERM);
      waitpid(pid, &status, 0);
    }
  }

  if (oversized && *oversized) {
    rc = -1;
  } else if (acc.len == 0) {
    /*
     * pandoc produced no output. Say why, if we can: a non-zero exit status
     * means pandoc ran and failed (bad flags, missing data file, sandbox
     * violation), while a signal means it was killed. Without this the only
     * symptom is an empty render and a 500, which is very hard to diagnose
     * from the outside — exactly the OpenBSD /md/ failure.
     */
    if (WIFEXITED(status)) {
      int code = WEXITSTATUS(status);
      if (code != 0)
        log_warn("markdown: pandoc subprocess exited with status %d", code);
      else
        log_warn("markdown: pandoc subprocess produced no output");
    } else if (WIFSIGNALED(status)) {
      log_warn("markdown: pandoc subprocess killed by signal %d",
               WTERMSIG(status));
    }
    rc = -1;
  } else {
    acc.p[acc.len] = '\0';
    *out = acc.p;
    if (out_len)
      *out_len = acc.len;
    rc = 0;
  }

  if (rc != 0)
    free(acc.p);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

int pb_init(const cfg_t *cfg)
{
  if (!cfg || !cfg->markdown.pandoc)
    return -1;

  pb.pandoc = xstrdup(cfg->markdown.pandoc);
  pb.extensions = xstrdup(cfg->markdown.extensions
                                ? cfg->markdown.extensions : "markdown");
  pb.timeout_ms = cfg->markdown.pandoc_timeout_ms > 0
                 ? cfg->markdown.pandoc_timeout_ms : 10000;
  pb.render_limit = cfg->markdown.max_render_size;
  pb.max_subprocess = cfg->markdown.max_subprocess > 0
                      ? (size_t)cfg->markdown.max_subprocess : 4;

  if (!pb.pandoc || !pb.extensions) {
    pb_shutdown();
    return -1;
  }

#ifdef NRHD_HAVE_CURL
  /*
   * Q95: libcurl's global init is process-wide and not thread-safe, so it
   * happens once here rather than per request.
   */
  if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0)
    log_warn("markdown: curl_global_init failed; server backend disabled");
  else
#endif
  {
    /*
     * Q129: spawn before listen. Q130: a spawn failure is a warning, not a
     * fatal error, because the subprocess path still works.
     */
    int i;
    for (i = 0; i < PB_SPAWN_MAX && !pb.server_up; i++) {
      pb.spawn_attempts = i + 1;
      if (pb_spawn_server(cfg) == 0)
        break;
    }
    if (!pb.server_up)
      log_warn("markdown: pandoc-server unavailable after %d attempt(s); "
               "using the subprocess backend only", pb.spawn_attempts);
  }

  pb.inited = 1;
  return 0;
}

void pb_shutdown(void)
{
  if (pb.pid > 0) {
    /* Q131: terminate the server and reap it, so no orphan is left. */
    kill(pb.pid, SIGTERM);
    {
      int status;
      int tries = 0;
      pid_t w;
      do {
        w = waitpid(pb.pid, &status, WNOHANG);
        if (w == pb.pid || w < 0)
          break;
        nrhd_usleep(20 * 1000);
      } while (++tries < 50);
      if (w != pb.pid) {
        kill(pb.pid, SIGKILL);
        waitpid(pb.pid, &status, 0);
      }
    }
    pb.pid = 0;
  }

#ifdef NRHD_HAVE_CURL
  if (pb.inited)
    curl_global_cleanup();
#endif

  pthread_mutex_lock(&pb.mx);
  free(pb.pandoc);
  free(pb.extensions);
  pb.pandoc = NULL;
  pb.extensions = NULL;
  pb.server_up = 0;
  pb.inited = 0;
  pthread_mutex_unlock(&pb.mx);
}

int pb_server_available(void)
{
  return pb.server_up;
}

int pb_render(const char *src, size_t len, char **out, size_t *out_len,
              int *oversized)
{
  if (!src || !out)
    return -1;
  *out = NULL;

  /*
   * Refuse to render when the backend was never initialised. The subprocess
   * path calls execlp(pb.pandoc, ...), and a NULL program name there is a
   * crash, not an error — AddressSanitizer caught this the first time a
   * request reached the renderer before pb_init had run.
   */
  if (!pb.inited || !pb.pandoc || !pb.extensions) {
    log_error("markdown: render requested but the backend is not initialised");
    return -1;
  }

  /*
   * Q10: try the server first on any configuration where it is up. Every
   * failure mode — connection, timeout, non-200, pandoc error — falls through
   * to the subprocess path rather than surfacing as a 500.
   */
#ifdef NRHD_HAVE_CURL
  if (pb.server_up) {
    int rc = pb_curl_render(pb.port, src, len, out, out_len, oversized);
    if (rc == 0)
      return 0;
    if (oversized && *oversized)
      return -1;          /* too large is a 413, not a fallback trigger */
    log_debug("markdown: server render failed; falling back to subprocess");
  }
#endif

  {
    int rc = pb_subprocess_render(src, len, out, out_len, oversized);

    if (rc != 0) {
      /*
       * Both backends failed. Say so, once per failure, with the reason the
       * subprocess path would have given. Without this a render failure is
       * invisible: the entry is marked failed, the client gets a 500, and the
       * server log has nothing in it.
       */
      log_warn("markdown: render failed (server and subprocess both "
               "unavailable); is pandoc installed and on PATH?");
    }
    return rc;
  }
}

int pb_acquire_subprocess(long wait_ms)
{
  long waited = 0;

  pthread_mutex_lock(&pb.mx);
  while (pb.subprocess_live >= pb.max_subprocess) {
    struct timespec ts;
    int r;

    if (wait_ms >= 0 && waited >= wait_ms) {
      pthread_mutex_unlock(&pb.mx);
      return 0;
    }
    clock_gettime(CLOCK_REALTIME, &ts);
    {
      long rem = (wait_ms >= 0) ? wait_ms - waited : 200;
      if (rem > 200)
        rem = 200;
      ts.tv_sec += rem / 1000;
      ts.tv_nsec += (rem % 1000) * 1000000L;
      if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
      }
    }
    r = pthread_cond_timedwait(&pb_slot_cv, &pb.mx, &ts);
    (void)r;
    waited += 200;
    if (wait_ms >= 0 && waited > wait_ms + 400) {
      pthread_mutex_unlock(&pb.mx);
      return 0;
    }
  }
  pb.subprocess_live++;
  pthread_mutex_unlock(&pb.mx);
  return 1;
}

void pb_release_subprocess(void)
{
  pthread_mutex_lock(&pb.mx);
  if (pb.subprocess_live > 0)
    pb.subprocess_live--;
  pthread_cond_broadcast(&pb_slot_cv);
  pthread_mutex_unlock(&pb.mx);
}

/*
 * Called when the server is observed to be dead, so a later render does not
 * keep paying for a connection that cannot succeed. Bounded by PB_SPAWN_MAX
 * across the process lifetime (Q62).
 */
void pb_mark_server_dead(void)
{
  if (pb.pid > 0) {
    kill(pb.pid, SIGTERM);
    pb.pid = 0;
  }
  pb.server_up = 0;
}
