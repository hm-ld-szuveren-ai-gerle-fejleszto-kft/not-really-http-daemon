/*
 * nrhd — tests/unit.c
 * Step 15 unit harness. Covers the pure helpers and the config parser's
 * valid and error classes. Run by `make check`.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _BSD_SOURCE

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/config.h>
#include <nrhd/http_req.h>
#include <nrhd/http_resp.h>
#include <nrhd/serve.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <nrhd/mime.h>
#include <nrhd/util.h>

static int failures = 0;
static int checks = 0;

static void ok(int cond, const char *what)
{
  checks++;
  if (!cond) {
    failures++;
    printf("  FAIL: %s\n", what);
  }
}

static void ok_str(const char *got, const char *want, const char *what)
{
  checks++;
  if (!got || strcmp(got, want) != 0) {
    failures++;
    printf("  FAIL: %s\n        got  \"%s\"\n        want \"%s\"\n",
           what, got ? got : "(null)", want);
  }
}

static void ok_int(long long got, long long want, const char *what)
{
  checks++;
  if (got != want) {
    failures++;
    printf("  FAIL: %s\n        got  %lld\n        want %lld\n",
           what, got, want);
  }
}

/* ------------------------------------------------------------------ */
/* util.c                                                            */
/* ------------------------------------------------------------------ */

static void test_html_escape(void)
{
  char *e;

  e = html_escape("<b>&'\"");
  ok_str(e, "&lt;b&gt;&amp;&#39;&quot;", "html_escape basic");
  free(e);

  e = html_escape("plain");
  ok_str(e, "plain", "html_escape passthrough");
  free(e);

  e = html_escape("a\nb");
  ok_str(e, "a&#10;b", "html_escape newline");
  free(e);
}

static void test_url_decode(void)
{
  char *d;
  size_t n = 0;

  d = url_decode("/a%20b", &n);
  ok_str(d, "/a b", "url_decode space");
  ok_int((long long)n, 4, "url_decode length");
  free(d);

  d = url_decode("%2F", NULL);
  ok_str(d, "/", "url_decode slash");
  free(d);

  /* A malformed '%' is rejected, not silently passed through (Q92). */
  ok(url_decode("%zz", NULL) == NULL, "url_decode malformed");
  ok(url_decode("%2", NULL) == NULL, "url_decode truncated");

  /* '+' is not a space in a path. */
  d = url_decode("a+b", NULL);
  ok_str(d, "a+b", "url_decode plus is literal");
  free(d);
}

static void test_remove_dot_segments(void)
{
  char b[256];

  struct { const char *in, *want; } cases[] = {
    { "/a/b/c/./../../g", "/a/g" },
    { "/../a", "/a" },
    { "mid/content=5/../6", "mid/6" },
    { "/../../etc/passwd", "/etc/passwd" },
    { "/a//b///c", "/a/b/c" },
    { "/", "/" },
    { "/a/b/", "/a/b/" },
    { "/./x", "/x" },
    { "/a/b/c/..", "/a/b/" },
    { "/a/../../b", "/b" },
    { "///a", "/a" },
    { "/a/.", "/a/" },
  };
  size_t i;

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    strcpy(b, cases[i].in);
    remove_dot_segments(b);
    ok_str(b, cases[i].want, "remove_dot_segments");
  }
}

static void test_natural_cmp(void)
{
  const char *names[] = { "file1", "file2", "file10", "file20" };
  int order[4], i, j, k;

  /* Sorting these naturally yields 1, 2, 10, 20. */
  for (i = 0; i < 4; i++)
    order[i] = i;
  for (i = 0; i < 4; i++)
    for (j = i + 1; j < 4; j++)
      if (natural_cmp((const void *)&names[order[j]],
                      (const void *)&names[order[i]]) < 0) {
        k = order[i];
        order[i] = order[j];
        order[j] = k;
      }

  ok_str(names[order[0]], "file1", "natural sort 1st");
  ok_str(names[order[1]], "file2", "natural sort 2nd");
  ok_str(names[order[2]], "file10", "natural sort 3rd");
  ok_str(names[order[3]], "file20", "natural sort 4th");
}

static void test_parse_size(void)
{
  uintmax_t v;

  ok(parse_size("0", &v) == 0 && v == 0, "parse_size zero");
  ok(parse_size("16K", &v) == 0 && v == 16384, "parse_size 16K");
  ok(parse_size("8M", &v) == 0 && v == 8u * 1024 * 1024, "parse_size 8M");
  ok(parse_size("1G", &v) == 0 && v == 1024u * 1024 * 1024, "parse_size 1G");
  ok(parse_size("1t", &v) == 0 && v == 1024ULL * 1024 * 1024 * 1024,
     "parse_size lowercase t");
  ok(parse_size("abc", &v) == -1, "parse_size rejects junk");
}

static void test_parse_duration(void)
{
  long ms;

  ok(parse_duration("30s", &ms) == 0 && ms == 30000, "parse_duration 30s");
  ok(parse_duration("500ms", &ms) == 0 && ms == 500, "parse_duration 500ms");
  ok(parse_duration("2m", &ms) == 0 && ms == 120000, "parse_duration 2m");
  ok(parse_duration("1h", &ms) == 0 && ms == 3600000, "parse_duration 1h");
  ok(parse_duration("5", &ms) == 0 && ms == 5000, "parse_duration bare seconds");
  ok(parse_duration("x", &ms) == -1, "parse_duration rejects junk");
}

static void test_fmt(void)
{
  char b[64];

  fmt_size(1572864, b, sizeof(b));
  ok_str(b, "1.5 MiB", "fmt_size MiB");

  fmt_http_date(784111777, b, sizeof(b));
  ok_str(b, "Sun, 06 Nov 1994 08:49:37 GMT", "fmt_http_date IMF-fixdate");

  fmt_iso_date(784111777, b, sizeof(b));
  ok_str(b, "1994-11-06T08:49:37Z", "fmt_iso_date");
}

static void test_glob(void)
{
  ok(glob_match(".ht*", ".htaccess"), "glob .ht*");
  /* '*' matches zero or more, so ".ht*" also matches ".ht" itself. */
  ok(glob_match(".ht*", ".ht"), "glob .ht* zero-length star");
  ok(glob_match("*.key", "secret.key"), "glob *.key");
  ok(glob_match(".env", ".env"), "glob .env");
  /* A '*' must not cross a '/' boundary. */
  ok(!glob_match("*.key", "dir/secret.key"), "glob no cross slash");
}

/* ------------------------------------------------------------------ */
/* config.c                                                          */
/* ------------------------------------------------------------------ */

static void write_tmp(const char *name, const char *body)
{
  FILE *f = fopen(name, "w");
  if (!f) {
    printf("  SKIP: cannot write %s\n", name);
    return;
  }
  fputs(body, f);
  fclose(f);
}

static void test_config(void)
{
  cfg_t *c = NULL;
  cfg_errs_t errs;
  char *path = "build/_unit.conf";

  /* A valid file. */
  write_tmp(path,
    "root = /tmp\n"
    "threads = 4\n"
    "listener.main = { bind = 127.0.0.1, port = 8080 }\n"
    "index = { sort = size, columns = [ \"name\" ] }\n"
    "limits = { read_timeout = 1m }\n");

  memset(&errs, 0, sizeof(errs));
  ok(cfg_load(path, &c, &errs) == 0, "cfg_load valid");
  if (c) {
    ok_str(c->root, "/tmp", "cfg root");
    ok_int(c->threads, 4, "cfg threads");
    ok(c->listeners && c->listeners->port == 8080, "cfg listener port");
    ok_str(c->index.sort, "size", "cfg index.sort");
    ok_int((long long)c->index.ncolumns, 1, "cfg index.columns count");
    ok_int(c->limits.read_timeout_ms, 60000, "cfg read_timeout");
    cfg_destroy(c);
    c = NULL;
  }
  cfg_errs_free(&errs);

  /* Each error class must be rejected. */
  {
    struct { const char *name, *body; } bad[] = {
      { "uppercase key",   "root = /tmp\nThreads = 1\n" },
      { "unknown key",     "root = /tmp\nnope = 1\n" },
      { "duplicate key",   "root = /tmp\nroot = /x\n" },
      { "empty block",     "root = /tmp\nindex = { }\n" },
      { "missing root",    "threads = 1\n" },
      { "bad bool",         "root = /tmp\nindex = { hidden = yes }\n" },
      { "port out of range","root = /tmp\nlistener.a = { port = 99999 }\n" },
      { "no spaces around =", "root=/tmp\n" },
    };
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
      write_tmp(path, bad[i].body);
      memset(&errs, 0, sizeof(errs));
      c = NULL;
      ok(cfg_load(path, &c, &errs) != 0, bad[i].name);
      if (c)
        cfg_destroy(c);
      cfg_errs_free(&errs);
    }
  }

  unlink(path);
}

/* ------------------------------------------------------------------ */
/* mime.c                                                            */
/* ------------------------------------------------------------------ */

static void test_mime(void)
{
  ok_str(mime_lookup(NULL, "a.html"), "text/html; charset=utf-8",
         "mime html");
  ok_str(mime_lookup(NULL, "a.json"), "application/json", "mime json");
  ok_str(mime_lookup(NULL, "a.svg"), "image/svg+xml", "mime svg");
  ok_str(mime_lookup(NULL, "noext"), "application/octet-stream",
         "mime fallback");
  ok(mime_already_compressed("image/png"), "mime already compressed");
  ok(!mime_already_compressed("text/html"), "mime not compressed");
}

/* ------------------------------------------------------------------ */
/* serve.c: If-Modified-Since                                        */
/* ------------------------------------------------------------------ */

/*
 * A regression test for a bug that survived review: the weekday parser
 * required all three letters to be upper case, but an IMF-fixdate spells the
 * weekday "Wed" — one capital, two lower case. Every If-Modified-Since was
 * therefore rejected as unparseable and the server answered 200 instead of
 * 304. The test drives serve_file() directly so the whole path is covered.
 */
static void test_if_modified_since(void)
{
  cfg_t *c = NULL;
  struct stat st;
  const char *dir = "build/_ims";
  char path[256];
  int fd;

  if (cfg_defaults(&c) != 0)
    return;
  c->root = xstrdup(dir);

  mkdir(dir, 0755);
  snprintf(path, sizeof(path), "%s/f", dir);
  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    if (write(fd, "x\n", 2) != 2) { /* ignore */ }
    close(fd);
  }
  /* An old mtime makes "not modified since" trivially true. utimensat is
   * used rather than utimes, which the macOS headers mark deprecated. */
  {
    struct timespec ts[2];
    ts[0].tv_sec = 1577833200;  /* 2020-01-01T00:00:00Z */
    ts[0].tv_nsec = 0;
    ts[1] = ts[0];
    if (utimensat(AT_FDCWD, path, ts, 0) != 0) { /* best effort */ }
  }
  if (stat(path, &st) != 0) {
    cfg_destroy(c);
    return;
  }

  {
    struct { const char *ims; int want; } cases[] = {
      { "Wed, 01 Jan 2020 00:00:00 GMT", 304 },  /* equals mtime */
      { "Thu, 01 Jan 2021 00:00:00 GMT", 304 },  /* after mtime */
      { "Wed, 01 Jan 2019 00:00:00 GMT", 200 },  /* before mtime */
      { "not a date", 200 },                     /* ignored -> 200 */
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      http_req_t req;
      http_resp_t resp;
      int rc;

      memset(&req, 0, sizeof(req));
      strcpy(req.method, "GET");
      req.path = xstrdup("/f");
      req.target = xstrdup("/f");
      strcpy(req.version, "HTTP/1.1");
      req.if_modified_since = cases[i].ims;
      req.keep_alive = 0;
      req.content_length = -1;

      memset(&resp, 0, sizeof(resp));
      fd = open(path, O_RDONLY);
      rc = serve_file(-1, c, "f", fd, &st, &req, &resp);
      (void)rc;
      if (fd >= 0)
        close(fd);

      ok_int(resp.status, cases[i].want, "If-Modified-Since");

      http_resp_free(&resp);
      free((void *)req.path);
      free((void *)req.target);
    }
  }

  cfg_destroy(c);
  unlink(path);
  rmdir(dir);
}

/* ------------------------------------------------------------------ */

int main(void)
{
  printf("nrhd unit tests\n");

  test_html_escape();
  test_url_decode();
  test_remove_dot_segments();
  test_natural_cmp();
  test_parse_size();
  test_parse_duration();
  test_fmt();
  test_glob();
  test_config();
  test_mime();
  test_if_modified_since();

  printf("%d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}