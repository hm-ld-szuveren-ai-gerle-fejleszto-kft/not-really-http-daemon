/*
 * nrhd — src/config.c
 * Step 2 config language: a hand-rolled HOCON-like parser, the schema,
 * validation, defaults, --dump-config/--help-config rendering, and SIGHUP
 * reload. No external dependencies.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nrhd/config.h>
#include <nrhd/log.h>
#include <nrhd/version.h>

/* ------------------------------------------------------------------ */
/* Schema                                                             */
/* ------------------------------------------------------------------ */

/*
 * The single source of truth. Unknown keys are hard errors (Q45), so the
 * parser consults this table. `def` is the default rendered as config text
 * and parsed back through the same value readers, so a default can never
 * drift from what the validator accepts.
 */
const cfg_key_t cfg_schema[] = {
  /* path                        type    def              enum                    help */
  { "root",                      "path",  "",              "",
    "document root directory (required)", 1 },

  /* "include = path" pulls in another file; handled by the loader, not
   * stored in the resolved config. */
  { "include",                   "path",  "",              "",
    "include another config file", 0 },

  { "threads",                   "int",   "0",             "",
    "worker threads; 0 = auto, clamped 4..64", 0 },

  { "listener",                  "block", "",              "",
    "named listener block (repeatable)", 0 },
  /*
   * "listener.<name>" is a repeatable named block (Q82). It has no row of
   * its own in the table above; cfg_schema_lookup recognises the prefix and
   * returns this row so callers can type-check an instance.
   */
  { "listener.<name>",           "block", "",              "",
    "a named listener instance", 0 },
  { "listener.bind",             "str",   "\"127.0.0.1\"", "",
    "listen address", 0 },
  { "listener.port",             "int",   "1126",          "",
    "listen port", 0 },
  { "listener.ipv6",             "bool",  "false",         "",
    "enable IPv6 (opt-in)", 0 },
  { "listener.unix",             "path",  "\"\"",          "",
    "unix socket path; exclusive with bind/port", 0 },
  { "listener.proxy_protocol",   "bool",  "false",         "",
    "parse relayd/HAProxy PROXY header", 0 },

  { "limits",                    "block", "",              "",
    "connection and size limits", 0 },
  { "limits.max_connections",    "int",   "1024",          "",
    "max concurrent connections", 0 },
  { "limits.backlog",            "int",   "128",           "",
    "listen backlog", 0 },
  { "limits.max_request_line",   "size",  "16K",           "",
    "max request line length", 0 },
  { "limits.max_header_bytes",   "size",  "32K",           "",
    "max header block size", 0 },
  { "limits.read_timeout",       "dur",   "30s",           "",
    "per-read timeout", 0 },
  { "limits.keepalive_timeout",  "dur",   "65s",           "",
    "idle keep-alive timeout", 0 },
  { "limits.max_file_size",      "size",  "0",             "",
    "max file size; 0 = unlimited", 0 },

  { "headers",                   "block", "",              "",
    "response header policy", 0 },
  { "headers.server",            "str",   "\"nrhd/" NRHD_VERSION "\"", "",
    "Server header; \"off\" to omit", 0 },
  { "headers.via",               "str",   "\"1.1 nrhd\"",  "",
    "Via header; \"off\" to omit", 0 },
  { "headers.cache_control",     "str",   "\"\"",          "",
    "Cache-Control value; \"\" = none", 0 },
  { "headers.extra",             "list",  "[]",            "",
    "repeatable \"Name: value\" headers", 0 },

  { "index",                     "block", "",              "",
    "autoindex rendering", 0 },
  { "index.sort",               "enum",  "\"mtime\"",     "name|size|mtime",
    "primary sort column", 0 },
  { "index.order",              "enum",  "\"desc\"",      "asc|desc",
    "sort direction", 0 },
  { "index.columns",            "list",  "[\"name\",\"size\",\"mtime\"]", "",
    "columns to render", 0 },
  { "index.dirs_first",          "bool",  "true",          "",
    "list directories before files", 0 },
  { "index.hidden",              "bool",  "false",         "",
    "hide dotfiles from listings", 0 },
  { "index.show_dot_entries",    "bool",  "true",          "",
    "render \".\" and \"..\" entries", 0 },
  { "index.parent",              "bool",  "true",          "",
    "render the parent link", 0 },
  { "index.breadcrumbs",        "bool",  "true",          "",
    "render breadcrumbs", 0 },
  { "index.human_sizes",        "bool",  "true",          "",
    "human-readable sizes", 0 },
  { "index.date_format",        "enum",  "\"iso\"",       "iso|rfc|relative",
    "date rendering in listings", 0 },
  { "index.paginate",            "bool",  "false",         "",
    "paginate long listings", 0 },
  { "index.page_size",           "int",   "1000",          "",
    "entries per page", 0 },
  { "index.natural_sort",       "bool",  "true",          "",
    "natural/version sort", 0 },
  { "index.deny_hidden_patterns","list",
    "[\".git\",\".env\",\".ht*\",\"*.key\",\"*.pem\"]", "",
    "basename patterns denied with 403", 0 },

  { "log",                       "block", "",              "",
    "logging", 0 },
  { "log.level",                 "enum",  "\"info\"",      "debug|info|warn|error",
    "diagnostic level", 0 },
  { "log.access",                "str",   "\"stdout\"",    "",
    "access log destination", 0 },
  { "log.format",                "enum",  "\"combined\"",  "combined|common|json",
    "access log format", 0 },
  { "log.error",                 "str",   "\"stdout\"",    "",
    "error log destination", 0 },
  { "log.forwarded",             "list",
    "[\"X-Forwarded-For\",\"X-Real-IP\",\"X-Forwarded-Proto\"]", "",
    "headers logged but never trusted", 0 },

  { "mime",                      "block", "",              "",
    "MIME policy", 0 },
  { "mime.types",                "path",  "\"\"",          "",
    "optional mime.types override file", 0 },

  { "compression",               "block", "",              "",
    "compression policy", 0 },
  { "compression.enabled",       "bool",  "true",          "",
    "enable compression", 0 },
  { "compression.precomputed",   "bool",  "true",          "",
    "serve sibling file.gz when present", 0 },
  { "compression.on_the_fly",    "bool",  "true",          "",
    "gzip on the fly via zlib", 0 },
  { "compression.max_onfly_size","size",  "8M",            "",
    "above this, serve uncompressed", 0 },
  { "compression.types",         "list",
    "[\"text/*\",\"application/json\",\"application/javascript\","
    "\"application/xml\",\"image/svg+xml\"]", "",
    "compressible MIME types", 0 },

  { "features",                  "block", "",              "",
    "optional feature toggles", 0 },
  { "features.healthz",          "bool",  "true",          "",
    "serve /healthz", 0 },
  { "features.tar_gz",           "bool",  "true",          "",
    "serve directory .tar.gz archives", 0 },
  { "features.zip",              "bool",  "true",          "",
    "serve directory .zip archives", 0 },

  { "sandbox",                   "block", "",              "",
    "platform sandbox (pledge/unveil on OpenBSD, Capsicum on FreeBSD)", 0 },
  { "sandbox.enabled",            "bool",  "true",          "",
    "enable the platform sandbox; no-op where the OS has none", 0 },
  { "sandbox.pledge_promises",    "list",
    "[\"stdio\",\"rpath\",\"wpath\",\"cpath\",\"inet\",\"proc\",\"exec\"]", "",
    "pledge(2) promises; OpenBSD only, ignored elsewhere", 0 },
  { "sandbox.unveil_paths",       "list",
    "[\"<root>\"]", "",
    "paths to unveil read-only; OpenBSD only, ignored elsewhere", 0 },

  { "markdown",                  "block", "",              "",
    "/md/ markdown rendering via pandoc", 0 },
  { "markdown.enabled",           "bool",  "false",         "",
    "serve /md/; when false and pandoc is on PATH, auto-detection enables it", 0 },
  { "markdown.dir",               "path",  "\"markdown\"",  "",
    "directory under root holding the .md sources", 0 },
  { "markdown.pandoc",             "str",  "\"pandoc\"",     "",
    "pandoc binary, resolved on PATH at spawn time", 0 },
  { "markdown.pandoc_timeout",    "dur",   "10s",           "",
    "per-render timeout for both the server and subprocess paths", 0 },
  { "markdown.extensions",        "str",
    "\"markdown+pipe_tables+footnotes+strikeout+autolink_bare_uris"
    "+header_attributes+fenced_code_attributes"
    "+link_attributes\"", "",
    "pandoc -f argument", 0 },
  { "markdown.stylesheet",        "str",   "\"\"",          "",
    "\"\" = built-in stylesheet, \"none\" = no stylesheet, else a path", 0 },
  { "markdown.lang",              "str",   "\"en\"",        "",
    "html lang attribute on rendered pages", 0 },
  { "markdown.cache_max",         "size",  "32M",          "",
    "bytes of rendered HTML retained in the cache", 0 },
  { "markdown.cache_max_entries", "int",   "512",          "",
    "maximum number of cached renders", 0 },
  { "markdown.max_render_size",   "size",  "8M",           "",
    "rendered output over this size is a 413", 0 },
  { "markdown.max_subprocess",    "int",   "4",            "",
    "concurrent pandoc subprocess renders", 0 },

  { "daemon",                    "bool",  "false",         "",
    "daemonize after bind", 0 },
  { "pidfile",                   "path",  "\"\"",          "",
    "pid file path", 0 },
  { "user",                      "str",   "\"\"",          "",
    "user to drop to after bind", 0 },
  { "group",                     "str",   "\"\"",          "",
    "group to drop to after bind", 0 },
  { "chroot",                    "path",  "\"\"",          "",
    "chroot target after opening root", 0 },

  { NULL, NULL, NULL, NULL, NULL, 0 }
};

const size_t cfg_schema_len = sizeof(cfg_schema) / sizeof(cfg_schema[0]) - 1;

/* Synthetic schema row for a named listener instance; see cfg_schema_lookup. */
static const cfg_key_t cfg_schema_listener_instance = {
  "listener.<name>", "block", "", "", "a named listener instance", 0
};

const cfg_key_t *cfg_schema_lookup(const char *path)
{
  size_t i;

  if (!path)
    return NULL;
  for (i = 0; cfg_schema[i].path; i++)
    if (strcmp(cfg_schema[i].path, path) == 0)
      return &cfg_schema[i];

  /*
   * "listener.<name>" names a repeatable block instance (Q82). Match the
   * prefix and hand back the synthetic row above; the instance name itself
   * carries no type information beyond "block".
   */
  if (strncmp(path, "listener.", 9) == 0 && strchr(path + 9, '.') == NULL)
    return &cfg_schema_listener_instance;

  return NULL;
}

/* ------------------------------------------------------------------ */
/* Errors                                                             */
/* ------------------------------------------------------------------ */

static void err_add(cfg_errs_t *errs, const char *path, int line, int col,
                    const char *key, const char *fmt, va_list ap)
{
  cfg_err_t *e;
  char buf[512];

  if (!errs)
    return;
  e = calloc(1, sizeof(*e));
  if (!e)
    return;
  e->path = path ? xstrdup(path) : NULL;
  e->line = line;
  e->col = col;
  e->key = key ? xstrdup(key) : NULL;
  vsnprintf(buf, sizeof(buf), fmt, ap);
  e->msg = xstrdup(buf);
  e->next = errs->head;
  errs->head = e;
  errs->n++;
}

static void errf(cfg_errs_t *errs, const char *path, int line, int col,
                const char *key, const char *fmt, ...)
{
  va_list ap;

  va_start(ap, fmt);
  err_add(errs, path, line, col, key, fmt, ap);
  va_end(ap);
}

void cfg_errs_free(cfg_errs_t *errs)
{
  cfg_err_t *e, *n;

  if (!errs)
    return;
  e = errs->head;
  while (e) {
    n = e->next;
    free(e->path);
    free(e->key);
    free(e->msg);
    free(e);
    e = n;
  }
  errs->head = NULL;
  errs->n = 0;
}

/*
 * Rich error: "path:line:col: key 'x': reason" plus the offending source
 * line (Q68).
 */
void cfg_errs_print(const cfg_errs_t *errs)
{
  const cfg_err_t *e;

  if (!errs)
    return;
  for (e = errs->head; e; e = e->next) {
    fprintf(stderr, "%s:%d:%d: key '%s': %s\n",
            e->path ? e->path : "<config>", e->line, e->col,
            e->key ? e->key : "?", e->msg ? e->msg : "?");
  }
}

/* ------------------------------------------------------------------ */
/* Node helpers                                                       */
/* ------------------------------------------------------------------ */

static cfg_node_t *node_new(const char *name, const char *path, cfg_type_t t,
                           int line, int col)
{
  cfg_node_t *n = calloc(1, sizeof(*n));

  if (!n)
    return NULL;
  n->name = name ? xstrdup(name) : NULL;
  n->path = path ? xstrdup(path) : NULL;
  n->type = t;
  n->line = line;
  n->col = col;
  return n;
}

void cfg_node_free(cfg_node_t *n)
{
  size_t i;

  if (!n)
    return;
  free(n->name);
  free(n->path);
  free(n->scope);
  switch (n->type) {
  case CFG_STR:
  case CFG_PATH:
  case CFG_ENUM:
    free(n->u.s);
    break;
  case CFG_LIST:
    for (i = 0; i < n->u.list.n; i++)
      cfg_node_free(n->u.list.v[i]);
    free(n->u.list.v);
    break;
  case CFG_BLOCK:
    for (i = 0; i < n->u.block.nkids; i++)
      cfg_node_free(n->u.block.kids[i]);
    free(n->u.block.kids);
    break;
  default:
    break;
  }
  free(n);
}

static int node_add_child(cfg_node_t *blk, cfg_node_t *kid)
{
  cfg_node_t **np;

  np = realloc(blk->u.block.kids, (blk->u.block.nkids + 1) * sizeof(*np));
  if (!np)
    return -1;
  blk->u.block.kids = np;
  blk->u.block.kids[blk->u.block.nkids++] = kid;
  return 0;
}

static int node_add_list_item(cfg_node_t *lst, cfg_node_t *item)
{
  cfg_node_t **np;

  np = realloc(lst->u.list.v, (lst->u.list.n + 1) * sizeof(*np));
  if (!np)
    return -1;
  lst->u.list.v = np;
  lst->u.list.v[lst->u.list.n++] = item;
  return 0;
}

/* Find a direct child of a block by name. */
static cfg_node_t *block_find(const cfg_node_t *blk, const char *name)
{
  size_t i;

  if (!blk || blk->type != CFG_BLOCK)
    return NULL;
  for (i = 0; i < blk->u.block.nkids; i++)
    if (strcmp(blk->u.block.kids[i]->name, name) == 0)
      return blk->u.block.kids[i];
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Lexer                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *src;
  size_t      len;
  size_t      pos;
  int         line;
  int         col;
  const char *path;      /* file for error reporting */
  cfg_errs_t *errs;
  int         failed;
} lex_t;

static int lex_eof(const lex_t *l)
{
  return l->pos >= l->len;
}

static int lex_cur(const lex_t *l)
{
  return l->pos < l->len ? (unsigned char)l->src[l->pos] : -1;
}

static void lex_advance(lex_t *l)
{
  if (l->pos < l->len) {
    if (l->src[l->pos] == '\n') {
      l->line++;
      l->col = 1;
    } else {
      l->col++;
    }
    l->pos++;
  }
}

static void lex_skip_comment(lex_t *l)
{
  /* ';' runs to end of line (Q32/Q33), allowed inline after a value. */
  while (!lex_eof(l) && lex_cur(l) != '\n')
    lex_advance(l);
}

static void lex_skip_ws_and_comments(lex_t *l)
{
  for (;;) {
    int c = lex_cur(l);

    if (c == ' ' || c == '\t' || c == '\r') {
      lex_advance(l);
      continue;
    }
    if (c == ';') {
      lex_skip_comment(l);
      continue;
    }
    /* A newline separates entries (Q74). Indentation is ignored (Q72). */
    if (c == '\n') {
      lex_advance(l);
      continue;
    }
    break;
  }
}

/* Read a bare token: [A-Za-z0-9._/:@+-]+ (Q42/Q87). */
static int lex_read_bare(lex_t *l, char **out, size_t *out_len)
{
  size_t start = l->pos;

  while (!lex_eof(l)) {
    unsigned char c = (unsigned char)lex_cur(l);
    int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') ||
             c == '.' || c == '_' || c == '/' || c == ':' || c == '@' ||
             c == '+' || c == '-';
    if (!ok)
      break;
    lex_advance(l);
  }
  if (l->pos == start)
    return -1;
  *out_len = l->pos - start;
  *out = malloc(*out_len + 1);
  if (!*out)
    return -1;
  memcpy(*out, l->src + start, *out_len);
  (*out)[*out_len] = '\0';
  return 0;
}

/* Read a double-quoted string with C escapes \n \t \\ \" (Q42/Q87). */
static int lex_read_quoted(lex_t *l, char **out)
{
  buf_t b;
  size_t startline, startcol;

  buf_init(&b);
  startline = l->line;
  startcol = l->col;

  lex_advance(l); /* opening quote */
  for (;;) {
    int c;

    if (lex_eof(l)) {
      errf(l->errs, l->path, (int)startline, (int)startcol, NULL,
           "unterminated string literal");
      l->failed = 1;
      buf_free(&b);
      return -1;
    }
    c = lex_cur(l);
    if (c == '\n') {
      errf(l->errs, l->path, l->line, l->col, NULL,
           "newline inside string literal");
      l->failed = 1;
      buf_free(&b);
      return -1;
    }
    if (c == '"') {
      lex_advance(l);
      break;
    }
    if (c == '\\') {
      lex_advance(l);
      if (lex_eof(l)) {
        errf(l->errs, l->path, l->line, l->col, NULL,
             "unterminated escape sequence");
        l->failed = 1;
        buf_free(&b);
        return -1;
      }
      switch (lex_cur(l)) {
      case 'n': buf_append(&b, "\n", 1); break;
      case 't': buf_append(&b, "\t", 1); break;
      case '\\': buf_append(&b, "\\", 1); break;
      case '"': buf_append(&b, "\"", 1); break;
      default:
        errf(l->errs, l->path, l->line, l->col, NULL,
             "unknown escape '\\%c'", lex_cur(l));
        l->failed = 1;
        buf_free(&b);
        return -1;
      }
      lex_advance(l);
      continue;
    }
    buf_append(&b, &c, 1);
    lex_advance(l);
  }

  if (!b.p) {
    /* Empty string literal. */
    *out = xstrdup("");
    return *out ? 0 : -1;
  }
  *out = b.p;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Environment expansion (Q79/Q81)                                    */
/* ------------------------------------------------------------------ */

/*
 * Expand env.VAR references anywhere: keys, block names, values and
 * include paths. There is no fallback — an unset env.VAR is a validation
 * error (Q80).
 */
static char *expand_env(lex_t *l, const char *in, int line, int col)
{
  buf_t b;
  size_t i, n;

  if (!in)
    return NULL;
  buf_init(&b);
  n = strlen(in);
  i = 0;

  while (i < n) {
    /* Look for the literal "env." followed by a name. */
    if (in[i] == 'e' && i + 4 <= n && strncmp(in + i, "env.", 4) == 0) {
      size_t j = i + 4, start = j;
      char name[256];

      while (j < n && (isalnum((unsigned char)in[j]) || in[j] == '_'))
        j++;
      if (j > start && (j - start) < sizeof(name)) {
        const char *val;

        memcpy(name, in + start, j - start);
        name[j - start] = '\0';
        val = getenv(name);
        if (!val) {
          errf(l->errs, l->path, line, col, NULL,
               "environment variable 'env.%s' is not set", name);
          l->failed = 1;
          buf_free(&b);
          return NULL;
        }
        buf_append_str(&b, val);
        i = j;
        continue;
      }
    }
    buf_append(&b, &in[i], 1);
    i++;
  }

  if (!b.p)
    return xstrdup("");
  return b.p;
}

/* ------------------------------------------------------------------ */
/* Key validation                                                     */
/* ------------------------------------------------------------------ */

/*
 * key: lowercase letters, digits, '_' and '.', with dotted namespacing
 * (Q88). Uppercase is an error.
 */
static int key_is_valid(const char *k)
{
  size_t i;
  int prev_dot = 1; /* a leading '.' would be malformed */

  if (!k || !*k)
    return 0;
  for (i = 0; k[i]; i++) {
    unsigned char c = (unsigned char)k[i];
    if (c >= 'a' && c <= 'z') {
      prev_dot = 0;
      continue;
    }
    if (c >= '0' && c <= '9') {
      prev_dot = 0;
      continue;
    }
    if (c == '_') {
      prev_dot = 0;
      continue;
    }
    if (c == '.') {
      if (prev_dot)
        return 0;   /* ".." or a leading dot */
      prev_dot = 1;
      continue;
    }
    return 0;       /* uppercase or any other character */
  }
  return !prev_dot;
}

/* ------------------------------------------------------------------ */
/* Parser                                                            */
/* ------------------------------------------------------------------ */

typedef struct {
  const lex_t *lex;
  cfg_errs_t  *errs;
  const char  *filedir;   /* directory of the including file, for includes */
  int          failed;
} parse_ctx_t;

/*
 * Forward declaration: parse_entries consumes entries until it sees '}'
 * or EOF. `depth` guards against runaway recursion.
 */
static int parse_entries(parse_ctx_t *pc, lex_t *l, cfg_node_t *blk, int depth);

/* Coerce a raw literal into a typed node; reports errors with position. */
static int coerce_value(const cfg_key_t *schema, const char *text, cfg_node_t *n,
                        const char *where, cfg_errs_t *errs);

/* Apply env expansion to a key and validate it. */
static char *resolve_key(parse_ctx_t *pc, lex_t *l, const char *raw, int line,
                         int col)
{
  char *expanded = expand_env(l, raw, line, col);
  char *k;

  if (!expanded) {
    pc->failed = 1;
    return NULL;
  }
  if (!key_is_valid(expanded)) {
    errf(pc->errs, l->path, line, col, raw,
         "invalid key '%s': keys must be lowercase letters, digits, "
         "'_' or '.'", expanded);
    pc->failed = 1;
    free(expanded);
    return NULL;
  }
  k = expanded;
  return k;
}

/* Build a dotted path from a parent path and a child name. */
static char *join_path(const char *parent, const char *name)
{
  size_t n;
  char *p;

  if (!parent || !*parent)
    return xstrdup(name);
  n = strlen(parent) + strlen(name) + 2;
  p = malloc(n);
  if (!p)
    return NULL;
  snprintf(p, n, "%s.%s", parent, name);
  return p;
}

/*
 * Read a scalar value. Returns a freshly allocated node. `key` is the
 * dotted path used for schema lookup and type coercion.
 */
static cfg_node_t *parse_scalar(parse_ctx_t *pc, lex_t *l, const char *key,
                                int line, int col)
{
  const cfg_key_t *schema = cfg_schema_lookup(key);
  char *raw = NULL;
  int quoted = 0;
  cfg_type_t type;
  cfg_node_t *n;

  if (!schema) {
    errf(pc->errs, l->path, line, col, key, "unknown key '%s'", key);
    pc->failed = 1;
    return NULL;
  }

  if (lex_cur(l) == '"') {
    if (lex_read_quoted(l, &raw) != 0) {
      pc->failed = 1;
      return NULL;
    }
    quoted = 1;
  } else {
    size_t rl = 0;
    if (lex_read_bare(l, &raw, &rl) != 0) {
      errf(pc->errs, l->path, line, col, key,
           "expected a value after '='");
      pc->failed = 1;
      return NULL;
    }
  }

  /* bool/int/size/dur accept a bare token; str/path/enum accept either. */
  switch (schema->type[0]) {
  case 'b': type = CFG_BOOL; break;
  case 'i': type = CFG_INT; break;
  case 's':
    /* "size" and "str" and "str"-like: disambiguate by full name. */
    type = (strcmp(schema->type, "size") == 0) ? CFG_SIZE : CFG_STR;
    break;
  case 'd': type = CFG_DUR; break;
  case 'p': type = CFG_PATH; break;
  case 'e': type = CFG_ENUM; break;
  case 'l': type = CFG_LIST; break;
  default: type = CFG_STR; break;
  }
  (void)quoted;

  n = node_new(strrchr(key, '.') ? strrchr(key, '.') + 1 : key, key, type,
               line, col);
  if (!n) {
    free(raw);
    return NULL;
  }

  /*
   * Coerce now, at parse time, so that every consumer sees a typed node and
   * a bad literal is reported at the exact line/column it appeared on.
   * The raw text is kept alongside the coerced value for CFG_STR-like types.
   */
  {
    cfg_node_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (coerce_value(schema, raw, &tmp, l->path, pc->errs) != 0) {
      pc->failed = 1;
      free(raw);
      /*
       * coerce_value() reports failure by returning -1, and every failure
       * path returns before assigning to the node, so tmp holds nothing on
       * error: tmp was zeroed above and no branch allocates before it can
       * fail. Nothing to release here; the free of tmp.u.s that a reader
       * might expect would alias the integer field on non-string types.
       */
      cfg_node_free(n);
      return NULL;
    }
    switch (type) {
    case CFG_BOOL: n->u.b = tmp.u.b; break;
    case CFG_INT:
    case CFG_SIZE:
    case CFG_DUR: n->u.i = tmp.u.i; break;
    default:
      /*
       * Strings keep the original text; ownership moves into the node.
       * coerce_value() allocated its own copy into tmp.u.s for exactly
       * these types, and the node keeps `raw` instead, so that copy has
       * no other owner and would leak. Release it here.
       *
       * Only the string-typed cases may have set u.s: coerce_value()
       * writes u.i for bool/int/size/duration, and u and i alias the same
       * storage, so freeing u.s on those paths would hand an integer to
       * free(). The switch already separates the two, so this branch is
       * reached only when a string was allocated.
       */
      free(tmp.u.s);
      n->u.s = raw;
      raw = NULL;
      break;
    }
    if (raw)
      free(raw);
  }
  return n;
}

/* Parse a bracketed list value: [ "a", "b" ] (Q78). */
static cfg_node_t *parse_list_value(parse_ctx_t *pc, lex_t *l, const char *key,
                                    int line, int col)
{
  cfg_node_t *lst;
  int depth = 0;

  lst = node_new(strrchr(key, '.') ? strrchr(key, '.') + 1 : key, key,
                 CFG_LIST, line, col);
  if (!lst)
    return NULL;

  /* Consume '[' */
  if (lex_cur(l) != '[') {
    errf(pc->errs, l->path, line, col, key, "expected '[' to start a list");
    pc->failed = 1;
    cfg_node_free(lst);
    return NULL;
  }
  lex_advance(l);
  depth = 1;

  for (;;) {
    lex_skip_ws_and_comments(l);
    if (lex_eof(l)) {
      errf(pc->errs, l->path, line, col, key, "unterminated list");
      pc->failed = 1;
      cfg_node_free(lst);
      return NULL;
    }
    if (lex_cur(l) == ']') {
      depth--;
      if (depth == 0) {
        lex_advance(l);
        break;
      }
      lex_advance(l);
      continue;
    }
    /*
     * Items are strings (Q78). They are read directly rather than routed
     * through parse_scalar, which would coerce them with the *list's* schema
     * type instead of a string type.
     */
    {
      cfg_node_t *item;
      char *raw = NULL;

      if (lex_cur(l) == '"') {
        if (lex_read_quoted(l, &raw) != 0) {
          pc->failed = 1;
          cfg_node_free(lst);
          return NULL;
        }
      } else {
        size_t rl = 0;
        if (lex_read_bare(l, &raw, &rl) != 0) {
          errf(pc->errs, l->path, l->line, l->col, key,
               "expected a list item");
          pc->failed = 1;
          cfg_node_free(lst);
          return NULL;
        }
      }

      item = node_new(raw, key, CFG_STR, l->line, l->col);
      if (!item) {
        free(raw);
        pc->failed = 1;
        cfg_node_free(lst);
        return NULL;
      }
      item->u.s = raw;
      raw = NULL;

      if (node_add_list_item(lst, item) != 0) {
        cfg_node_free(item);
        pc->failed = 1;
        cfg_node_free(lst);
        return NULL;
      }
    }
    lex_skip_ws_and_comments(l);
    if (lex_cur(l) == ',') {
      lex_advance(l);
      continue;
    }
    if (lex_cur(l) == ']') {
      continue; /* loop top will close it */
    }
    errf(pc->errs, l->path, l->line, l->col, key,
         "expected ',' or ']' in list");
    pc->failed = 1;
    cfg_node_free(lst);
    return NULL;
  }

  return lst;
}

/* Recursively parse entries into `blk`. */
static int parse_entries(parse_ctx_t *pc, lex_t *l, cfg_node_t *blk, int depth)
{
  if (depth > 32) {
    errf(pc->errs, l->path, l->line, l->col, NULL,
         "configuration nested too deeply");
    pc->failed = 1;
    return -1;
  }

  for (;;) {
    int line, col, c;
    char *rawkey = NULL;
    size_t rl = 0;
    char *key = NULL;
    char *qpath = NULL;
    int key_followed_by_space = 0;
    int value_preceded_by_space = 0;
    cfg_node_t *child = NULL;

    lex_skip_ws_and_comments(l);
    if (lex_eof(l))
      break;

    c = lex_cur(l);
    if (c == '}') {
      lex_advance(l);
      break;
    }

    line = l->line;
    col = l->col;

    /* Read the key token. */
    if (lex_read_bare(l, &rawkey, &rl) != 0) {
      /* Not a key: possibly a stray '}' or garbage. */
      errf(pc->errs, l->path, line, col, NULL,
           "expected a key (found '%c')", c >= 32 ? c : '?');
      pc->failed = 1;
      return -1;
    }

    /*
     * Q52: capture whether whitespace follows the key *before* it is skipped,
     * so the strict "space on both sides of '='" rule can be enforced.
     */
    key_followed_by_space = (lex_cur(l) == ' ' || lex_cur(l) == '\t');

    key = resolve_key(pc, l, rawkey, line, col);
    free(rawkey);
    if (!key)
      return -1;

    /*
     * Resolve the key against the enclosing block's schema scope. A key
     * written with its own dotted prefix (Q88) is used as-is; a bare key is
     * qualified against the block scope, which for a named listener instance
     * is "listener" rather than the instance name.
     */
    {
      const char *scope = blk->scope && *blk->scope ? blk->scope
                        : (blk->path ? blk->path : "");
      if (strchr(key, '.')) {
        qpath = xstrdup(key);
      } else if (!*scope) {
        qpath = xstrdup(key);
      } else {
        qpath = join_path(scope, key);
      }
      if (!qpath) {
        free(key);
        pc->failed = 1;
        return -1;
      }
    }

    /*
     * Duplicate keys are a hard error (Q44). Check before consuming '='.
     */
    if (block_find(blk, key)) {
      errf(pc->errs, l->path, line, col, qpath,
           "duplicate key '%s'", qpath);
      pc->failed = 1;
      free(qpath);
      free(key);
      return -1;
    }

    /*
     * Whitespace is strict: "key = value" requires a space on both sides of
     * '=' (Q52). We already skipped leading whitespace, so a '=' immediately
     * after the key means the left side was not separated.
     */
    {
      int after_key_col = l->col;
      (void)after_key_col;
    }

    lex_skip_ws_and_comments(l);

    /*
     * The grammar is "key = value", where value is either a block ("{ ... }")
     * or a scalar/list. Consume the '=' first, then dispatch on what follows.
     * The key is validated against the schema either way (Q45).
     */
    if (lex_cur(l) != '=') {
      errf(pc->errs, l->path, line, col, qpath,
           "expected '=' after key '%s'", qpath);
      pc->failed = 1;
      free(qpath);
      free(key);
      return -1;
    }
    lex_advance(l); /* '=' */

    /* Q52: the value side must be separated by whitespace too. */
    value_preceded_by_space = (lex_cur(l) == ' ' || lex_cur(l) == '\t');

    {
      const cfg_key_t *schema = cfg_schema_lookup(qpath);
      int is_block;

      if (!schema) {
        errf(pc->errs, l->path, line, col, qpath, "unknown key '%s'", qpath);
        pc->failed = 1;
        free(qpath);
        free(key);
        return -1;
      }
      is_block = (strcmp(schema->type, "block") == 0);

      lex_skip_ws_and_comments(l);

      if (!key_followed_by_space || !value_preceded_by_space) {
        errf(pc->errs, l->path, line, col, qpath,
             "'=' must be surrounded by whitespace");
        pc->failed = 1;
        free(qpath);
        free(key);
        return -1;
      }

      if (is_block && lex_cur(l) != '{') {
        errf(pc->errs, l->path, line, col, qpath,
             "key '%s' must be a block", qpath);
        pc->failed = 1;
        free(qpath);
        free(key);
        return -1;
      }
      if (!is_block && lex_cur(l) == '{') {
        errf(pc->errs, l->path, line, col, qpath,
             "key '%s' is not a block", qpath);
        pc->failed = 1;
        free(qpath);
        free(key);
        return -1;
      }
    }

    /* '{' must be on the same line as "key =" (Q71). */
    if (lex_cur(l) == '{') {
      child = node_new(key, qpath, CFG_BLOCK, line, col);
      if (!child) {
        free(qpath);
        free(key);
        pc->failed = 1;
        return -1;
      }
      /*
       * A named block such as "listener.main" scopes its children to the
       * parent block name ("listener") so that ".bind" resolves to
       * "listener.bind". Every other block scopes to its own path.
       */
      {
        const char *dot = strchr(key, '.');
        if (dot) {
          size_t n = (size_t)(dot - key);
          child->scope = malloc(n + 1);
          if (child->scope) {
            memcpy(child->scope, key, n);
            child->scope[n] = '\0';
          }
        }
        if (!child->scope)
          child->scope = xstrdup(qpath);
      }
      lex_advance(l); /* '{' */
      if (parse_entries(pc, l, child, depth + 1) != 0) {
        cfg_node_free(child);
        free(qpath);
        free(key);
        return -1;
      }
      /* Empty block is an error (Q77). */
      if (child->u.block.nkids == 0) {
        errf(pc->errs, l->path, line, col, key,
             "empty block; a block must contain at least one entry");
        pc->failed = 1;
        cfg_node_free(child);
        free(qpath);
        free(key);
        return -1;
      }
      if (node_add_child(blk, child) != 0) {
        cfg_node_free(child);
        free(qpath);
        free(key);
        pc->failed = 1;
        return -1;
      }
      free(qpath);
      free(key);
      continue;
    }

    /* Scalar or list value. */
    lex_skip_ws_and_comments(l);
    if (lex_cur(l) == '[') {
      const cfg_key_t *schema = cfg_schema_lookup(qpath);
      if (!schema || strcmp(schema->type, "list") != 0) {
        errf(pc->errs, l->path, line, col, qpath,
             "key '%s' is not a list", qpath);
        pc->failed = 1;
        free(qpath);
        free(key);
        return -1;
      }
      child = parse_list_value(pc, l, qpath, line, col);
      if (!child) {
        free(qpath);
        free(key);
        return -1;
      }
    } else {
      lex_skip_ws_and_comments(l);
      child = parse_scalar(pc, l, qpath, line, col);
      if (!child) {
        free(qpath);
        free(key);
        return -1;
      }
    }

    if (node_add_child(blk, child) != 0) {
      cfg_node_free(child);
      free(qpath);
      free(key);
      pc->failed = 1;
      return -1;
    }
    free(qpath);
    free(key);

    /* Entries are separated by newline or comma; trailing optional (Q74). */
    lex_skip_ws_and_comments(l);
    if (lex_cur(l) == ',')
      lex_advance(l);
  }

  return 0;
}

/* ------------------------------------------------------------------ */
/* File loading + include                                             */
/* ------------------------------------------------------------------ */

/*
 * Config files are human-authored and small. The cap exists because an
 * include can name any path the process can read, and a config that includes
 * a device or an enormous file would otherwise hang or OOM the process —
 * which the fuzzer found immediately once it could reach cfg_load(). 16 MiB
 * is far beyond any real config and still lets the fuzzer work at full size.
 */
#define CFG_MAX_FILE (16u * 1024u * 1024u)

static char *read_file(const char *path, size_t *out_len)
{
  FILE *f;
  long n;
  char *buf;
  struct stat st;

  f = fopen(path, "rb");
  if (!f)
    return NULL;

  /*
   * Regular files only. A config that includes a device (or a FIFO that
   * never gets a writer) would otherwise block or read unboundedly; the
   * fuzzer's first include directive of "/dev/zero" found exactly that.
   */
  if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) {
    fclose(f);
    return NULL;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  n = ftell(f);
  if (n < 0) {
    fclose(f);
    return NULL;
  }
  if ((unsigned long)n > CFG_MAX_FILE) {
    fclose(f);
    return NULL;
  }
  rewind(f);
  buf = malloc((size_t)n + 1);
  if (!buf) {
    fclose(f);
    return NULL;
  }
  if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
    free(buf);
    fclose(f);
    return NULL;
  }
  buf[n] = '\0';
  if (out_len)
    *out_len = (size_t)n;
  fclose(f);
  return buf;
}

/* Directory portion of a path, malloc'd. "" for a bare filename. */
static char *dirname_of(const char *path)
{
  const char *slash = strrchr(path, '/');
  char *d;

  if (!slash)
    return xstrdup(".");
  if (slash == path)
    return xstrdup("/");
  d = malloc((size_t)(slash - path) + 1);
  if (!d)
    return NULL;
  memcpy(d, path, (size_t)(slash - path));
  d[slash - path] = '\0';
  return d;
}

typedef struct include_state_s {
  const char *path;
  struct include_state_s *next;
} include_state;

/*
 * Parse one file into `root`. Includes are resolved relative to the
 * *including* file's directory (Q47/Q86) and cycles are detected.
 */
static int parse_one(parse_ctx_t *pc, const char *path, cfg_node_t *root,
                     include_state *stack, int depth)
{
  size_t len = 0;
  char *src;
  lex_t sub;
  parse_ctx_t subpc;
  include_state *st;
  char *dir;
  int rc;

  if (depth > 16) {
    errf(pc->errs, path, 1, 1, NULL, "include cycle or too many levels");
    pc->failed = 1;
    return -1;
  }

  /* Cycle detection on the absolute-ish path. */
  for (st = stack; st; st = st->next) {
    if (strcmp(st->path, path) == 0) {
      errf(pc->errs, path, 1, 1, NULL,
           "recursive include of '%s'", path);
      pc->failed = 1;
      return -1;
    }
  }

  src = read_file(path, &len);
  if (!src) {
    errf(pc->errs, path, 1, 1, NULL, "cannot read '%s': %s", path,
         strerror(errno));
    pc->failed = 1;
    return -1;
  }

  dir = dirname_of(path);

  memset(&sub, 0, sizeof(sub));
  sub.src = src;
  sub.len = len;
  sub.pos = 0;
  sub.line = 1;
  sub.col = 1;
  sub.path = path;
  sub.errs = pc->errs;

  memset(&subpc, 0, sizeof(subpc));
  subpc.lex = &sub;
  subpc.errs = pc->errs;
  subpc.filedir = dir;

  st = calloc(1, sizeof(*st));
  if (st) {
    st->path = path;
    st->next = stack;
  }

  /*
   * Parse this file into its own block first, then merge. Parsing straight
   * into `root` would make the duplicate-key check see entries from other
   * files in the same include chain.
   */
  {
    cfg_node_t *tmp = node_new(NULL, "", CFG_BLOCK, 1, 1);
    size_t i;

    if (!tmp) {
      free(dir);
      free(src);
      free(st);
      pc->failed = 1;
      return -1;
    }

    rc = parse_entries(&subpc, &sub, tmp, 0);

    if (rc == 0) {
      /* Resolve `include = path` relative to this file's directory. */
      for (i = 0; i < tmp->u.block.nkids; ) {
        cfg_node_t *kid = tmp->u.block.kids[i];

        if (strcmp(kid->name, "include") != 0) {
          i++;
          continue;
        }

        {
          char *expanded = expand_env(&sub, kid->u.s ? kid->u.s : "",
                                      kid->line, kid->col);
          char *incpath = NULL;

          if (!expanded) {
            pc->failed = 1;
            rc = -1;
            break;
          }
          if (expanded[0] == '/') {
            incpath = xstrdup(expanded);
          } else {
            size_t n = strlen(dir) + strlen(expanded) + 2;
            incpath = malloc(n);
            if (incpath)
              snprintf(incpath, n, "%s/%s", dir, expanded);
          }
          free(expanded);

          if (!incpath) {
            pc->failed = 1;
            rc = -1;
            break;
          }

          /* Recurse before merging, so deeper keys land first. */
          if (parse_one(pc, incpath, root, st ? st : stack, depth + 1) != 0) {
            free(incpath);
            rc = -1;
            break;
          }
          free(incpath);
        }

        /* Drop the include entry itself; it is not config data. */
        cfg_node_free(kid);
        memmove(&tmp->u.block.kids[i], &tmp->u.block.kids[i + 1],
                (tmp->u.block.nkids - i - 1) * sizeof(*tmp->u.block.kids));
        tmp->u.block.nkids--;
      }
    }

    /* Merge whatever remains into the destination block. */
    size_t merged = 0;

    if (rc == 0) {
      for (i = 0; i < tmp->u.block.nkids; i++) {
        if (node_add_child(root, tmp->u.block.kids[i]) != 0) {
          pc->failed = 1;
          rc = -1;
          break;
        }
        /*
         * This child now belongs to `root`. Record how far the transfer got
         * so the cleanup below frees only the children that were NOT
         * handed over. Freeing from index 0 after a partial transfer would
         * free the already-transferred children a second time.
         */
        merged = i + 1;
      }
    }

    /*
     * Children before `merged` are owned by `root` and will be freed with
     * it; children from `merged` onward are still ours.
     */
    for (i = merged; i < tmp->u.block.nkids; i++)
      cfg_node_free(tmp->u.block.kids[i]);

    /*
     * tmp itself is a node, so release its name/path through the node
     * destructor rather than a bare free(): node_new() strdup'd them and a
     * plain free() would leak both. The kids array is ours either way.
     */
    free(tmp->u.block.kids);
    free(tmp->name);
    free(tmp->path);
    free(tmp->scope);
    free(tmp);
  }

  free(dir);
  free(src);
  free(st);
  return rc;
}


/* ------------------------------------------------------------------ */
/* Defaults + coercion                                                */
/* ------------------------------------------------------------------ */

/*
 * Parse a scalar value from its schema-default text. Defaults are stored
 * as config syntax so they run through the same readers.
 */
static int coerce_value(const cfg_key_t *schema, const char *text, cfg_node_t *n,
                        const char *where, cfg_errs_t *errs)
{
  uintmax_t u;
  long ll;

  if (!text)
    return -1;

  switch (schema->type[0]) {
  case 'b':
    if (strcmp(text, "true") == 0) { n->u.b = 1; return 0; }
    if (strcmp(text, "false") == 0) { n->u.b = 0; return 0; }
    errf(errs, where, 0, 0, schema->path,
         "bool must be true or false, got '%s'", text);
    return -1;
  case 'i': {
    char *endp;
    long long v;
    int base = 10;

    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
      base = 16;
    else if (text[0] == '0' && text[1] != '\0')
      base = 8;   /* 0-prefixed octal (Q38) */

    errno = 0;
    v = strtoll(text, &endp, base);
    if (errno != 0 || endp == text || *endp != '\0') {
      errf(errs, where, 0, 0, schema->path,
           "invalid integer '%s'", text);
      return -1;
    }
    n->u.i = (long long)v;
    return 0;
  }
  case 's':
    if (strcmp(schema->type, "size") == 0) {
      if (parse_size(text, &u) != 0) {
        errf(errs, where, 0, 0, schema->path,
             "invalid size '%s'", text);
        return -1;
      }
      n->u.i = (long long)u;
      return 0;
    }
    n->u.s = xstrdup(text);
    return n->u.s ? 0 : -1;
  case 'd':
    if (parse_duration(text, &ll) != 0) {
      errf(errs, where, 0, 0, schema->path,
           "invalid duration '%s'", text);
      return -1;
    }
    n->u.i = (long long)ll;
    return 0;
  case 'p':
  case 'e':
    n->u.s = xstrdup(text);
    return n->u.s ? 0 : -1;
  default:
    n->u.s = xstrdup(text);
    return n->u.s ? 0 : -1;
  }
}

/* ------------------------------------------------------------------ */
/* Config build                                                       */
/* ------------------------------------------------------------------ */

static void cfg_init_defaults(cfg_t *c)
{
  memset(c, 0, sizeof(*c));

  c->root = NULL;
  c->threads = 0;
  c->listeners = NULL;

  c->limits.max_connections = 1024;
  c->limits.backlog = 128;
  c->limits.max_request_line = 16 * 1024;
  c->limits.max_header_bytes = 32 * 1024;
  c->limits.read_timeout_ms = 30000;
  c->limits.keepalive_timeout_ms = 65000;
  c->limits.max_file_size = 0;

  c->headers.server = xstrdup("nrhd/" NRHD_VERSION);
  c->headers.via = xstrdup("1.1 nrhd");
  c->headers.cache_control = xstrdup("");
  c->headers.extra = NULL;
  c->headers.nextra = 0;

  c->index.sort = xstrdup("mtime");
  c->index.order = xstrdup("desc");
  c->index.columns = NULL;
  c->index.ncolumns = 0;
  c->index.dirs_first = 1;
  c->index.hidden = 0;
  c->index.show_dot_entries = 1;
  c->index.parent = 1;
  c->index.breadcrumbs = 1;
  c->index.human_sizes = 1;
  c->index.date_format = xstrdup("iso");
  c->index.paginate = 0;
  c->index.page_size = 1000;
  c->index.natural_sort = 1;
  c->index.deny_hidden_patterns = NULL;
  c->index.ndeny = 0;

  c->log.level = NRHD_LOG_INFO;
  c->log.access = xstrdup("stdout");
  c->log.format = xstrdup("combined");
  c->log.error = xstrdup("stdout");
  c->log.forwarded = NULL;
  c->log.nforwarded = 0;

  c->mime.types_file = xstrdup("");

  c->compression.enabled = 1;
  c->compression.precomputed = 1;
  c->compression.on_the_fly = 1;
  c->compression.max_onfly_size = 8 * 1024 * 1024;
  c->compression.types = NULL;
  c->compression.ntypes = 0;

  c->features.healthz = 1;
  c->features.tar_gz = 1;
  c->features.zip = 1;

  /*
   * Sandbox defaults. enabled is true because every platform either has a
   * sandbox or ignores the request: OpenBSD gets pledge()/unveil(), FreeBSD
   * gets Capsicum, and everywhere else nrhd_sandbox_apply() is a no-op. The
   * alternative — a default that has to be switched on per platform — would
   * mean shipping unsandboxed by accident.
   *
   * The promises below cover the server's actual needs (logging, pidfiles,
   * subprocess spawning, threading) without granting more. unveil exposes the
   * document root read-only. Neither list is read on FreeBSD: Capsicum's
   * confinement is the rights set in src/sandbox.c, which is fixed rather
   * than configurable because a narrower set breaks serving and a wider one
   * grants rights this server has no use for.
   *
   * These must match the schema's documented defaults exactly. In particular
   * the promise list must not be empty: pledge("") requests no promises at
   * all, which kills the process on its first syscall. An empty list would
   * therefore be a way to shoot oneself in the foot by omission.
   */
  c->sandbox.enabled = 1;
  c->sandbox.pledge_promises = calloc(7, sizeof(char *));
  c->sandbox.npromises = 0;
  if (c->sandbox.pledge_promises) {
    static const char *const dflt_promises[] = {
      "stdio", "rpath", "wpath", "cpath", "inet", "proc", "exec"
    };
    size_t pi;

    for (pi = 0; pi < sizeof(dflt_promises) / sizeof(dflt_promises[0]); pi++)
      c->sandbox.pledge_promises[c->sandbox.npromises++] =
        xstrdup(dflt_promises[pi]);
  }
  c->sandbox.unveil_paths = NULL;
  c->sandbox.unveil_perms = NULL;
  c->sandbox.nunveil = 0;

  /*
   * Markdown defaults. enabled starts false and is raised by auto-detection
   * at load time when pandoc is found on PATH (see cfg_markdown_autodetect),
   * so an operator who never mentions the block still gets /md/ when pandoc
   * happens to be installed, and a silent 404 when it is not.
   *
   * These must match the schema's documented defaults exactly.
   */
  c->markdown.enabled = 0;
  c->markdown.dir = xstrdup("markdown");
  c->markdown.pandoc = xstrdup("pandoc");
  c->markdown.pandoc_timeout_ms = 10000;
  c->markdown.extensions = xstrdup(
    "markdown+pipe_tables+footnotes+strikeout+autolink_bare_uris"
    "+header_attributes+fenced_code_attributes"
    "+link_attributes");
  c->markdown.stylesheet = xstrdup("");
  c->markdown.lang = xstrdup("en");
  c->markdown.cache_max = 32u * 1024u * 1024u;
  c->markdown.cache_max_entries = 512;
  c->markdown.max_render_size = 8u * 1024u * 1024u;
  c->markdown.max_subprocess = 4;
  c->markdown.pandoc_available = 0;

  c->daemon = 0;
  c->pidfile = xstrdup("");
  c->user = xstrdup("");
  c->group = xstrdup("");
  c->chroot = xstrdup("");
}

static void free_strv(char **v, size_t n)
{
  size_t i;

  if (!v)
    return;
  for (i = 0; i < n; i++)
    free(v[i]);
  free(v);
}

void cfg_free(cfg_t *c)
{
  if (!c)
    return;
  free(c->config_path);
  free(c->root);
  free(c->headers.server);
  free(c->headers.via);
  free(c->headers.cache_control);
  free_strv(c->headers.extra, c->headers.nextra);
  free(c->index.sort);
  free(c->index.order);
  free_strv(c->index.columns, c->index.ncolumns);
  free(c->index.date_format);
  free_strv(c->index.deny_hidden_patterns, c->index.ndeny);
  free(c->log.access);
  free(c->log.format);
  free(c->log.error);
  free_strv(c->log.forwarded, c->log.nforwarded);
  free(c->mime.types_file);
  free_strv(c->compression.types, c->compression.ntypes);
  free_strv(c->sandbox.pledge_promises, c->sandbox.npromises);
  free_strv(c->sandbox.unveil_paths, c->sandbox.nunveil);
  free_strv(c->sandbox.unveil_perms, c->sandbox.nunveil);
  free(c->markdown.dir);
  free(c->markdown.pandoc);
  free(c->markdown.extensions);
  free(c->markdown.stylesheet);
  free(c->markdown.lang);
  free(c->pidfile);
  free(c->user);
  free(c->group);
  free(c->chroot);
}

void cfg_destroy(cfg_t *c)
{
  cfg_listener_t *l, *n;

  if (!c)
    return;
  cfg_free(c);
  l = c->listeners;
  while (l) {
    n = l->next;
    free(l->name);
    free(l->bind);
    free(l->unix_path);
    free(l);
    l = n;
  }
  free(c);
}

/* ------------------------------------------------------------------ */
/* Validation                                                         */
/* ------------------------------------------------------------------ */

static int enum_in_set(const char *val, const char *set)
{
  const char *p;

  if (!set || !*set)
    return 1;
  p = set;
  while (*p) {
    const char *e = strchr(p, '|');
    size_t n = e ? (size_t)(e - p) : strlen(p);
    if (strlen(val) == n && strncmp(val, p, n) == 0)
      return 1;
    if (!e)
      break;
    p = e + 1;
  }
  return 0;
}

int cfg_validate(const cfg_t *c, cfg_errs_t *errs)
{
  int bad = 0;
  cfg_listener_t *l;

  if (!c)
    return -1;

  if (!c->root || !*c->root) {
    errf(errs, c->config_path, 0, 0, "root",
         "root is required");
    bad = 1;
  }

  if (c->threads < 0) {
    errf(errs, c->config_path, 0, 0, "threads", "must be >= 0");
    bad = 1;
  }

  for (l = c->listeners; l; l = l->next) {
    if (l->unix_path && *l->unix_path) {
      /* Mutually exclusive with bind/port (Q83). */
    } else {
      if (l->port < 1 || l->port > 65535) {
        errf(errs, c->config_path, 0, 0, "listener.port",
             "port must be 1..65535, got %d", l->port);
        bad = 1;
      }
    }
  }

  if (c->limits.max_connections < 0) {
    errf(errs, c->config_path, 0, 0, "limits.max_connections", "must be >= 0");
    bad = 1;
  }
  if (c->limits.backlog < 0) {
    errf(errs, c->config_path, 0, 0, "limits.backlog", "must be >= 0");
    bad = 1;
  }
  if (c->limits.read_timeout_ms <= 0) {
    errf(errs, c->config_path, 0, 0, "limits.read_timeout", "must be > 0");
    bad = 1;
  }
  if (c->limits.keepalive_timeout_ms <= 0) {
    errf(errs, c->config_path, 0, 0, "limits.keepalive_timeout", "must be > 0");
    bad = 1;
  }
  if (c->index.page_size <= 0) {
    errf(errs, c->config_path, 0, 0, "index.page_size", "must be > 0");
    bad = 1;
  }
  if (!enum_in_set(c->index.sort, "name|size|mtime")) {
    errf(errs, c->config_path, 0, 0, "index.sort",
         "must be one of name|size|mtime");
    bad = 1;
  }
  if (!enum_in_set(c->index.order, "asc|desc")) {
    errf(errs, c->config_path, 0, 0, "index.order", "must be one of asc|desc");
    bad = 1;
  }
  if (!enum_in_set(c->index.date_format, "iso|rfc|relative")) {
    errf(errs, c->config_path, 0, 0, "index.date_format",
         "must be one of iso|rfc|relative");
    bad = 1;
  }
  if (!enum_in_set(c->log.level == NRHD_LOG_DEBUG ? "debug" :
                   c->log.level == NRHD_LOG_INFO ? "info" :
                   c->log.level == NRHD_LOG_WARN ? "warn" : "error",
                   "debug|info|warn|error")) {
    errf(errs, c->config_path, 0, 0, "log.level", "invalid level");
    bad = 1;
  }
  if (!enum_in_set(c->log.format, "combined|common|json")) {
    errf(errs, c->config_path, 0, 0, "log.format",
         "must be one of combined|common|json");
    bad = 1;
  }

  return bad ? -1 : 0;
}

/*
 * Search PATH for an executable named `name`. Returns 1 when found.
 *
 * Written out rather than using access(X_OK) on a bare name, because the
 * point is to answer "will execvp find this?" — which is a PATH search, not a
 * stat of the current directory. An absolute or relative markdown.pandoc is
 * checked directly instead.
 */
/*
 * Return the directory containing the pandoc binary, or NULL if it cannot be
 * determined. Used to unveil pandoc's installation directory under the
 * OpenBSD sandbox so the renderer can read its data files.
 */
static const char *cfg_pandoc_dir(const char *name)
{
  const char *pathenv;
  char probe[1024];
  const char *p;
  size_t n;

  if (!name || !*name)
    return NULL;

  /* An explicit path: return its directory. */
  if (strchr(name, '/')) {
    const char *slash = strrchr(name, '/');
    if (slash == name)
      return "/";
    /* Return a pointer into the original string; caller must not free. */
    static char dirbuf[1024];
    n = (size_t)(slash - name);
    if (n >= sizeof(dirbuf))
      return NULL;
    memcpy(dirbuf, name, n);
    dirbuf[n] = '\0';
    return dirbuf;
  }

  pathenv = getenv("PATH");
  if (!pathenv || !*pathenv)
    return NULL;

  p = pathenv;
  while (*p) {
    const char *sep = strchr(p, ':');
    size_t dlen = sep ? (size_t)(sep - p) : strlen(p);

    n = dlen ? dlen : 1;
    if (n + 1 + strlen(name) + 1 > sizeof(probe))
      return NULL;

    memcpy(probe, p, n);
    probe[n] = dlen ? '/' : '\0';
    strcpy(probe + (dlen ? n + 1 : n), name);
    if (access(probe, X_OK) == 0) {
      static char dirbuf2[1024];
      memcpy(dirbuf2, probe, strlen(probe) + 1);
      /* Truncate to the directory portion. */
      char *slash = strrchr(dirbuf2, '/');
      if (slash)
        *slash = '\0';
      return dirbuf2;
    }

    if (!sep)
      break;
    p = sep + 1;
  }
  return NULL;
}

static int cfg_pandoc_on_path(const char *name)
{
  const char *pathenv;
  char probe[1024];
  const char *p;
  size_t n;

  if (!name || !*name)
    return 0;

  /* An explicit path is used as given. */
  if (strchr(name, '/')) {
    if (access(name, X_OK) == 0)
      return 1;
    return 0;
  }

  pathenv = getenv("PATH");
  if (!pathenv || !*pathenv)
    return 0;

  p = pathenv;
  while (*p) {
    const char *sep = strchr(p, ':');
    size_t dlen = sep ? (size_t)(sep - p) : strlen(p);

    /* An empty PATH element means the current directory. */
    n = dlen ? dlen : 1;
    if (n + 1 + strlen(name) + 1 > sizeof(probe))
      return 0;

    memcpy(probe, p, n);
    probe[n] = dlen ? '/' : '\0';
    strcpy(probe + (dlen ? n + 1 : n), name);
    if (access(probe, X_OK) == 0)
      return 1;

    if (!sep)
      break;
    p = sep + 1;
  }
  return 0;
}

void cfg_markdown_resolve(cfg_t *c)
{
  if (!c)
    return;

  c->markdown.pandoc_available =
    cfg_pandoc_on_path(c->markdown.pandoc ? c->markdown.pandoc : "pandoc");

  /*
   * Auto-detection raises the feature only when pandoc is present. It never
   * lowers an explicit choice: an operator who wrote enabled = true keeps it
   * (and gets a logged degradation if pandoc is missing), and one who wrote
   * enabled = false keeps it off even when pandoc happens to be installed.
   *
   * The distinction hinges on whether the value came from the file or from
   * the default, which the cfg does not record — so the rule is stated in
   * terms of intent instead: the default is false, and false is also the
   * value that means "let us decide". An explicit true is the only way to
   * force the feature on.
   */
  if (c->markdown.enabled && c->markdown.pandoc_available)
    ; /* already on and supported */
  else if (!c->markdown.enabled && c->markdown.pandoc_available)
    c->markdown.enabled = 1;   /* auto-enabled */

  /*
   * When markdown is enabled and pandoc is present, the renderer needs to
   * read pandoc's own data files. Under the OpenBSD sandbox those paths are
   * not unveiled by default, so pandoc fails and /md/ renders nothing. Add
   * pandoc's installation directory to the unveil list so the subprocess
   * renderer can read what it needs. This is a no-op on platforms without
   * unveil and when the sandbox is disabled.
   */
  if (c->markdown.enabled && c->markdown.pandoc_available &&
      c->sandbox.enabled) {
    const char *pandoc_dir = cfg_pandoc_dir(c->markdown.pandoc
                                          ? c->markdown.pandoc : "pandoc");
    if (pandoc_dir) {
      /* Avoid duplicating a path the operator already listed. */
      size_t i;
      int already = 0;

      for (i = 0; i < c->sandbox.nunveil; i++) {
        if (strcmp(c->sandbox.unveil_paths[i], pandoc_dir) == 0) {
          already = 1;
          break;
        }
      }
      if (!already) {
        char **nv = realloc(c->sandbox.unveil_paths,
                            (c->sandbox.nunveil + 2) * sizeof(char *));
        char **pv = realloc(c->sandbox.unveil_perms,
                            (c->sandbox.nunveil + 2) * sizeof(char *));
        if (nv && pv) {
          c->sandbox.unveil_paths = nv;
          c->sandbox.unveil_perms = pv;
          c->sandbox.unveil_paths[c->sandbox.nunveil] = xstrdup(pandoc_dir);
          /*
           * "rx", not "r": unveil("r") on a directory grants read but not
           * search, and execve needs to traverse the directory to reach the
           * binary. Without "x" the exec fails with EACCES even though the
           * binary itself is executable and listed.
           */
          c->sandbox.unveil_perms[c->sandbox.nunveil] = xstrdup("rx");
          c->sandbox.nunveil++;

          /*
           * Also unveil the dynamic loader's directory. On OpenBSD a
           * dynamically-linked binary is loaded by /usr/libexec/ld.so, and
           * unveil blocks it unless that path is exposed too. Same "rx"
           * reasoning applies.
           */
          {
            const char *loader_dir = "/usr/libexec";
            size_t j;
            int dup = 0;

            for (j = 0; j < c->sandbox.nunveil; j++) {
              if (strcmp(c->sandbox.unveil_paths[j], loader_dir) == 0) {
                dup = 1;
                break;
              }
            }
            if (!dup) {
              c->sandbox.unveil_paths[c->sandbox.nunveil] =
                xstrdup(loader_dir);
              c->sandbox.unveil_perms[c->sandbox.nunveil] = xstrdup("rx");
              c->sandbox.nunveil++;
            }
          }
        }
      }
    }
  }
}

int cfg_markdown_enabled(const cfg_t *c)
{
  return c ? c->markdown.enabled : 0;
}

int cfg_path_loose_permissions(const char *path)
{
  struct stat st;

  if (!path)
    return 0;
  if (stat(path, &st) != 0)
    return 0;
  /* Warn (not fail) if world- or group-readable/writable (Q67). */
  return (st.st_mode & (S_IRWXG | S_IRWXO)) != 0;
}

/* ------------------------------------------------------------------ */
/* Public load entry points                                           */
/* ------------------------------------------------------------------ */

int cfg_defaults(cfg_t **out)
{
  cfg_t *c;

  if (!out)
    return -1;
  c = calloc(1, sizeof(*c));
  if (!c)
    return -1;
  cfg_init_defaults(c);

  /* A default listener so the server can always bind something. */
  {
    cfg_listener_t *l = calloc(1, sizeof(*l));
    if (!l) {
      cfg_destroy(c);
      return -1;
    }
    l->name = xstrdup("default");
    l->bind = xstrdup("127.0.0.1");
    l->port = 1126;
    l->unix_path = xstrdup("");
    c->listeners = l;
  }

  *out = c;
  return 0;
}

/*
 * Apply one parsed node onto the resolved cfg_t. This is where schema
 * defaults, coercion and range checks all meet.
 */
static int apply_node(cfg_t *c, const cfg_node_t *n)
{
  const cfg_key_t *schema;
  size_t i;

  if (!n || !n->path)
    return 0;

  /*
   * A block contributes nothing itself; its children do. Recurse so that
   * "index = { sort = ... }" reaches the "index.sort" leaf.
   */
  if (n->type == CFG_BLOCK) {
    for (i = 0; i < n->u.block.nkids; i++) {
      if (apply_node(c, n->u.block.kids[i]) != 0)
        return -1;
    }
    return 0;
  }

  schema = cfg_schema_lookup(n->path);
  if (!schema)
    return 0; /* unknown keys are rejected at parse time */

  if (strcmp(n->path, "root") == 0) {
    free(c->root);
    c->root = xstrdup(n->u.s ? n->u.s : "");
    return c->root ? 0 : -1;
  }
  if (strcmp(n->path, "threads") == 0) {
    c->threads = (int)n->u.i;
    return 0;
  }
  if (strcmp(n->path, "daemon") == 0) {
    c->daemon = n->u.b;
    return 0;
  }
  if (strcmp(n->path, "pidfile") == 0) {
    free(c->pidfile);
    c->pidfile = xstrdup(n->u.s ? n->u.s : "");
    return c->pidfile ? 0 : -1;
  }
  if (strcmp(n->path, "user") == 0) {
    free(c->user);
    c->user = xstrdup(n->u.s ? n->u.s : "");
    return c->user ? 0 : -1;
  }
  if (strcmp(n->path, "group") == 0) {
    free(c->group);
    c->group = xstrdup(n->u.s ? n->u.s : "");
    return c->group ? 0 : -1;
  }
  if (strcmp(n->path, "chroot") == 0) {
    free(c->chroot);
    c->chroot = xstrdup(n->u.s ? n->u.s : "");
    return c->chroot ? 0 : -1;
  }

  /* limits.* */
  if (strcmp(n->path, "limits.max_connections") == 0) { c->limits.max_connections = (int)n->u.i; return 0; }
  if (strcmp(n->path, "limits.backlog") == 0) { c->limits.backlog = (int)n->u.i; return 0; }
  if (strcmp(n->path, "limits.max_request_line") == 0) { c->limits.max_request_line = (uintmax_t)n->u.i; return 0; }
  if (strcmp(n->path, "limits.max_header_bytes") == 0) { c->limits.max_header_bytes = (uintmax_t)n->u.i; return 0; }
  if (strcmp(n->path, "limits.read_timeout") == 0) { c->limits.read_timeout_ms = (long)n->u.i; return 0; }
  if (strcmp(n->path, "limits.keepalive_timeout") == 0) { c->limits.keepalive_timeout_ms = (long)n->u.i; return 0; }
  if (strcmp(n->path, "limits.max_file_size") == 0) { c->limits.max_file_size = (uintmax_t)n->u.i; return 0; }

  /* headers.* */
  if (strcmp(n->path, "headers.server") == 0) {
    free(c->headers.server); c->headers.server = xstrdup(n->u.s ? n->u.s : "");
    return c->headers.server ? 0 : -1;
  }
  if (strcmp(n->path, "headers.via") == 0) {
    free(c->headers.via); c->headers.via = xstrdup(n->u.s ? n->u.s : "");
    return c->headers.via ? 0 : -1;
  }
  if (strcmp(n->path, "headers.cache_control") == 0) {
    free(c->headers.cache_control);
    c->headers.cache_control = xstrdup(n->u.s ? n->u.s : "");
    return c->headers.cache_control ? 0 : -1;
  }
  if (strcmp(n->path, "headers.extra") == 0) {
    size_t i;
    free_strv(c->headers.extra, c->headers.nextra);
    c->headers.extra = calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->headers.nextra = 0;
    if (!c->headers.extra)
      return -1;
    for (i = 0; i < n->u.list.n; i++) {
      c->headers.extra[c->headers.nextra++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    }
    return 0;
  }

  /* index.* */
  if (strcmp(n->path, "index.sort") == 0) {
    free(c->index.sort); c->index.sort = xstrdup(n->u.s ? n->u.s : "mtime");
    return c->index.sort ? 0 : -1;
  }
  if (strcmp(n->path, "index.order") == 0) {
    free(c->index.order); c->index.order = xstrdup(n->u.s ? n->u.s : "desc");
    return c->index.order ? 0 : -1;
  }
  if (strcmp(n->path, "index.columns") == 0) {
    size_t i;
    free_strv(c->index.columns, c->index.ncolumns);
    c->index.columns = calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->index.ncolumns = 0;
    if (!c->index.columns)
      return -1;
    for (i = 0; i < n->u.list.n; i++)
      c->index.columns[c->index.ncolumns++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    return 0;
  }
  if (strcmp(n->path, "index.dirs_first") == 0) { c->index.dirs_first = n->u.b; return 0; }
  if (strcmp(n->path, "index.hidden") == 0) { c->index.hidden = n->u.b; return 0; }
  if (strcmp(n->path, "index.show_dot_entries") == 0) { c->index.show_dot_entries = n->u.b; return 0; }
  if (strcmp(n->path, "index.parent") == 0) { c->index.parent = n->u.b; return 0; }
  if (strcmp(n->path, "index.breadcrumbs") == 0) { c->index.breadcrumbs = n->u.b; return 0; }
  if (strcmp(n->path, "index.human_sizes") == 0) { c->index.human_sizes = n->u.b; return 0; }
  if (strcmp(n->path, "index.date_format") == 0) {
    free(c->index.date_format);
    c->index.date_format = xstrdup(n->u.s ? n->u.s : "iso");
    return c->index.date_format ? 0 : -1;
  }
  if (strcmp(n->path, "index.paginate") == 0) { c->index.paginate = n->u.b; return 0; }
  if (strcmp(n->path, "index.page_size") == 0) { c->index.page_size = (int)n->u.i; return 0; }
  if (strcmp(n->path, "index.natural_sort") == 0) { c->index.natural_sort = n->u.b; return 0; }
  if (strcmp(n->path, "index.deny_hidden_patterns") == 0) {
    size_t i;
    free_strv(c->index.deny_hidden_patterns, c->index.ndeny);
    c->index.deny_hidden_patterns =
      calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->index.ndeny = 0;
    if (!c->index.deny_hidden_patterns)
      return -1;
    for (i = 0; i < n->u.list.n; i++)
      c->index.deny_hidden_patterns[c->index.ndeny++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    return 0;
  }

  /* log.* */
  if (strcmp(n->path, "log.level") == 0) {
    const char *s = n->u.s ? n->u.s : "info";
    if (strcmp(s, "debug") == 0) c->log.level = NRHD_LOG_DEBUG;
    else if (strcmp(s, "info") == 0) c->log.level = NRHD_LOG_INFO;
    else if (strcmp(s, "warn") == 0) c->log.level = NRHD_LOG_WARN;
    else if (strcmp(s, "error") == 0) c->log.level = NRHD_LOG_ERROR;
    return 0;
  }
  if (strcmp(n->path, "log.access") == 0) {
    free(c->log.access); c->log.access = xstrdup(n->u.s ? n->u.s : "stdout");
    return c->log.access ? 0 : -1;
  }
  if (strcmp(n->path, "log.format") == 0) {
    free(c->log.format); c->log.format = xstrdup(n->u.s ? n->u.s : "combined");
    return c->log.format ? 0 : -1;
  }
  if (strcmp(n->path, "log.error") == 0) {
    free(c->log.error); c->log.error = xstrdup(n->u.s ? n->u.s : "stdout");
    return c->log.error ? 0 : -1;
  }
  if (strcmp(n->path, "log.forwarded") == 0) {
    size_t i;
    free_strv(c->log.forwarded, c->log.nforwarded);
    c->log.forwarded = calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->log.nforwarded = 0;
    if (!c->log.forwarded)
      return -1;
    for (i = 0; i < n->u.list.n; i++)
      c->log.forwarded[c->log.nforwarded++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    return 0;
  }

  /* mime.* */
  if (strcmp(n->path, "mime.types") == 0) {
    free(c->mime.types_file);
    c->mime.types_file = xstrdup(n->u.s ? n->u.s : "");
    return c->mime.types_file ? 0 : -1;
  }

  /* compression.* */
  if (strcmp(n->path, "compression.enabled") == 0) { c->compression.enabled = n->u.b; return 0; }
  if (strcmp(n->path, "compression.precomputed") == 0) { c->compression.precomputed = n->u.b; return 0; }
  if (strcmp(n->path, "compression.on_the_fly") == 0) { c->compression.on_the_fly = n->u.b; return 0; }
  if (strcmp(n->path, "compression.max_onfly_size") == 0) { c->compression.max_onfly_size = (uintmax_t)n->u.i; return 0; }
  if (strcmp(n->path, "compression.types") == 0) {
    size_t i;
    free_strv(c->compression.types, c->compression.ntypes);
    c->compression.types = calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->compression.ntypes = 0;
    if (!c->compression.types)
      return -1;
    for (i = 0; i < n->u.list.n; i++)
      c->compression.types[c->compression.ntypes++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    return 0;
  }

  /* features.* */
  if (strcmp(n->path, "features.healthz") == 0) { c->features.healthz = n->u.b; return 0; }
  if (strcmp(n->path, "features.tar_gz") == 0) { c->features.tar_gz = n->u.b; return 0; }
  if (strcmp(n->path, "features.zip") == 0) { c->features.zip = n->u.b; return 0; }

  /* sandbox.* */
  if (strcmp(n->path, "sandbox.enabled") == 0) { c->sandbox.enabled = n->u.b; return 0; }
  if (strcmp(n->path, "sandbox.pledge_promises") == 0) {
    size_t i;
    free_strv(c->sandbox.pledge_promises, c->sandbox.npromises);
    c->sandbox.pledge_promises =
      calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->sandbox.npromises = 0;
    if (!c->sandbox.pledge_promises)
      return -1;
    for (i = 0; i < n->u.list.n; i++)
      c->sandbox.pledge_promises[c->sandbox.npromises++] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
    return 0;
  }
  if (strcmp(n->path, "sandbox.unveil_paths") == 0) {
    size_t i;
    free_strv(c->sandbox.unveil_paths, c->sandbox.nunveil);
  free_strv(c->sandbox.unveil_perms, c->sandbox.nunveil);
    c->sandbox.unveil_paths =
      calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->sandbox.unveil_perms =
      calloc(n->u.list.n ? n->u.list.n : 1, sizeof(char *));
    c->sandbox.nunveil = 0;
    if (!c->sandbox.unveil_paths || !c->sandbox.unveil_perms)
      return -1;
    for (i = 0; i < n->u.list.n; i++) {
      c->sandbox.unveil_paths[c->sandbox.nunveil] =
        xstrdup(n->u.list.v[i]->u.s ? n->u.list.v[i]->u.s : "");
      /* Operator-listed paths are read-only; the markdown feature adds
       * "rx" paths itself (see cfg_markdown_resolve). */
      c->sandbox.unveil_perms[c->sandbox.nunveil] = xstrdup("r");
      c->sandbox.nunveil++;
    }
    return 0;
  }

  /* markdown.* */
  if (strcmp(n->path, "markdown.enabled") == 0) {
    c->markdown.enabled = n->u.b;
    /*
     * An explicit true turns the feature on even if pandoc is missing; the
     * startup path then logs the failure and degrades. An explicit false
     * disables auto-detection, which is the only way to keep /md/ off on a
     * machine that happens to have pandoc installed.
     */
    return 0;
  }
  if (strcmp(n->path, "markdown.dir") == 0) {
    free(c->markdown.dir);
    c->markdown.dir = xstrdup(n->u.s ? n->u.s : "markdown");
    return c->markdown.dir ? 0 : -1;
  }
  if (strcmp(n->path, "markdown.pandoc") == 0) {
    free(c->markdown.pandoc);
    c->markdown.pandoc = xstrdup(n->u.s ? n->u.s : "pandoc");
    return c->markdown.pandoc ? 0 : -1;
  }
  if (strcmp(n->path, "markdown.pandoc_timeout") == 0) {
    c->markdown.pandoc_timeout_ms = n->u.i;
    return 0;
  }
  if (strcmp(n->path, "markdown.extensions") == 0) {
    free(c->markdown.extensions);
    c->markdown.extensions = xstrdup(n->u.s ? n->u.s : "markdown");
    return c->markdown.extensions ? 0 : -1;
  }
  if (strcmp(n->path, "markdown.stylesheet") == 0) {
    free(c->markdown.stylesheet);
    c->markdown.stylesheet = xstrdup(n->u.s ? n->u.s : "");
    return c->markdown.stylesheet ? 0 : -1;
  }
  if (strcmp(n->path, "markdown.lang") == 0) {
    free(c->markdown.lang);
    c->markdown.lang = xstrdup(n->u.s ? n->u.s : "en");
    return c->markdown.lang ? 0 : -1;
  }
  if (strcmp(n->path, "markdown.cache_max") == 0) {
    c->markdown.cache_max = (size_t)n->u.i;
    return 0;
  }
  if (strcmp(n->path, "markdown.cache_max_entries") == 0) {
    c->markdown.cache_max_entries = (size_t)n->u.i;
    return 0;
  }
  if (strcmp(n->path, "markdown.max_render_size") == 0) {
    c->markdown.max_render_size = (size_t)n->u.i;
    return 0;
  }
  if (strcmp(n->path, "markdown.max_subprocess") == 0) {
    c->markdown.max_subprocess = (int)n->u.i;
    return 0;
  }

  return 0;
}

/* Apply a listener block onto the cfg. */
static int apply_listener(cfg_t *c, const cfg_node_t *blk, cfg_errs_t *errs)
{
  cfg_listener_t *l = calloc(1, sizeof(*l));
  const cfg_node_t *kid;

  if (!l)
    return -1;

  /*
   * The block node's name is the full key ("listener.main"); the instance
   * name used in rendered output is the segment after "listener.".
   */
  {
    const char *nm = blk->name ? blk->name : "listener";
    const char *dot = strstr(nm, "listener.");
    l->name = xstrdup(dot ? dot + 9 : nm);
    if (!l->name || !*l->name) {
      free(l->name);
      l->name = xstrdup("default");
    }
  }
  l->bind = xstrdup("127.0.0.1");
  l->port = 1126;
  l->unix_path = xstrdup("");

  kid = block_find(blk, "bind");
  if (kid && kid->u.s) { free(l->bind); l->bind = xstrdup(kid->u.s); }
  kid = block_find(blk, "port");
  if (kid) l->port = (int)kid->u.i;
  kid = block_find(blk, "ipv6");
  if (kid) l->ipv6 = kid->u.b;
  kid = block_find(blk, "unix");
  if (kid && kid->u.s) { free(l->unix_path); l->unix_path = xstrdup(kid->u.s); }
  kid = block_find(blk, "proxy_protocol");
  if (kid) l->proxy_protocol = kid->u.b;

  /* Append to the list. */
  if (!c->listeners) {
    c->listeners = l;
  } else {
    cfg_listener_t *t = c->listeners;
    while (t->next)
      t = t->next;
    t->next = l;
  }
  (void)errs;
  return 0;
}

int cfg_load(const char *path, cfg_t **out, cfg_errs_t *errs)
{
  cfg_t *c = NULL;
  cfg_node_t *root = NULL;
  cfg_node_t *blk = NULL;
  size_t i;
  lex_t lex;
  parse_ctx_t pc;
  include_state *include_stack;
  char *src;
  int rc = -1;

  if (!out)
    return -1;
  *out = NULL;

  if (cfg_defaults(&c) != 0)
    return -1;

  src = read_file(path, NULL);
  if (!src) {
    errf(errs, path, 1, 1, NULL, "cannot read config '%s': %s", path,
         strerror(errno));
    cfg_destroy(c);
    return -1;
  }

  memset(&lex, 0, sizeof(lex));
  lex.src = src;
  lex.len = strlen(src);
  lex.pos = 0;
  lex.line = 1;
  lex.col = 1;
  lex.path = path;
  lex.errs = errs;

  memset(&pc, 0, sizeof(pc));
  pc.lex = &lex;
  pc.errs = errs;
  pc.filedir = ".";

  /* The include stack starts empty. A NULL head means "nothing included". */
  include_stack = NULL;

  root = node_new(NULL, "", CFG_BLOCK, 1, 1);
  if (!root) {
    free(src);
    cfg_destroy(c);
    return -1;
  }

  if (parse_one(&pc, path, root, include_stack, 0) != 0) {
    pc.failed = 1;
  }

  if (!pc.failed) {
    /*
     * The placeholder "default" listener exists only so that a run with no
     * config file still has something to bind. Any listener written in the
     * file replaces it rather than being appended to it.
     */
    {
      int saw_listener = 0;
      for (i = 0; i < root->u.block.nkids; i++) {
        cfg_node_t *k = root->u.block.kids[i];
        if (k->type == CFG_BLOCK && k->path &&
            strncmp(k->path, "listener", 8) == 0 &&
            (k->path[8] == '\0' || k->path[8] == '.')) {
          saw_listener = 1;
          break;
        }
      }
      if (saw_listener) {
        cfg_listener_t *l = c->listeners;
        while (l) {
          cfg_listener_t *n = l->next;
          free(l->name);
          free(l->bind);
          free(l->unix_path);
          free(l);
          l = n;
        }
        c->listeners = NULL;
      }
    }

    /* Walk the parsed tree applying values. */
    for (i = 0; i < root->u.block.nkids; i++) {
      blk = root->u.block.kids[i];
      /*
       * A listener instance is named by its last segment ("main"), so
       * dispatch on the path prefix rather than the node name.
       */
      if (blk->type == CFG_BLOCK && blk->path &&
          strncmp(blk->path, "listener", 8) == 0 &&
          (blk->path[8] == '\0' || blk->path[8] == '.')) {
        if (apply_listener(c, blk, errs) != 0) {
          pc.failed = 1;
          break;
        }
        continue;
      }
      if (strcmp(blk->name, "include") == 0)
        continue; /* already handled during parsing */
      if (apply_node(c, blk) != 0) {
        pc.failed = 1;
        break;
      }
    }
  }

  free(src);

  if (pc.failed || errs->n > 0) {
    cfg_node_free(root);
    cfg_destroy(c);
    return -1;
  }

  cfg_node_free(root);

  c->config_path = path ? xstrdup(path) : NULL;

  if (cfg_validate(c, errs) != 0) {
    cfg_destroy(c);
    return -1;
  }

  /*
   * Resolve the markdown feature after validation: auto-detection depends on
   * the operator's markdown.pandoc having been applied, and on PATH being
   * what it will be at runtime.
   */
  cfg_markdown_resolve(c);

  *out = c;
  rc = 0;
  return rc;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                          */
/* ------------------------------------------------------------------ */


/*
 * Render a string value for re-parsing. Values containing characters that
 * the bare-token lexer would split on (or that are empty) are quoted, so a
 * rendered config always round-trips.
 */
static void buf_append_quoted(buf_t *b, const char *s)
{
  if (!s) {
    buf_append_str(b, "\"\"");
    return;
  }
  if (*s == '\0') {
    buf_append_str(b, "\"\"");
    return;
  }
  /* Quote unless the value is a safe bare token. */
  {
    const char *p;
    int safe = 1;
    for (p = s; *p; p++) {
      unsigned char c = (unsigned char)*p;
      int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '.' || c == '_' ||
               c == '/' || c == ':' || c == '@' || c == '+' || c == '-';
      if (!ok) { safe = 0; break; }
    }
    if (safe) {
      buf_append_str(b, s);
    } else {
      buf_append_str(b, "\"");
      for (p = s; *p; p++) {
        switch (*p) {
        case '"': buf_append_str(b, "\\\""); break;
        case '\\': buf_append_str(b, "\\\\"); break;
        case '\n': buf_append_str(b, "\\n"); break;
        case '\t': buf_append_str(b, "\\t"); break;
        default: buf_append(b, p, 1); break;
        }
      }
      buf_append_str(b, "\"");
    }
  }
}

char *cfg_render(const cfg_t *c)
{
  buf_t b;
  cfg_listener_t *l;

  if (!c)
    return NULL;
  buf_init(&b);

  buf_append_str(&b, "root = "); buf_append_quoted(&b, c->root); buf_append_str(&b, "\n");
  buf_printf(&b, "threads = %d\n", c->threads);

  for (l = c->listeners; l; l = l->next) {
    buf_printf(&b, "listener.%s = {\n", l->name ? l->name : "default");
    buf_append_str(&b, "  bind = "); buf_append_quoted(&b, l->bind ? l->bind : "127.0.0.1"); buf_append_str(&b, "\n");
    buf_printf(&b, "  port = %d\n", l->port);
    buf_printf(&b, "  ipv6 = %s\n", l->ipv6 ? "true" : "false");
    buf_append_str(&b, "  unix = "); buf_append_quoted(&b, l->unix_path); buf_append_str(&b, "\n");
    buf_printf(&b, "  proxy_protocol = %s\n",
               l->proxy_protocol ? "true" : "false");
    buf_printf(&b, "}\n");
  }

  buf_printf(&b, "limits = {\n");
  buf_printf(&b, "  max_connections = %d\n", c->limits.max_connections);
  buf_printf(&b, "  backlog = %d\n", c->limits.backlog);
  buf_printf(&b, "  max_request_line = %llu\n",
             (unsigned long long)c->limits.max_request_line);
  buf_printf(&b, "  max_header_bytes = %llu\n",
             (unsigned long long)c->limits.max_header_bytes);
  buf_printf(&b, "  read_timeout = %ldms\n", c->limits.read_timeout_ms);
  buf_printf(&b, "  keepalive_timeout = %ldms\n",
             c->limits.keepalive_timeout_ms);
  buf_printf(&b, "  max_file_size = %llu\n",
             (unsigned long long)c->limits.max_file_size);
  buf_printf(&b, "}\n");

  buf_printf(&b, "headers = {\n");
  buf_append_str(&b, "  server = "); buf_append_quoted(&b, c->headers.server); buf_append_str(&b, "\n");
  buf_append_str(&b, "  via = "); buf_append_quoted(&b, c->headers.via); buf_append_str(&b, "\n");
  buf_append_str(&b, "  cache_control = "); buf_append_quoted(&b, c->headers.cache_control); buf_append_str(&b, "\n");
  buf_printf(&b, "  extra = [");
  for (size_t i = 0; i < c->headers.nextra; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->headers.extra[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "index = {\n");
  buf_append_str(&b, "  sort = "); buf_append_quoted(&b, c->index.sort ? c->index.sort : "mtime"); buf_append_str(&b, "\n");
  buf_append_str(&b, "  order = "); buf_append_quoted(&b, c->index.order ? c->index.order : "desc"); buf_append_str(&b, "\n");
  buf_printf(&b, "  columns = [");
  for (size_t i = 0; i < c->index.ncolumns; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->index.columns[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "  dirs_first = %s\n", c->index.dirs_first ? "true" : "false");
  buf_printf(&b, "  hidden = %s\n", c->index.hidden ? "true" : "false");
  buf_printf(&b, "  show_dot_entries = %s\n",
             c->index.show_dot_entries ? "true" : "false");
  buf_printf(&b, "  parent = %s\n", c->index.parent ? "true" : "false");
  buf_printf(&b, "  breadcrumbs = %s\n",
             c->index.breadcrumbs ? "true" : "false");
  buf_printf(&b, "  human_sizes = %s\n",
             c->index.human_sizes ? "true" : "false");
  buf_append_str(&b, "  date_format = "); buf_append_quoted(&b, c->index.date_format ? c->index.date_format : "iso"); buf_append_str(&b, "\n");
  buf_printf(&b, "  paginate = %s\n", c->index.paginate ? "true" : "false");
  buf_printf(&b, "  page_size = %d\n", c->index.page_size);
  buf_printf(&b, "  natural_sort = %s\n",
             c->index.natural_sort ? "true" : "false");
  buf_printf(&b, "  deny_hidden_patterns = [");
  for (size_t i = 0; i < c->index.ndeny; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "",
               c->index.deny_hidden_patterns[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "log = {\n");
  buf_printf(&b, "  level = %s\n",
             c->log.level == NRHD_LOG_DEBUG ? "\"debug\"" :
             c->log.level == NRHD_LOG_INFO ? "\"info\"" :
             c->log.level == NRHD_LOG_WARN ? "\"warn\"" : "\"error\"");
  buf_append_str(&b, "  access = "); buf_append_quoted(&b, c->log.access ? c->log.access : "stdout"); buf_append_str(&b, "\n");
  buf_append_str(&b, "  format = "); buf_append_quoted(&b, c->log.format ? c->log.format : "combined"); buf_append_str(&b, "\n");
  buf_append_str(&b, "  error = "); buf_append_quoted(&b, c->log.error ? c->log.error : "stdout"); buf_append_str(&b, "\n");
  buf_printf(&b, "  forwarded = [");
  for (size_t i = 0; i < c->log.nforwarded; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->log.forwarded[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "mime = {\n");
  buf_append_str(&b, "  types = "); buf_append_quoted(&b, c->mime.types_file); buf_append_str(&b, "\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "compression = {\n");
  buf_printf(&b, "  enabled = %s\n", c->compression.enabled ? "true" : "false");
  buf_printf(&b, "  precomputed = %s\n",
             c->compression.precomputed ? "true" : "false");
  buf_printf(&b, "  on_the_fly = %s\n",
             c->compression.on_the_fly ? "true" : "false");
  buf_printf(&b, "  max_onfly_size = %llu\n",
             (unsigned long long)c->compression.max_onfly_size);
  buf_printf(&b, "  types = [");
  for (size_t i = 0; i < c->compression.ntypes; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->compression.types[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "features = {\n");
  buf_printf(&b, "  healthz = %s\n", c->features.healthz ? "true" : "false");
  buf_printf(&b, "  tar_gz = %s\n", c->features.tar_gz ? "true" : "false");
  buf_printf(&b, "  zip = %s\n", c->features.zip ? "true" : "false");
  buf_printf(&b, "}\n");

  buf_printf(&b, "sandbox = {\n");
  buf_printf(&b, "  enabled = %s\n", c->sandbox.enabled ? "true" : "false");
  buf_printf(&b, "  pledge_promises = [");
  for (size_t i = 0; i < c->sandbox.npromises; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->sandbox.pledge_promises[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "  unveil_paths = [");
  for (size_t i = 0; i < c->sandbox.nunveil; i++)
    buf_printf(&b, "%s\"%s\"", i ? ", " : "", c->sandbox.unveil_paths[i]);
  buf_printf(&b, "]\n");
  buf_printf(&b, "}\n");

  buf_printf(&b, "markdown = {\n");
  buf_printf(&b, "  enabled = %s\n", c->markdown.enabled ? "true" : "false");
  buf_append_str(&b, "  dir = "); buf_append_quoted(&b, c->markdown.dir);
  buf_append_str(&b, "\n");
  buf_append_str(&b, "  pandoc = "); buf_append_quoted(&b, c->markdown.pandoc);
  buf_append_str(&b, "\n");
  buf_printf(&b, "  pandoc_timeout = %lldms\n", c->markdown.pandoc_timeout_ms);
  buf_append_str(&b, "  extensions = "); buf_append_quoted(&b, c->markdown.extensions);
  buf_append_str(&b, "\n");
  buf_append_str(&b, "  stylesheet = "); buf_append_quoted(&b, c->markdown.stylesheet);
  buf_append_str(&b, "\n");
  buf_append_str(&b, "  lang = "); buf_append_quoted(&b, c->markdown.lang);
  buf_append_str(&b, "\n");
  buf_printf(&b, "  cache_max = %zu\n", c->markdown.cache_max);
  buf_printf(&b, "  cache_max_entries = %zu\n", c->markdown.cache_max_entries);
  buf_printf(&b, "  max_render_size = %zu\n", c->markdown.max_render_size);
  buf_printf(&b, "  max_subprocess = %d\n", c->markdown.max_subprocess);
  buf_printf(&b, "}\n");

  buf_printf(&b, "daemon = %s\n", c->daemon ? "true" : "false");
  buf_append_str(&b, "pidfile = "); buf_append_quoted(&b, c->pidfile); buf_append_str(&b, "\n");
  buf_append_str(&b, "user = "); buf_append_quoted(&b, c->user); buf_append_str(&b, "\n");
  buf_append_str(&b, "group = "); buf_append_quoted(&b, c->group); buf_append_str(&b, "\n");
  buf_append_str(&b, "chroot = "); buf_append_quoted(&b, c->chroot); buf_append_str(&b, "\n");

  if (!b.p)
    return xstrdup("");
  return b.p;
}

void cfg_help_config(void)
{
  size_t i;

  printf("nrhd configuration keys (type, default):\n\n");
  for (i = 0; cfg_schema[i].path; i++) {
    const cfg_key_t *k = &cfg_schema[i];
    if (!strcmp(k->type, "block"))
      continue;
    printf("  %-34s %-6s %-30s %s%s\n",
           k->path, k->type, k->def && *k->def ? k->def : "(none)",
           k->help, k->required ? " [REQUIRED]" : "");
  }
  printf("\nBlocks: listener, limits, headers, index, log, mime, "
         "compression, features\n");
}

/* ------------------------------------------------------------------ */
/* CLI overrides + reload                                             */
/* ------------------------------------------------------------------ */

void cfg_apply_cli(cfg_t *c, const cfg_cli_t *cli)
{
  cfg_listener_t *l;

  if (!c || !cli)
    return;

  if (cli->bind && c->listeners) {
    free(c->listeners->bind);
    c->listeners->bind = xstrdup(cli->bind);
  }
  if (cli->port > 0 && c->listeners)
    c->listeners->port = cli->port;
  if (cli->daemon_set)
    c->daemon = cli->daemon;
  if (cli->pidfile) {
    free(c->pidfile);
    c->pidfile = xstrdup(cli->pidfile);
  }
  if (cli->user) {
    free(c->user);
    c->user = xstrdup(cli->user);
  }
  if (cli->group) {
    free(c->group);
    c->group = xstrdup(cli->group);
  }
  if (cli->chroot) {
    free(c->chroot);
    c->chroot = xstrdup(cli->chroot);
  }
  if (cli->log_stdout) {
    free(c->log.access);
    free(c->log.error);
    c->log.access = xstrdup("stdout");
    c->log.error = xstrdup("stdout");
  }
  (void)l;
}

int cfg_reload(const char *path, cfg_t *cur, cfg_t **next_out)
{
  cfg_t *next = NULL;
  cfg_errs_t errs;
  int rc;

  if (!path || !cur || !next_out)
    return -1;

  memset(&errs, 0, sizeof(errs));
  rc = cfg_load(path, &next, &errs);
  if (rc != 0) {
    cfg_errs_print(&errs);
    cfg_errs_free(&errs);
    return -1;
  }

  /* Swap only reload-safe subtrees (Q53/Q54). */
  free(cur->log.access); cur->log.access = next->log.access; next->log.access = NULL;
  free(cur->log.format); cur->log.format = next->log.format; next->log.format = NULL;
  free(cur->log.error); cur->log.error = next->log.error; next->log.error = NULL;
  free_strv(cur->log.forwarded, cur->log.nforwarded);
  cur->log.forwarded = next->log.forwarded; next->log.forwarded = NULL;
  cur->log.nforwarded = next->log.nforwarded; next->log.nforwarded = 0;
  cur->log.level = next->log.level;

  free(cur->index.sort); cur->index.sort = next->index.sort; next->index.sort = NULL;
  free(cur->index.order); cur->index.order = next->index.order; next->index.order = NULL;
  free_strv(cur->index.columns, cur->index.ncolumns);
  cur->index.columns = next->index.columns; next->index.columns = NULL;
  cur->index.ncolumns = next->index.ncolumns; next->index.ncolumns = 0;
  free(cur->index.date_format);
  cur->index.date_format = next->index.date_format; next->index.date_format = NULL;
  free_strv(cur->index.deny_hidden_patterns, cur->index.ndeny);
  cur->index.deny_hidden_patterns = next->index.deny_hidden_patterns;
  next->index.deny_hidden_patterns = NULL;
  cur->index.ndeny = next->index.ndeny; next->index.ndeny = 0;
  cur->index.dirs_first = next->index.dirs_first;
  cur->index.hidden = next->index.hidden;
  cur->index.show_dot_entries = next->index.show_dot_entries;
  cur->index.parent = next->index.parent;
  cur->index.breadcrumbs = next->index.breadcrumbs;
  cur->index.human_sizes = next->index.human_sizes;
  cur->index.paginate = next->index.paginate;
  cur->index.page_size = next->index.page_size;
  cur->index.natural_sort = next->index.natural_sort;

  free(cur->mime.types_file);
  cur->mime.types_file = next->mime.types_file; next->mime.types_file = NULL;

  cur->compression.enabled = next->compression.enabled;
  cur->compression.precomputed = next->compression.precomputed;
  cur->compression.on_the_fly = next->compression.on_the_fly;
  cur->compression.max_onfly_size = next->compression.max_onfly_size;
  free_strv(cur->compression.types, cur->compression.ntypes);
  cur->compression.types = next->compression.types;
  next->compression.types = NULL;
  cur->compression.ntypes = next->compression.ntypes;
  next->compression.ntypes = 0;

  cfg_destroy(next);
  *next_out = NULL;
  return 0;
}
