/*
 * nrhd — include/nrhd/config.h
 * Step 2 config language + Step 2 schema + Step 3/14 resolved settings.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_CONFIG_H
#define NRHD_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* Error reporting                                                    */
/* ------------------------------------------------------------------ */

/* One collected problem. The plan requires collecting *all* problems
 * before reporting them together (Q49). */
typedef struct cfg_err {
  char *path;   /* config file the error came from */
  int   line;
  int   col;
  char *key;   /* dotted key path, may be NULL */
  char *msg;
  struct cfg_err *next;
} cfg_err_t;

/* Linked list of errors, NULL when clean. */
typedef struct {
  cfg_err_t *head;
  size_t     n;
} cfg_errs_t;

void cfg_errs_free(cfg_errs_t *errs);
/* Prints each as "path:line:col: key 'x': reason" followed by the source
 * line, to stderr. */
void cfg_errs_print(const cfg_errs_t *errs);

/* ------------------------------------------------------------------ */
/* Raw parsed tree                                                    */
/* ------------------------------------------------------------------ */

typedef enum {
  CFG_STR,
  CFG_INT,
  CFG_BOOL,
  CFG_SIZE,
  CFG_DUR,
  CFG_PATH,
  CFG_LIST,
  CFG_ENUM,
  CFG_BLOCK
} cfg_type_t;

typedef struct cfg_node {
  char      *name;   /* last key segment */
  char      *path;   /* dotted full path, e.g. "index.sort" */
  /*
   * For CFG_BLOCK nodes: the schema scope that child keys resolve against.
   * Usually equal to `path`, but a named listener instance ("listener.main")
   * scopes its children to "listener" so that ".bind" finds "listener.bind".
   */
  char      *scope;
  cfg_type_t type;
  union {
    char *s;                                   /* STR/PATH/ENUM: value text */
    long long i;                                /* INT */
    int   b;                                    /* BOOL */
    struct { struct cfg_node **v; size_t n; } list;
    struct { struct cfg_node **kids; size_t nkids; } block;
  } u;
  int line, col;
} cfg_node_t;

void cfg_node_free(cfg_node_t *n);

/* ------------------------------------------------------------------ */
/* Schema (Step 2). The single source of truth for keys, types and
 * defaults; --help-config and --dump-config are generated from it.
 * ------------------------------------------------------------------ */

typedef struct cfg_key {
  const char   *path;     /* dotted key, "" for blocks */
  const char   *type;      /* "path","int","bool","size","dur","str","list","enum","block" */
  const char   *def;       /* default as text, "" when none */
  const char   *enumset;   /* "|" separated members, or "" */
  const char   *help;       /* one-line description */
  int          required;
} cfg_key_t;

extern const cfg_key_t cfg_schema[];
extern const size_t    cfg_schema_len;

/* Find a schema entry by dotted path. NULL when unknown. */
const cfg_key_t *cfg_schema_lookup(const char *path);

/* ------------------------------------------------------------------ */
/* Resolved settings                                                   */
/* ------------------------------------------------------------------ */

typedef struct cfg_listener {
  char  *name;
  char  *bind;          /* NULL when unix is set */
  int    port;
  int    ipv6;
  char  *unix_path;     /* "" when not a unix listener */
  int    proxy_protocol;
  struct cfg_listener *next;
} cfg_listener_t;

typedef struct cfg_index {
  char  *sort;             /* name|size|mtime */
  char  *order;             /* asc|desc */
  char **columns;          /* NUL-terminated array */
  size_t ncolumns;
  int    dirs_first;
  int    hidden;
  int    show_dot_entries;
  int    parent;
  int    breadcrumbs;
  int    human_sizes;
  char  *date_format;      /* iso|rfc|relative */
  int    paginate;
  int    page_size;
  int    natural_sort;
  char **deny_hidden_patterns;
  size_t ndeny;
} cfg_index_t;

typedef struct cfg_limits {
  int      max_connections;
  int      backlog;
  uintmax_t max_request_line;
  uintmax_t max_header_bytes;
  long      read_timeout_ms;
  long      keepalive_timeout_ms;
  uintmax_t max_file_size;      /* 0 = unlimited */
} cfg_limits_t;

typedef struct cfg_headers {
  char  *server;         /* "off" to omit */
  char  *via;            /* "off" to omit */
  char  *cache_control;  /* "" = send none */
  char **extra;          /* "Name: value" items */
  size_t nextra;
} cfg_headers_t;

typedef struct cfg_log {
  int     level;          /* NRHD_LOG_DEBUG..NRHD_LOG_ERROR */
  char   *access;         /* path | syslog | stdout */
  char   *format;         /* combined|common|json */
  char   *error;
  char  **forwarded;
  size_t nforwarded;
} cfg_log_t;

typedef struct cfg_mime {
  char *types_file;       /* "" = builtin table only */
} cfg_mime_t;

typedef struct cfg_compression {
  int      enabled;
  int      precomputed;
  int      on_the_fly;
  uintmax_t max_onfly_size;
  char   **types;
  size_t   ntypes;
} cfg_compression_t;

typedef struct cfg_features {
  int healthz;
  int tar_gz;
  int zip;
} cfg_features_t;

/*
 * The platform sandbox. Enabled by default on the platforms that have one —
 * OpenBSD's pledge()/unveil() and FreeBSD's Capsicum — and a no-op elsewhere.
 *
 * pledge() and cap_enter() are both irreversible and called once at startup;
 * SIGHUP reload does not re-apply either.
 *
 * pledge_promises and unveil_paths are OpenBSD keys and are inert on
 * FreeBSD. Capsicum's confinement is a fixed set of rights per descriptor
 * rather than a list an operator tunes: a narrower set breaks serving, a
 * wider one grants rights this server has no use for, so there is nothing
 * here for it to read. See SECURITY.md for the rights and why they are
 * fixed rather than configurable.
 */
typedef struct cfg_sandbox {
  int    enabled;           /* 0 = no sandbox */
  char **pledge_promises;   /* OpenBSD: e.g. "stdio", "rpath", "inet" */
  size_t npromises;
  char **unveil_paths;      /* OpenBSD: paths to unveil */
  char **unveil_perms;      /* per-path permissions, "r" or "rx"; NULL = "r" */
  size_t nunveil;
} cfg_sandbox_t;

/*
 * /md/ markdown rendering. Files under markdown.dir are mirrored at /md/ with
 * the .md suffix stripped and the body rendered to HTML by pandoc.
 *
 * enabled is auto-detected: it defaults to true only when pandoc is found on
 * PATH at startup, so a tree without pandoc keeps serving and simply 404s on
 * /md/. An explicit value in the config file always wins.
 */
typedef struct cfg_markdown {
  int      enabled;
  char    *dir;               /* directory under root, e.g. "markdown" */
  char    *pandoc;            /* pandoc binary, resolved on PATH at spawn */
  long long pandoc_timeout_ms;
  char    *extensions;        /* pandoc -f argument, e.g. "markdown+pipe_tables" */
  char    *stylesheet;        /* "" = built-in, "none" = off, else a path */
  char    *lang;              /* html lang attribute */

  size_t   cache_max;         /* bytes of rendered HTML retained */
  size_t   cache_max_entries;
  size_t   max_render_size;   /* rendered output over this is a 413 */
  int      max_subprocess;   /* concurrent fallback renders */

  /* Set at load time by auto-detection; not a config key itself. */
  int      pandoc_available;
} cfg_markdown_t;

typedef struct cfg {
  char *config_path;         /* file actually loaded, or NULL */

  char *root;
  int   threads;            /* 0 = auto */

  cfg_listener_t *listeners;   /* always at least one */

  cfg_limits_t      limits;
  cfg_headers_t     headers;
  cfg_index_t       index;
  cfg_log_t        log;
  cfg_mime_t       mime;
  cfg_compression_t compression;
  cfg_features_t   features;
  cfg_sandbox_t    sandbox;
  cfg_markdown_t   markdown;

  int   daemon;
  char *pidfile;
  char *user;
  char *group;
  char *chroot;
} cfg_t;

void cfg_free(cfg_t *c);

/* ------------------------------------------------------------------ */
/* Loading                                                            */
/* ------------------------------------------------------------------ */

/*
 * Parse + validate `path` into a freshly allocated cfg_t.
 * On success returns 0 and *out is owned by the caller. On any syntax or
 * semantic error returns non-zero, all problems are reported through
 * `errs`, and *out is left zeroed.
 */
int cfg_load(const char *path, cfg_t **out, cfg_errs_t *errs);

/* Load defaults (no file). Used when no config file is present (Q31). */
int cfg_defaults(cfg_t **out);

/* Free a cfg_t returned above. */
void cfg_destroy(cfg_t *c);

/*
 * Validate the resolved cfg_t in isolation (range checks: port 1..65535,
 * threads >= 0, timeouts > 0, sizes >= 0, enums in set). Used by --check
 * and by SIGHUP reload. Returns 0 on success.
 */
int cfg_validate(const cfg_t *c, cfg_errs_t *errs);

/*
 * Resolve whether the markdown feature is usable, and record the result in
 * cfg_t::markdown.
 *
 * markdown.enabled is the operator's intent; pandoc_available is the
 * machine's. Auto-detection raises enabled only when the operator left it at
 * the default and pandoc is actually found, so /md/ works out of the box on a
 * machine that has pandoc and 404s quietly on one that does not. An explicit
 * `markdown.enabled = true` is honoured even without pandoc — the startup
 * path then logs the failure and degrades to subprocess-only rather than
 * silently dropping a feature the operator asked for.
 *
 * Called after load and again on SIGHUP reload, since pandoc may have been
 * installed in the interim. Returns 0 always; the outcome is in the cfg.
 */
void cfg_markdown_resolve(cfg_t *c);

/* True when /md/ should be served at all. */
int cfg_markdown_enabled(const cfg_t *c);

/* True when the file has world- or group-accessible permission bits. */
int cfg_path_loose_permissions(const char *path);

/*
 * Render the resolved config back into the config syntax, with defaults
 * filled in (--dump-config, Q56). Caller frees with free().
 */
char *cfg_render(const cfg_t *c);

/* Print every key + type + default (--help-config, Q69). */
void cfg_help_config(void);

/*
 * SIGHUP reload support (Q53/Q54). Re-parses `path` into `next`. If valid,
 * swaps only reload-safe subtrees (log, index, mime, compression) and
 * keeps `cur` otherwise. *changed_lists_restart receives a malloc'd list
 * of restart-required changes, or NULL. Returns 0 when the reload was
 * applied or was a no-op, non-zero when the new config was rejected.
 */
int cfg_reload(const char *path, cfg_t *cur, cfg_t **next_out);

/* CLI overrides applied after the file, before validation (Q57). */
typedef struct cfg_cli {
  const char *config_path;  /* NULL = search */
  const char *bind;
  int         port;         /* <=0 = unset */
  int         daemon_set;
  int         daemon;
  const char *pidfile;
  const char *user;
  const char *group;
  const char *chroot;
  int         log_stdout;
} cfg_cli_t;

void cfg_apply_cli(cfg_t *c, const cfg_cli_t *cli);

#endif /* NRHD_CONFIG_H */
