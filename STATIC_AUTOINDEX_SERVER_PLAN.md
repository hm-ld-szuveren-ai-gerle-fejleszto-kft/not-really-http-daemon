# nrhd — static autoindex HTTP server (plan)

A greenfield **C99** static file HTTP server that **never serves `index.html`** and
autoindexes every directory, built to run **behind OpenBSD relayd** on loopback. Binary/config
name: **nrhd**.

## Context

The ask: a static HTTP server in C, vendoring allowed only with approval, whose core philosophy is
that it needs **no `index.html` at all** because it autoindexes. It runs behind a reverse proxy
(relayd), so it terminates plain HTTP, trusts `X-Forwarded-*` for **logging only**, and is driven
primarily by a config file with CLI overrides. Spec grounding is the RFC 9110/9111/9112 texts now
in this directory (`rfc9110.txt`, `rfc9111.txt`, `rfc9112.txt`), which obsolete the RFC 7230–7235
that were here earlier. End state: a single-process, thread-pool server on `127.0.0.1:1126` that
serves a document root, renders autoindex pages for every directory, honors ranges/conditionals/
compression per RFC 9110–9112, and is configured by a small HOCON-like file. Every decision below
is already made; the implementer writes code, not design.

Governing specs (files present in repo):
- **RFC 9110** HTTP Semantics (STD 97): §12 Content Negotiation, §13 Conditional Requests, §14 Range Requests.
- **RFC 9111** HTTP Caching (STD 98).
- **RFC 9112** HTTP/1.1 (STD 99): §2 Message, §3 Request Line, §6 Message Body, §7 Transfer Codings, §9 Connection Management.

## Approach

Build in this order. After each step the tree compiles (`make`) and existing tests still pass.
Steps 0–3 are independent of the network; 4+ wire together.

### Step 0 — Scaffold
Create the project tree and a build that produces a runnable stub.
```
nrhd/
  Makefile
  LICENSE                 # AGPL-3.0-or-later text
  docs.txt                # structured config/ops reference (grows in Step 16)
  include/nrhd/*.h        # public headers per module
  src/*.c                 # implementations
  tests/run.sh            # curl-driven integration tests (Step 15)
  tests/unit.c            # C harness (Step 15)
  examples/nrhd.conf      # annotated example config (Step 2)
```
- `Makefile`: `CC=cc`, `CFLAGS=-std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude`,
  `LDFLAGS=-lz` (zlib is the only dep; approved). Targets: `all`, `check` (builds + runs tests),
  `clean`. Compile each `src/*.c` → `build/*.o`, link `build/nrhd`.
- `include/nrhd/version.h`: `#define NRHD_VERSION "1.0.0"`.
- `src/main.c`: minimal `main` that handles `--version` (prints `nrhd 1.0.0`) and `--help`, else
  prints a TODO and exits 0. No networking yet.
Verify: `make && ./build/nrhd --version` prints `nrhd 1.0.0`.

### Step 1 — Utility layer (`src/util.c`, `include/nrhd/util.h`)
Pure helpers, no I/O. Exact symbols:
- `char *html_escape(const char *s)` — malloc'd; escapes `& < > " '` as entities (RFC: listing is
  HTML; filenames are untrusted, Q132/Q154).
- `char *url_decode(const char *in, size_t *out_len)` — full `%XX` decode to bytes; returns NULL on
  a malformed `%` (Q92). No `+`→space.
- `void remove_dot_segments(char *path)` — in-place RFC 9112 §5.3 / Q91 full normalization
  (resolve `.`, `..`, collapse `//`).
- `char *nfc_normalize(const char *s)` — UTF-8 NFC normalization for paths (Q146). Implement a
  small NFC table-driven normalizer, or shell to the platform; must be dependency-free. If a full
  NFC table is out of scope, pre-decide fallback: perform composition only for the common
  Latin-1/Latin supplement ranges and pass everything else through byte-identical (documented).
- `int natural_cmp(const void *a, const void *b)` — qsort comparator giving natural/version order
  (`file2 < file10`, Q164); case-insensitive fold on the digit/non-digit runs.
- `void fmt_size(uintmax_t n, char *buf, size_t sz)` — human-readable binary (`1.5 MiB`), Q130.
- `void fmt_http_date(time_t t, char *buf, size_t sz)` — **IMF-fixdate** `Sun, 06 Nov 1994 08:49:37 GMT`
  for wire `Date`/`Last-Modified` (RFC 9112 §6 requires IMF-fixdate; see Assumptions re: Q102).
- `void fmt_iso_date(time_t t, char *buf, size_t sz)` — ISO-8601 `1994-11-06T08:49:37Z` for listing
  display (Q131).
- `int parse_size(const char *s, uintmax_t *out)` — binary units `K/M/G/T` (case-insensitive), bare
  = bytes (Q39). `int parse_duration(const char *s, long *ms)` — `ms/s/m/h`, bare = seconds (Q40).
- Dynamic string buffer: `typedef struct { char *p; size_t len, cap; } buf_t;` with `buf_init`,
  `buf_append`, `buf_printf`, `buf_free`. Used by autoindex/response/archive generation.

### Step 2 — Config language (`src/config.c`, `include/nrhd/config.h`)
A hand-rolled parser for the HOCON-like grammar fixed in Round 2/2b. No external deps.

**Grammar (exact):**
- File is an implicit root (Q85): a sequence of entries. Entry = `key = value` | `key = { block }` |
  `include = path`.
- `key`: lowercase letters, digits, `_`, `.` (dotted namespacing, Q88). Uppercase → error.
- `{` must be on the same line as `key =` (Q71). Blocks may span lines; `}` on its own line;
  indentation ignored (Q72). Single-line blocks valid (Q73).
- Entries separated by newline **or** comma; trailing separator optional (Q74).
- Arbitrary nesting; a block may mix scalars and sub-blocks (Q75/Q76). Empty block `{ }` → error (Q77).
- Comments: `;` to end of line, allowed inline after a value (Q32/Q33).
- Whitespace strict: `key = value` requires a space on **both** sides of `=`; indentation allowed
  (Q52). Blank lines OK.
- Values:
  - string: bare token if it matches `[A-Za-z0-9._/:@+-]+` (no space/`;`), else double-quoted with
    C-escapes `\n \t \\ \"` (Q42/Q87). Quotes always permitted.
  - int: decimal, `0x` hex, `0`-prefixed octal (Q38).
  - bool: `true`/`false` only (Q37).
  - size: `parse_size` (Q39). duration: `parse_duration` (Q40).
  - list: bracketed `[ "a", "b" ]` (Q78); items are strings unless quoted otherwise noted.
  - path: a string validated as a filesystem path.
  - enum: one of a fixed set per key (validated).
- Env vars: `env.VAR` expanded **anywhere** (keys, block names, values, include paths) (Q79/Q81).
  No fallback; an unset `env.VAR` is a validation error (Q80).
- `include = path`: glob-expanded, resolved relative to the **including file's** directory,
  recursive includes detected (cycle → error) (Q47/Q86).
- Duplicate keys → hard error (Q44). Unknown keys → hard error (Q45).

**Data model:** a tree of nodes:
```c
typedef enum { CFG_STR, CFG_INT, CFG_BOOL, CFG_SIZE, CFG_DUR, CFG_PATH, CFG_LIST, CFG_ENUM, CFG_BLOCK } cfg_type_t;
typedef struct cfg_node {
  char *name;                 /* last key segment */
  char *path;                 /* dotted full path, e.g. "index.sort" */
  cfg_type_t type;
  union { char *s; long long i; int b; struct { struct cfg_node **v; size_t n; } list; struct cfg_node **kids; size_t nkids; } u;
  int line, col;              /* for rich errors */
} cfg_node_t;
```
Top level is a `CFG_BLOCK` of top-level entries.

**Loading & validation:**
- `int cfg_load(const char *path, cfg_node_t **out, cfg_err_t **errs)` — parse; on syntax/semantic
  error **collect all** (Q49), then report together and return non-zero. Rich error:
  `path:line:col: key 'x': reason` plus the offending source line (Q68).
- Built-in defaults applied per key when absent (Q48). `root` is required (Q58) — missing → error.
- Strict range checks (Q50): port 1–65535, threads ≥0 (0=auto), timeouts >0, sizes ≥0, enums in set.
- Config file permissions: warn (not fail) if world-readable/writable (Q67).
- `--check`/`-t`: load+validate, exit 0/1, never bind (Q55). `--dump-config`: print resolved config
  (defaults filled) and exit (Q56).

**Concrete schema** (keys, type, default). This is the full surface; unknown keys are errors, so the
parser must know exactly these:
```
root                       path    REQUIRED
threads                    int     0            ; 0 = auto: CPU count clamped 4..64 (Q60)
listener.<name>            block   (repeatable) ; Q82 named listeners
  .bind                    string  "127.0.0.1"
  .port                    int     1126
  .ipv6                    bool    false        ; opt-in (Q16)
  .unix                    path    ""           ; mutually exclusive with bind/port (Q83)
  .proxy_protocol          bool    false        ; parse relayd/HAProxy PROXY header (Q84)
limits                     block
  .max_connections         int     1024
  .backlog                 int     128
  .max_request_line        size    16K
  .max_header_bytes        size    32K
  .read_timeout            dur     30s
  .keepalive_timeout       dur     65s
  .max_file_size            size    0           ; 0 = unlimited (Q137)
headers                    block
  .server                   string  "nrhd/<version>"  ; "off" to omit (Q103)
  .via                      string  "1.1 nrhd"        ; "off" to omit (Q104)
  .cache_control            string  ""                ; "" = send none (Q101)
  .extra                    list    []                ; repeatable "Name: value" (Q65)
index                      block
  .sort                     enum    "mtime"     ; name|size|mtime (Q125)
  .order                    enum    "desc"      ; asc|desc
  .columns                  list    ["name","size","mtime"]  ; (Q124)
  .dirs_first               bool    true      (Q126)
  .hidden                   bool    false     ; hide dotfiles from listing (Q127)
  .show_dot_entries         bool    true      ; render "." and ".." (Q127/TB5)
  .parent                   bool    true      (Q128)
  .breadcrumbs              bool    true      (Q129)
  .human_sizes              bool    true      (Q130)
  .date_format              enum    "iso"     ; iso|rfc|relative (Q131)
  .paginate                 bool    false     (Q120)
  .page_size                int     1000
  .natural_sort             bool    true      (Q164)
  .deny_hidden_patterns     list    [".git",".env",".ht*","*.key","*.pem"]  ; TB3
log                        block
  .level                    enum    "info"    ; debug|info|warn|error
  .access                   string  "stdout"  ; path | syslog | stdout (Q140/TB4)
  .format                   enum    "combined"; combined|common|json (Q139)
  .error                    string  "stdout"
  .forwarded                list    ["X-Forwarded-For","X-Real-IP","X-Forwarded-Proto"]  ; Q141
mime                       block
  .types                    path    ""        ; optional override file (Q63)
compression                block
  .enabled                  bool    true
  .precomputed              bool    true      ; serve file.gz when present (Q66/Q116)
  .on_the_fly               bool    true      ; zlib gzip fallback (Q66/Q116)
  .max_onfly_size           size    8M        ; above this, serve uncompressed
  .types                    list    curated   ; Q117: text/*, application/json,
                                                 application/javascript, application/xml, image/svg+xml
features                   block
  .healthz                  bool    true      ; /healthz (Q167)
  .tar_gz                   bool    true      ; directory .tar.gz streaming (Q165)
  .zip                      bool    true      ; directory .zip streaming (Q166)
daemon                     bool    false
pidfile                    path    ""
user                       string  ""
group                       string  ""
chroot                     path    ""
```
Write `examples/nrhd.conf` mirroring this schema with comments.

**Reload (SIGHUP, Q53/Q54):** re-parse into a fresh tree; validate; if valid, atomically swap
reload-safe subtrees (`log`, `index`, `mime`, `compression`) and keep serving; if invalid, log the
collected errors and keep the old config. `root`, listener bind/port/threads require restart (log a
notice listing what changed).

### Step 3 — CLI (`src/main.c`)
Flags (override config; precedence CLI > file > defaults, Q57):
`--config/-c PATH`, `--bind ADDR`, `--port N`, `--daemon/-d`, `--pidfile PATH`, `--user NAME`,
`--group NAME`, `--chroot PATH`, `--check/-t`, `--dump-config`, `--help-config`, `--log-stdout`,
`--version/-V`, `--help/-h`.
- `--bind`/`--port` override the first listener's bind/port. `--log-stdout` forces `log.access`/
  `log.error` to stdout. Config search: explicit `--config` (error if missing, Q31) else
  `$HOME/.nrhd.conf` (use defaults if absent, Q31).
- `--help-config` prints every key + type + default (generated from the schema table in Step 2).

### Step 4 — Logging (`src/log.c`, `include/nrhd/log.h`)
- `log_init(cfg)`, `log_access(...)` / `log_error(...)`; levels debug/info/warn/error.
- Destinations: a file path, `syslog(3)`, or `stdout`/`stderr` (Q140). Default stdout (TB4).
- Formats: `combined`, `common`, `json` (Q139). Combined line includes client (socket peer), remote
  user (none), timestamp, request line, status, size, referer, user-agent, **and the configured
  forwarded headers** (X-Forwarded-For etc.) — logged but never trusted (Q11/Q141).
- `log_reopen()` on SIGHUP/SIGUSR1 (Q142). Thread-safe via a mutex around the file/syslog write.

### Step 5 — Network: listeners, poll loop, thread pool (`src/net.c`, `include/nrhd/net.h`)
Architecture fixed by Q2/Q3: **thread pool + `poll()` event loop**, single process (Q22).
- For each configured listener: create socket (TCP v4 and/or v6 per `ipv6`, or `unix`), `SO_REUSEADDR`,
  `bind`, `listen(backlog)` (Q21). If `proxy_protocol`, the first bytes on a new connection are the
  PROXY header — parse it to recover the real client address before HTTP parsing (Q84).
- Main thread runs `poll()` over: listen sockets + a self-pipe (signals/wakeups) + timer fds for
  keepalive/read timeouts. On accept: enforce `max_connections` (else close, or queue), hand the fd
  to the worker pool.
- Worker pool: `threads` threads (0=auto, clamp 4–64, Q60). Each worker owns a connection for its
  keep-alive lifetime: `poll()` the client fd with `read_timeout` → read request → parse → route →
  respond → if keep-alive, `poll()` with `keepalive_timeout` for the next request → loop until
  close/timeout/error. Bounded queue = `max_connections`.
- Signals: SIGTERM = graceful drain (stop accepting, finish in-flight, exit 0); SIGINT = immediate;
  SIGHUP = reload (Step 2) + log reopen; SIGUSR1 = log reopen (Q27/Q53/Q142). While draining, new
  requests get `503` + `Retry-After` (Q122).
- Ignore SIGPIPE globally (`signal(SIGPIPE, SIG_IGN)`) and check `write`/`sendfile` for EPIPE.

### Step 6 — HTTP request parser (`src/http_req.c`, `include/nrhd/http_req.h`)
Strict, smuggling-hardened (RFC 9112 §2/§3/§9; Q110/Q111):
- Parse request line: `method SP request-target SP HTTP/version CRLF` (RFC 9112 §3). Origin-form
  only (Q113); absolute-form/asterisk → 400. Request line ≤ `max_request_line` (Q108) else 414.
- Headers: read until blank line; total ≤ `max_header_bytes` else 414/400. **obs-fold rejected** as
  400 (Q111). Duplicate `Host` → 400 (Q151). Empty header value accepted (Q152).
- `Host` required in HTTP/1.1, missing → 400; single vhost, value not routed on (Q112).
- Reject ambiguous `Content-Length` (multiple/conflicting) and any `Transfer-Encoding` on requests
  → 400 (Q110). Static server: no request bodies; a body on GET/HEAD is ignored or 400 (pre-decide:
  ignore for GET/HEAD, since no handler reads it).
- Percent-decode the path (Q92), `remove_dot_segments` (Q91), NFC-normalize (Q146), strip trailing
  dot per component (Q150), reject any `%00`/NUL → 400 (Q147). Treat `\` as a literal char (Q149).
  `%2F` decodes to `/` and participates in traversal-safety (Q148).
- Extract `Range`, `If-None-Match`, `If-Modified-Since`, `Accept-Encoding`, `Connection`.

### Step 7 — Path security / resolution (`src/security.c`, `include/nrhd/security.h`)
- `int resolve_under_root(const char *root_fd, const char *rel, char *out, size_t sz)`:
  join root + normalized path, then verify the resolved path stays under root (Q135). Open root as a
  dirfd at startup (resolve symlink once, Q159) and use `openat`-style component walking so a
  symlinked component that escapes root is rejected.
- Symlinks: follow, but reject any target that resolves outside root (Q136). Detect `ELOOP` → 404
  (Q160).
- Sensitive denylist (TB3): a resolved path whose basename matches `index.deny_hidden_patterns`
  (`.git`, `.env`, `.ht*`, `*.key`, `*.pem`) → **403**, even if requested directly; other hidden
  files are served on direct request but hidden from listings (Q127/Q163).
- Special files (FIFO/socket/device/char/block): skipped in listings and **404** if requested (Q144).
- Case sensitivity: follow the filesystem (case-insensitive on macOS HFS/APFS default) (Q145).
- Unreadable file (`EACCES`) → **403** (Q158). Missing → 404.

### Step 8 — Router / method dispatch (`src/router.c`, `include/nrhd/router.h`)
- Methods: **GET, HEAD, OPTIONS** accepted (Q89). Anything else → **501** (Q90/TB6). OPTIONS →
  `200` with `Allow: GET, HEAD, OPTIONS` (no body). `405` stays defined in the status table but does
  not fire for static resources (TB6).
- Dispatch: normalized path → if it maps to a directory → autoindex (Step 12) or archive (Step 13);
  if a file → serve (Step 10). Directory without trailing slash → **301** to add `/` (Q95).
- Query: honor `?sort=`/`?order=` for autoindex ordering (Q94); honor `?archive=targz|zip` for
  directory archives (Step 13). Otherwise ignored.
- `/healthz` → `200` (Q167) when `features.healthz`. `robots.txt` → serve the file if present, else
  404 (Q161/TB2). `favicon.ico` served normally (Q162).

### Step 9 — Response writer (`src/http_resp.c`, `include/nrhd/http_resp.h`)
- Emit status line, then headers, then body. Always send `Date` (IMF-fixdate, RFC 9112 §6) and
  `Content-Length` (Q118 — never chunked). `Server: nrhd/<version>` unless `off` (Q103).
  `Via: 1.1 nrhd` unless `off` (Q104). `Content-Type` from MIME (Step 11).
- Keep-alive: on for HTTP/1.1; for HTTP/1.0 close unless `Connection: keep-alive` (Q105/Q121).
  Honor `Connection: close` (Q122). Idle timeout `keepalive_timeout` (Q106).
- Error responses: **plain text** body (Q114) with full headers (Q115). Statuses implemented
  (Q121): 301, 206, 400, 403, 405, 408, 413, 414, 416, 418, 451, 500, 501, 503. `418` and `451` are
  defined; `451` is reserved for policy-blocked resources, `418` is available (no default trigger).
- `408` on read timeout; `413`/`414` on oversized request line/headers; `503`+`Retry-After` while
  draining (Q122).

### Step 10 — Static file serving (`src/serve.c`, `include/nrhd/serve.h`)
- `index.html` is **never** served, even if present (Q20): a request for `/x/index.html` that maps to
  a real file is still served as that file (it's just a file), but directory requests never prefer
  `index.html` — they always autoindex. (Clarification: "never serve index.html" means directories
  never resolve to it; an explicit `/index.html` URL is treated as an ordinary file.)
- `stat` the file. If size 0 → `200` + `Content-Length: 0` (Q157). If `max_file_size` exceeded →
  `413` (Q137, though default unlimited).
- **ETag**: strong, from `st_ino` + `st_mtim` + `st_size` (Q100), formatted `"<hex>"`.
- **Last-Modified**: IMF-fixdate from `st_mtim` (wire). Future mtime served as-is (Q156). Concurrent
  write: serve as-is using the stat'd size (Q155).
- **Conditional (RFC 9110 §13, Q99)**: evaluate `If-None-Match` (ETag) and `If-Modified-Since`
  (Last-Modified); on match → `304` (no body). Precedence per RFC 9110 §13.
- **Range (RFC 9110 §14, Q97/TB1)**: single `bytes=start-end` → `206` + `Content-Range` +
  `Content-Length` of the slice. Unsatisfiable → `416`. **Multiple/multipart ranges → ignore the
  Range header and return full `200`** (TB1; RFC 9110 §14.2 permits ignoring).
- Transfer: use `sendfile(2)` on Linux; on macOS use a `read`/`write` loop (`sendfile` semantics
  differ) — see Assumptions. Stream from the opened fd; respect `max_file_size`.
- HEAD on a file → same headers as GET, empty body. HEAD on a directory → same headers as the
  autoindex GET (including the would-be `Content-Length`), empty body (Q96).

### Step 11 — MIME + compression (`src/mime.c`, `src/compress.c`)
- Built-in MIME table compiled in; optional `mime.types` override file (Q63). Default `text/html`
  for autoindex, `text/plain` for errors, `application/octet-stream` fallback.
- Compression (Q66/Q116/Q117): when `Accept-Encoding` includes `gzip`:
  - If a sibling `file.gz` exists and is newer-or-equal → serve it with `Content-Encoding: gzip`
    (precomputed preferred).
  - Else if the MIME type is in the curated compressible set and size ≤ `max_onfly_size` → gzip on
    the fly via zlib (`compress2`/stream), `Content-Encoding: gzip`.
  - Never compress already-compressed types (images, zip, gz). Always emit `Vary: Accept-Encoding`.
  - Above `max_onfly_size` with no `.gz` → serve uncompressed.

### Step 12 — Autoindex (`src/autoindex.c`, `include/nrhd/autoindex.h`)
The heart of the product. Generates an HTML page for a directory:
- Read the directory (`opendir`/`readdir`). For each entry: `stat` it. Skip `.`; keep `..` only for
  the parent link. Apply `hidden` (hide dotfiles unless `show_dot_entries`), `deny_hidden_patterns`
  (TB3), and skip special files (Q144).
- **Always render `.` and `..`** when `show_dot_entries` (Q127/TB5): `..` links to the parent (not
  above root, Q128); `.` links to the current directory.
- Sort: `dirs_first` (Q126), then by `index.sort` (default `mtime` desc, Q125) using
  `natural_cmp` when `natural_sort` (Q164). Honor `?sort=`/`?order=` overrides (Q94).
- Columns per `index.columns` (default name+size+mtime, Q124): name (linked, HTML-escaped), size
  (human-readable when `human_sizes`, Q130), mtime (ISO-8601 when `date_format=iso`, Q131).
- Breadcrumbs from the path (Q129). Each name is HTML-escaped (Q132) and URL-percent-encoded in the
  `href`. Control-char/newline filenames are escaped in the listing (Q154).
- Empty directory → a valid empty autoindex page, `200` (Q119). Pagination off by default (render
  all, Q120); if `paginate`, split at `page_size`.
- Styling: essentially unstyled (Q133) **plus** a minimal inline `<style>` honoring
  `prefers-color-scheme: dark` (Q134) — the only CSS. No external stylesheet, no JS.
- The page is generated into a `buf_t`, then sent with `Content-Type: text/html; charset=utf-8` and
  a correct `Content-Length` (so HEAD/conditional/range logic works on it like any response).

### Step 13 — Archives, health, robots (`src/archive.c`, `src/endpoints.c`)
The "lulz" features (Q165–Q167), all on-demand streaming, no temp files:
- **`.tar.gz`**: triggered by `GET /dir/?archive=targz` (directory only). Stream a POSIX ustar
  header + contents per entry, piped through zlib gzip (`deflate`). `Content-Type:
  application/gzip`, `Content-Disposition: attachment; filename="dir.tar.gz"`. Because the length is
  not known upfront and Q118 forbids chunked, pre-decide: stream with `Content-Length` omitted is
  not allowed, so instead **buffer the whole archive in memory** if ≤ a cap (reuse
  `compression.max_onfly_size`, else 64M) and send with `Content-Length`; above the cap, fall back to
  `413`. (Contingency: if in-memory is unacceptable, the only RFC-clean alternative under Q118 is to
  disable chunked and thus cap size — this plan caps.)
- **`.zip`**: triggered by `GET /dir/?archive=zip`. Stream a zip (local file headers + central
  directory) using zlib `deflate` per entry (or `store` for already-compressed types). Same in-memory
  cap + `Content-Length` rule as tar.gz. `Content-Disposition: attachment; filename="dir.zip"`.
- **`/healthz`**: `200` + `text/plain` "ok" when `features.healthz` (Q167).
- **`robots.txt`**: serve the file if present, else 404 (Q161/TB2). No generation.

### Step 14 — Daemon / privilege / lifecycle (`src/main.c`, `src/net.c`)
- `--daemon`: `fork`/`setsid`, redirect stdio, write `--pidfile` if given (Q23/Q24).
- After bind: if `--user`/`--group` given, `setgid`/`setuid` (Q25). If `--chroot`, `chroot` +
  `chdir` after opening root fd (Q26).
- Graceful drain on SIGTERM: close listeners, let in-flight complete, exit 0 (Q27). SIGINT immediate.

### Step 15 — Tests (`tests/run.sh`, `tests/unit.c`)
Both a curl-driven shell script and a C harness (Q143). `make check` runs them.
- Unit (`tests/unit.c`): `html_escape`, `url_decode`, `remove_dot_segments`, `natural_cmp`,
  `parse_size`, `parse_duration`, config parser (valid + each error class), MIME lookup.
- Integration (`tests/run.sh`): start `nrhd` on a test port with a fixture root; assert via `curl`:
  - directory autoindex renders (no `index.html` needed), `..`/`.` present, sorting, escaping;
  - `index.html` present in a dir is NOT used as the directory response;
  - `301` trailing-slash, `404`, `403` (denylist + EACCES), `405`/`501` for POST;
  - `206` single range + `416`; `304` via `If-None-Match`/`If-Modified-Since`;
  - `gzip` precomputed + on-the-fly + `Vary`;
  - `/healthz`, `?archive=targz`/`?archive=zip` download;
  - traversal (`/../../etc/passwd`, `%2e%2e`, `%00`) rejected;
  - config `--check` fails on a bad file, `--dump-config` prints resolved values.

### Step 16 — Docs (`docs.txt`, `--help-config`)
Write `docs.txt`: structured plain-text reference (overview, every config key + type + default, CLI
flags, signal behavior, relayd snippet, security notes). `--help-config` prints the key/default table
generated from the Step 2 schema (Q69). No man page.

## Execution & Delegation Workflow

Target platforms: **macOS** (local dev + `make check`), **Linux** (production, CI), **OpenBSD**
(CI; relayd's home). Portable POSIX; Linux-only APIs guarded by `#ifdef __linux__`.

**Repository.** `gh repo create hm-ld-szuveren-ai-gerle-fejleszto-kft/not-really-http-daemon
--public --description "nrhd — static autoindex HTTP server (C, behind relayd)"`, then push this
directory's first commit. Public (W2). Initial commit (W7) carries: `PLAN.md` (this plan),
`rfc9110.txt`/`rfc9111.txt`/`rfc9112.txt`, `LICENSE` (full AGPL-3.0-or-later text), `README.md`,
and the Step 0 scaffold.

**Hard isolation.** This directory is the main agent's `main` working tree; subagents (spawned via
`task`) never work here, nor in each other's trees. After Phase 0 is pushed to `main`, create two
linked worktrees **outside** this directory:
- `git worktree add ../nrhd-wt-content -b feat/content`
- `git worktree add ../nrhd-wt-serve  -b feat/serve`

Subagent A works only in `../nrhd-wt-content` on `feat/content`; Subagent B only in `../nrhd-wt-serve`
on `feat/serve`. Neither edits this directory or the other worktree; neither pushes to `main`. Each:
implement → `make && make check` (local macOS) → commit → `git push -u origin <branch>` →
`gh pr create --base main`. Main reviews, confirms CI green, merges with a **merge commit**
(`gh pr merge --merge`), then `git pull`. Only main merges.

**Vertical split.** Feature verticals go to the subagents; the shared foundation both consume stays
with main so both build in parallel:
- **Main agent — foundation + integration:** Step 0 scaffold + every `include/nrhd/*.h` + Makefile,
  Step 1 util, Step 2 config, Step 3 CLI, Step 4 log, Step 11 mime+compression, Step 14 daemon/
  lifecycle, Step 15 tests, Step 16 docs; PR review/merge; final wiring. (util/config/log/mime/
  compress are consumed by both verticals, so they must exist before parallel work.)
- **Subagent A — "content" vertical:** Step 12 autoindex + Step 13 archives/`/healthz`/`robots.txt`.
  Everything a browser sees.
- **Subagent B — "transport" vertical:** Steps 5–10 (net/poll/thread-pool + PROXY protocol, request
  parser, security/path, router, response writer, file serving with ranges/conditionals). Everything
  that turns a request into bytes.

Cross-vertical calls go through main's Phase-0 headers (B's `router.c` calls A's
`autoindex_render()`/`archive_render()`; A's `autoindex.c` calls B's `resp_*`). They compile
independently; linking resolves at integration.

**Phases.**
- **Phase 0 (main, serial):** scaffold + all headers + Makefile + util + config + log + CLI + daemon
  skeleton + working mime/compress → a stub `nrhd` builds and runs. Commit, push `main`, create the
  two worktrees. Gate: `make && ./build/nrhd --version`.
- **Phase 1 (A ∥ B, parallel):** each implements their vertical + unit tests in their worktree;
  local `make check`; push; open PR.
- **Phase 2 (main, serial):** merge A then B (merge commits); final integration (router↔autoindex↔
  archives link; end-to-end `make check`); docs; push `main`.

**CI (W6: Linux + OpenBSD on Actions; local on macOS).** `.github/workflows/ci.yml` on
`push`/`pull_request`:
```yaml
name: CI
on: [push, pull_request]
jobs:
  linux:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Build & test
        run: |
          sudo apt-get update && sudo apt-get install -y zlib1g-dev curl
          make
          make check
  openbsd:
    runs-on: ubuntu-latest
    name: OpenBSD (QEMU)
    steps:
      - uses: actions/checkout@v7
      - name: Build & test in OpenBSD
        uses: vmactions/openbsd-vm@v1
        with:
          release: "8"
          prepare: |
            pkg_add gmake zlib curl
          run: |
            gmake
            gmake check
```
OpenBSD has no native Actions runner, so it runs in a QEMU VM via `vmactions/openbsd-vm@v1` on an
`ubuntu-latest` host; `prepare`/`run` execute under `sh` in the VM with the source tree synced in.
OpenBSD's `make` is BSD make, so the job uses **`gmake`** (`pkg_add gmake`) to match the GNU-make
Makefile. Local macOS runs `make check` directly (clang/curl/zlib present). Optionally require the
`linux` + `openbsd` checks and a PR before merging to `main`.

**Contingency:** if the OpenBSD VM job is too slow/flaky to gate PRs, keep `linux` required and mark
`openbsd` `continue-on-error: true` until it stabilizes.

## Critical files & anchors
- `src/config.c` — the entire config language; the largest and most error-prone module. Anchor: the
  `cfg_load`/validator and the schema table from Step 2.
- `src/net.c` — poll loop + thread pool + PROXY protocol + signals; the concurrency core (Q2/Q3/Q84).
- `src/autoindex.c` — the product's reason to exist; escaping, sorting, `.`/`..`, dark-mode CSS.
- `src/serve.c` — ranges/conditionals/compression/sendfile portability (RFC 9110 §13/§14).
- `src/security.c` — traversal/symlink/denylist defense; the security boundary (Q135/Q136/TB3).

## Verification
Run from the repo root after each step; full proof at the end:
1. `make` → builds clean under `-Werror -Wpedantic` (no warnings).
2. `./build/nrhd --version` → `nrhd 1.0.0`; `./build/nrhd --check examples/nrhd.conf` → exit 0;
   corrupt a copy → exit non-zero with `path:line:col: key 'x': reason`.
3. `./build/nrhd --dump-config` → prints all resolved defaults.
4. Start against a fixture root on a test port; `make check` runs `tests/run.sh` + `tests/unit.c`.
5. New-behavior proof (autoindex, the headline feature): create a dir with **no** `index.html` and a
   couple of files; `curl -s http://127.0.0.1:<port>/thatdir/` returns an HTML listing containing the
   file names and a `..` link, with `Content-Type: text/html`. Adding an `index.html` to that dir
   does **not** change the directory response (still the autoindex).
6. Range proof: `curl -s -H 'Range: bytes=0-9' -o /dev/null -w '%{http_code}\n' …/bigfile` → `206`;
   conditional proof: re-request with the returned `ETag` in `If-None-Match` → `304`.
7. Security proof: `curl -s -o /dev/null -w '%{http_code}\n' '…/../../etc/passwd'` and
   `…/%00` → `400`/`404`/`403` (never 200); `…/.env` → `403`.
8. Archive proof: `curl -s '…/dir/?archive=targz' | tar tzf -` lists the dir contents.

## Assumptions & contingencies
These are the only user-overridable calls; everything else in Approach is settled.
- **Wire date format (Q102 said `iso`):** HTTP `Date`/`Last-Modified` headers use **IMF-fixdate**
  because RFC 9112 §6 requires it for interoperability; ISO-8601 is used for the **listing display**
  (Q131). If you truly want ISO on the wire, override and the proxy/clients may misparse dates.
- **Multipart Range (TB1):** multiple ranges → ignore `Range`, return full `200`. Override to get
  full `multipart/byteranges` if desired.
- **robots.txt (TB2):** serve if present, else `404`; no synthesis.
- **Hidden direct requests (TB3):** serve other dotfiles, but block
  `index.deny_hidden_patterns` (`.git`, `.env`, `.ht*`, `*.key`, `*.pem`) with `403`. Override the
  pattern list or switch to block-all.
- **Log default (TB4):** `stdout` when config leaves logging unset; switch to file/syslog in config.
- **`.`/`..` entries (TB5):** both rendered when `show_dot_entries` is true.
- **Unimplemented methods (TB6):** `501`; OPTIONS → `200`+`Allow`; `405` defined but unused.
- **NFC normalization (Q146):** if a full Unicode NFC table is deemed too large, fall back to
  Latin-range composition + byte-identical passthrough (noted in Step 1). Override to require full NFC.
- **`sendfile` portability (macOS/Linux/OpenBSD):** use `sendfile(2)` only on Linux (`__linux__`); a
  `read`/`write` loop on macOS and OpenBSD (sendfile semantics differ on all three). If you want one
  code path, `read`/`write` everywhere is simplest (slower).
- **Archive size cap (Q165/Q166 + Q118):** because chunked is disallowed, archives are buffered in
  memory up to a cap and sent with `Content-Length`; above the cap → `413`. Override the cap or allow
  chunked to stream unbounded.
- **Per-IP connection cap (Q109 vs Q138):** Q138 says no rate limiting and XFF is untrusted, so the
  "per-IP" part of Q109 is implemented against the **socket peer** only (never XFF), and request-rate
  limiting is left to relayd. Override if you want server-side rate limiting.
- **zlib (Q5):** the only dependency, linked via `-lz`. If a target lacks zlib, disable
  `compression.on_the_fly` and the archive features (precomputed `.gz` still works).
