# nrhd — static autoindex HTTP server

`nrhd` is a small, single-process HTTP/1.1 server in C99 whose core idea is
that it **needs no `index.html` at all**: every directory is autoindexed.
It is built to run **behind a reverse proxy** (OpenBSD `relayd`) on
loopback, terminating plain HTTP and treating `X-Forwarded-*` as *logging
data only*, never as trusted input.

- **Language:** C99, portable POSIX (macOS, Linux, OpenBSD, FreeBSD)
- **Dependencies:** zlib (the only one)
- **License:** AGPL-3.0-or-later (see [LICENSE](LICENSE))
- **Wire specs:** RFC 9110 (Semantics), RFC 9111 (Caching), RFC 9112 (HTTP/1.1) — vendored as
  [rfc9110.txt](rfc9110.txt), [rfc9111.txt](rfc9111.txt), [rfc9112.txt](rfc9112.txt)

## Build

```sh
make            # builds build/nrhd
make check      # unit tests + curl-driven integration tests
make clean
```

On OpenBSD the base `make` is BSD make; the `Makefile` wrapper detects this
and forwards to `gmake` (`pkg_add gmake`). If `gmake` is not installed the
wrapper prints an actionable message instead of parse errors. GNU make
prefers `GNUmakefile` and never reads the wrapper, so `gmake` works
unchanged on every platform.

## Quick start

```sh
./build/nrhd --config examples/nrhd.conf --check     # validate, do not bind
./build/nrhd --dump-config                           # print resolved config
./build/nrhd --config examples/nrhd.conf             # serve
```

## What it does

- Autoindexes every directory (no `index.html` is ever preferred for a
  directory; an explicit `/index.html` URL is served as an ordinary file).
- Renders `.` and `..`, breadcrumbs, sortable columns, human sizes, and a
  minimal dark-mode-aware inline stylesheet. No JavaScript, no external CSS.
- Honors ranges (`206`), conditionals (`304`), gzip (precomputed `.gz` or
  on-the-fly via zlib), and `Vary: Accept-Encoding`.
- Streams directory archives on demand: `?archive=targz` and `?archive=zip`.
- Serves `/healthz` and `robots.txt` (served if present, never synthesized).
- Hardened path resolution: `remove_dot_segments`, percent-decode, NUL
  rejection, symlink-escape rejection, and a denylist for `.git`, `.env`,
  `.ht*`, `*.key`, `*.pem`.

## Configuration

A small HOCON-like file (see [examples/nrhd.conf](examples/nrhd.conf)). CLI
flags override the file; the file overrides built-in defaults. Run
`./build/nrhd --help-config` for the full key/type/default table.

## relayd

`nrhd` terminates plain HTTP on loopback; put relayd in front of it for TLS
and public exposure. See [docs.txt](docs.txt) for a snippet.

## Sandbox

On OpenBSD nrhd applies `pledge(2)`/`unveil(2)`; on FreeBSD it applies
Capsicum (`cap_enter(2)`). Both are on by default and both are irreversible —
a `SIGHUP` reload does not re-apply either. Failure to apply the sandbox is
fatal, because a sandbox that can be silently bypassed is worse than none.

The two are not equivalent in what they cost. OpenBSD's `exec` promise keeps
the pandoc subprocess renderer working; FreeBSD denies `execve()` *and*
`connect()`, which takes out both pandoc paths, so `/md/` does not render
under the sandbox. Run `sandbox = { enabled = false }` to keep `/md/` on
FreeBSD. [SECURITY.md](SECURITY.md) has the rights, the measured
permitted/denied table, and why they are fixed rather than configurable.

## Development

The project is split into a shared foundation (util, config, log, mime,
compression, daemon) and two verticals (content: autoindex/archives;
transport: net/parser/security/router/serve). The full plan, including the
step-by-step build order and the delegation workflow, is in
[STATIC_AUTOINDEX_SERVER_PLAN.md](STATIC_AUTOINDEX_SERVER_PLAN.md).
