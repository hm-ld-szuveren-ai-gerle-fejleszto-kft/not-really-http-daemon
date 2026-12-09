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

### FreeBSD

```sh
pkg install gmake curl hs-pandoc valgrind llvm19
```

Two of those five are worth explaining, because both look optional and
neither is:

- **`valgrind`** — the default build is ASan + UBSan, but ASan on FreeBSD
  has **no leak detector**. Passing it `detect_leaks=1` makes it abort
  rather than report, so `make valgrind` is the only way to get leak
  coverage on this platform.
- **`llvm19`** — ports LLVM, whose compiler-rt carries the ASan runtime
  kept in step with the LLVM release rather than with the base system's.
  The build prefers it when present and falls back to base clang when it
  is not, so it is a preference and never a requirement.

`gmake` is needed because the build logic is GNU-make syntax, and base
`make` is BSD make. `curl` supplies libcurl for the `/md/` pandoc-server
backend; without it the markdown feature builds off. `hs-pandoc` is the
renderer the `/md/` tests drive — note the `hs-` prefix, because the
package is named for the Haskell implementation and `pkg install pandoc`
finds nothing.

### Leak checking

`make leaks` runs the integration suite under whichever leak detector this
toolchain actually has — ASan's, or Valgrind where ASan has none — and
`make valgrind` runs both suites under Valgrind against the release
binary. Valgrind is never pointed at the sanitized build: ASan
instrumentation carries its own allocator, which Valgrind does not model,
so the run would report nothing while looking like a pass.

Not every target has a leak detector. macOS arm64 has neither ASan's
detector nor an installable Valgrind (Homebrew's formula is Linux-only), so
`make leaks` there says so and exits cleanly, and `make valgrind` reports
that Valgrind is absent rather than failing inside the suite.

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

For that reason the test suite runs its main phase with the sandbox off and
checks the sandbox separately: `make integ` asserts the HTTP behaviour in
full, then starts a second server with the sandbox on and asserts that it is
actually applied and still serves. Turning the sandbox off for the whole
suite would have left it unexercised by CI.

## Development

The project is split into a shared foundation (util, config, log, mime,
compression, daemon) and two verticals (content: autoindex/archives;
transport: net/parser/security/router/serve). The full plan, including the
step-by-step build order and the delegation workflow, is in
[STATIC_AUTOINDEX_SERVER_PLAN.md](STATIC_AUTOINDEX_SERVER_PLAN.md).
