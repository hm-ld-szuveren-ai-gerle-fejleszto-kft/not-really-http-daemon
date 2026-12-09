# nrhd security policy

**Version:** 1.0.0  
**Last updated:** 2026-12-06  
**Maintainer:** nrhd contributors  

## Threat model

nrhd is a static file server designed to run behind a reverse proxy (relayd)
on a trusted network. Its security model assumes:

### In scope

- **Malformed HTTP requests:** The parser must reject malformed requests
  without crashing or leaking memory. Fuzzing covers this surface.
- **Path traversal:** The server must not serve files outside the document
  root. Path resolution is tested with traversal attempts.
- **Denial of service:** The server must not crash or hang on adversarial
  input. Timeouts and resource limits are enforced.
- **Memory safety:** The server uses AddressSanitizer and UndefinedBehavior-
  Sanitizer in development and CI to catch memory errors early.

### Out of scope

- **Network-level attacks:** nrhd assumes it runs behind a reverse proxy that
  handles TLS, rate limiting, and DDoS mitigation.
- **Authentication/authorization:** nrhd serves static files only; access
  control is the reverse proxy's responsibility.
- **Side-channel attacks:** Timing attacks and cache side-channels are not
  mitigated. Run behind a proxy that handles these concerns.
- **Zero-day vulnerabilities:** While we fuzz and test extensively, no software
  is immune to undiscovered vulnerabilities.

## Vulnerability reporting

**Please do not open public issues for security vulnerabilities.**

Instead, email security concerns to the maintainers at the address listed in
the repository's README, or use GitHub's private vulnerability reporting if
enabled for this repository.

We aim to acknowledge reports within 48 hours and provide a timeline for fixes
within 7 days. Credit will be given to reporters unless they prefer anonymity.

## Security features

### Sanitizers

nrhd is built with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan)
by default in development and CI. These catch:

- Heap buffer overflows and use-after-free
- Stack buffer overflows
- Use-after-return and use-after-scope
- Undefined behavior (integer overflow, misaligned access, etc.)

To build with sanitizers:
```sh
make          # default: ASan + UBSan always on
make unit     # run unit tests under sanitizers
make check    # run full test suite under sanitizers
```

ThreadSanitizer (TSan) is available as a separate opt-in mode:
```sh
make tsan     # build and test with TSan
```

Note: TSan is mutually exclusive with ASan and is non-gating in CI to avoid
blocking merges on benign races.

### Hardening

The release build (`make release`) applies compiler and linker hardening:

- **Stack canaries:** `-fstack-protector-strong`
- **Stack clash protection:** `-fstack-clash-protection`
- **Control flow protection:** `-fcf-protection=full` (Intel CET)
- **FORTIFY_SOURCE:** `_FORTIFY_SOURCE=2` (or `=3` where supported)
- **RELRO:** `-Wl,-z,relro -Wl,-z,now` (full RELRO on Linux)
- **PIE:** `-pie -fPIE` (position-independent executable)

Verify hardening with:
```sh
make checksec
```

Note: macOS uses different mechanisms (chained fixups, W^X); some ELF-specific
checks (RELRO, BIND_NOW, NX) are reported as N/A on macOS.

### OpenBSD sandbox

On OpenBSD, nrhd applies `pledge(2)` and `unveil(2)` to restrict syscalls and
filesystem access:

- **pledge promises:** `stdio rpath wpath cpath inet proc exec`
- **unveil:** document root, read-only; plus pandoc's directory and
  `/usr/libexec` with `rx` when markdown rendering is enabled (see below)

The sandbox is enabled by default on OpenBSD and can be configured via:
```
sandbox = {
  enabled = true
  pledge_promises = ["stdio", "rpath", "wpath", "cpath", "inet", "proc", "exec"]
  unveil_paths = ["<root>"]
}
```

Note: `pledge()` is irreversible and called once at startup. SIGHUP reload does
not re-pledge. Failure to apply the sandbox is fatal on OpenBSD.

#### Markdown rendering under the sandbox

When `markdown.enabled` is set and pandoc is on PATH, nrhd unveils pandoc's
installation directory and `/usr/libexec` (the dynamic loader) with `rx`
permission. This is required because:

- `unveil(path, "r")` on a directory grants read but **not** search (`x`), and
  `execve` needs to traverse the directory to reach the binary. Without `x`,
  the exec fails with `EACCES` ("Permission denied") even though the binary is
  executable.
- On OpenBSD, dynamically-linked binaries are loaded by `/usr/libexec/ld.so`,
  which must also be unveiled for the exec to succeed.

pandoc's PLIST ships no shared libraries (it is statically linked), so the
loader is the only other path the exec needs. Operator-listed `unveil_paths`
remain read-only (`r`); only the paths the markdown feature adds get `rx`.

### FreeBSD sandbox

FreeBSD has no `pledge(2)` or `unveil(2)`. Its equivalent is **Capsicum**:
`cap_enter(2)` confines the process to the descriptors it already holds, and to
the rights each of those descriptors carries. Anything not reachable through a
descriptor an existing file descriptor can reach is simply not permitted.

- **Document root rights:** `CAP_READ | CAP_FSTAT | CAP_LOOKUP | CAP_FSTATAT`
  — read the bytes served, stat a served file, look up and stat entries in the
  directory. No write, no exec, no mkdir.
- **Listeners and the worker pool are deliberately not limited.** A listener
  needs `CAP_ACCEPT | CAP_WRITE | CAP_READ` to keep accepting, and threads
  created after `cap_enter()` keep working, so there is nothing to gain and
  something to lose by narrowing them.

The sandbox is enabled by default and can be turned off with:
```
sandbox = { enabled = false }
```

`sandbox.pledge_promises` and `sandbox.unveil_paths` are OpenBSD keys and are
ignored on FreeBSD. Capsicum's rights are fixed in `src/sandbox.c` rather than
configurable: a narrower set breaks serving (a `Range` request needs `CAP_SEEK`
on the file descriptor, a listing needs `CAP_LOOKUP`) and a wider one grants
rights this server has no use for. Exposing them would only create a way to
misconfigure the sandbox.

Note: `cap_enter()` is irreversible and called once at startup. SIGHUP reload
does not re-enter. **Failure to apply the sandbox is fatal on FreeBSD**, for
the same reason it is on OpenBSD: a sandbox that can be silently bypassed is
worse than none.

#### What the sandbox closes, and what it costs

Measured on 15.1-RELEASE, not inferred from the man pages:

| Operation | After `cap_enter()` |
| --- | --- |
| `openat(dirfd, "relative")` from a held directory | permitted |
| `open("/absolute/path")` | `ECAPMODE` — this is the point |
| `read`/`lseek`/`fstat` on a served file | permitted |
| `poll()` and `accept()` on a pre-bound listener | permitted |
| `pthread_create()` | permitted |
| a child spawned *before* entering | survives, and stays reapable via `waitpid` |
| `execve()` | `ENOTCAPABLE` |
| `connect()` | `ENOTCAPABLE` |

The `execve()` and `connect()` rows are the cost, and together they mean
**`/md/` markdown rendering does not work under the FreeBSD sandbox.** Both of
nrhd's rendering paths need one of them:

- the per-request `pandoc -f markdown` fallback needs `execve()`;
- the long-lived `pandoc server` is spawned by `pb_init()` before `net_start()`
  and the child does survive, but it is reached over
  `http://127.0.0.1:<port>/`, and `connect()` is denied even from a socket
  carrying `CAP_CONNECT`.

To run markdown on FreeBSD, disable the sandbox:

```
sandbox = { enabled = false }
```

nrhd logs this at startup when `markdown.enabled` is set and the sandbox is on,
rather than letting the first request discover it. This is a real limitation
of the port, not an oversight: the alternative would be to grant `execve()`,
which is the one thing a capability-mode sandbox exists to prevent.

The sanctioned fix would be `libcasper(3)`, which brokers a connection or an
exec on behalf of a sandboxed process from outside it. That is a substantial
piece of work — a helper process, a protocol, and a second binary to install —
and is not done here. `/md/` on FreeBSD means `sandbox.enabled = false`.

### Fuzzing

nrhd uses libFuzzer to fuzz the HTTP request parser and path resolution. The
fuzz harness is in `tests/fuzz/http_fuzz.c`.

To run the fuzzer:
```sh
make fuzz
./build/fuzz-http tests/fuzz/seeds -max_total_time=300
```

The fuzzer runs in CI on every push and pull request (4 parallel jobs, 5 minutes
each). Crash artifacts are uploaded with 30-day retention.

## Contributor guide

### Building with sanitizers

Always develop with sanitizers on:
```sh
make          # builds with ASan + UBSan
make unit     # runs unit tests under sanitizers
make check    # runs full test suite under sanitizers
```

If you encounter a sanitizer report:
1. Read the stack trace carefully.
2. Check if it's a known-benign report (see `sanitizer_suppressions.txt`).
3. If it's a real bug, fix it before submitting a PR.
4. If it's a false positive, add a suppression with a comment explaining why.

### Running the fuzzer

Before submitting a PR that touches the parser or path resolution:
```sh
make fuzz
./build/fuzz-http tests/fuzz/seeds -max_total_time=60
```

If the fuzzer finds a crash:
1. The crash artifact is saved in the current directory.
2. Reproduce it: `./build/fuzz-http <crash-file>`
3. Fix the bug.
4. Add the crash file to `tests/fuzz/crashes/` as a regression test.
5. Commit both the fix and the crash file.

### Adding new security features

When adding a new feature that touches untrusted input:
1. Add fuzz seeds covering the new surface.
2. Run the fuzzer for at least 5 minutes.
3. Add unit tests for edge cases.
4. Document the feature in `docs.txt` and `SECURITY.md`.

## References

- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [libFuzzer documentation](https://llvm.org/docs/LibFuzzer.html)
- [OpenBSD pledge](https://man.openbsd.org/pledge)
- [OpenBSD unveil](https://man.openbsd.org/unveil)
- [FreeBSD cap_enter](https://man.freebsd.org/cgi/man.cgi?query=cap_enter&sektion=2)
- [FreeBSD cap_rights_limit](https://man.freebsd.org/cgi/man.cgi?query=cap_rights_limit&sektion=2)
- [FreeBSD capsicum](https://man.freebsd.org/cgi/man.cgi?query=capsicum&sektion=4)
- [FreeBSD libcasper](https://man.freebsd.org/cgi/man.cgi?query=libcasper&sektion=3)
- [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
- [UndefinedBehaviorSanitizer](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)
