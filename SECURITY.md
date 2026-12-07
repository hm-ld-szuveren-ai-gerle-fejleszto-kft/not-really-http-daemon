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
- [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
- [UndefinedBehaviorSanitizer](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)
