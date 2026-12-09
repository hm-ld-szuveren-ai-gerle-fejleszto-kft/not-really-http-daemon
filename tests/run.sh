#!/bin/sh
# nrhd — tests/run.sh
# Step 15 curl-driven integration tests. Run by `make check`.
#
# These exercise the running server end to end. Several assertions depend on
# the transport vertical (net/router/serve) being implemented; those are
# marked so the suite reports them distinctly rather than failing the build
# before that work lands.
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -u

BIN="${NRHD_BIN:-./build/nrhd}"
PORT="${NRHD_TEST_PORT:-18080}"
ROOT="$(pwd)/build/_fixture"
URL="http://127.0.0.1:${PORT}"

# Sanitizer options: set explicitly so the test run is reproducible and does
# not depend on the developer's ambient environment.
#
# detect_leaks=1 is dropped only where the binary proves the platform refuses
# it. ASan on macOS arm64 and on FreeBSD rejects the option outright — it
# prints "detect_leaks is not supported on this platform" and aborts — which
# kills the server before it can serve, and turns this suite into a wall of
# skips that reads like a failure. Probing the binary NRHD_BIN points at
# answers the question for whatever build that is, so a new platform needs no
# edit here.
#
# The default is to keep detect_leaks. A failed probe is not on its own
# evidence that a leak detector is missing — that is also what a leak report
# looks like — so the option is dropped only when the runtime says in as many
# words that it is unsupported. If a future ASan rewords that message the
# suite regresses to a loud abort rather than silently losing leak detection,
# which is the trade worth making: a missing detector is a real loss of
# coverage and should not be hidden behind a heuristic.
#
# A caller that has already exported ASAN_OPTIONS keeps theirs; only an unset
# value is filled in.
if [ -z "${ASAN_OPTIONS:-}" ]; then
  _probe_out=$(ASAN_OPTIONS=detect_leaks=1 "$BIN" --version 2>&1)
  case "$_probe_out" in
    *"not supported on this platform"*)
      export ASAN_OPTIONS="halt_on_error=1:abort_on_error=1:symbolize=1"
      ;;
    *)
      export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1"
      ;;
  esac
fi
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=0"

pass=0
fail=0
skip=0

ok() {
  pass=$((pass + 1))
  printf '  ok   %s\n' "$1"
}
no() {
  fail=$((fail + 1))
  printf '  FAIL %s\n' "$1"
}
sk() {
  skip=$((skip + 1))
  printf '  skip %s (%s)\n' "$1" "$2"
}

# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

rm -rf "$ROOT"
mkdir -p "$ROOT/sub" "$ROOT/empty"

printf 'hello world\n' > "$ROOT/a.txt"
printf 'second file, longer than the first\n' > "$ROOT/b.txt"
printf '<html>index should NOT be used</html>\n' > "$ROOT/index.html"
printf 'nested\n' > "$ROOT/sub/c.txt"
printf 'secret\n' > "$ROOT/.env"
printf 'key\n' > "$ROOT/secret.key"
# A file with characters that must be escaped in the listing.
printf 'x\n' > "$ROOT/<script>.txt"

# Markdown sources for the /md/ endpoint. Assertions check for the elements
# pandoc is expected to produce rather than exact bytes, so a pandoc version
# bump does not break the suite.
mkdir -p "$ROOT/markdown/docs"
printf '# Project Title\n\nSome *emphasis* and **bold**.\n' > "$ROOT/markdown/index.md"
printf '# Nested\n\nWith a `code` span.\n' > "$ROOT/markdown/docs/notes.md"
printf 'not markdown at all\n' > "$ROOT/markdown/readme.txt"

# A larger file for range tests.
dd if=/dev/zero of="$ROOT/big.bin" bs=1024 count=64 2>/dev/null

# ---------------------------------------------------------------------------
# Start the server
# ---------------------------------------------------------------------------

CONF="$ROOT/nrhd.conf"
cat > "$CONF" <<EOF
root = $ROOT
; Each worker owns its connection for the keep-alive lifetime (plan Step 5),
; so the pool must be large enough for the suite's sequential requests and
; the idle timeout short enough that a worker is not held for long.
;
; 64 rather than 32: a rendered /md/ page holds its worker for as long as the
; render takes, and the suite's markdown assertions issue more requests than
; the file-only ones did. At 32 the pool ran out near the end of the run and
; the last few assertions saw connection failures rather than the behaviour
; they were checking.
threads = 64
listener.test = { bind = 127.0.0.1, port = $PORT }
limits = { read_timeout = 5s, keepalive_timeout = 1s }
log = { level = ${NRHD_TEST_LOGLEVEL:-error}, access = stdout, format = combined, error = stdout }
markdown = { enabled = true }
EOF

# The server's own output goes to a file rather than /dev/null: when a run
# fails, the server log is usually the only place that says why. The file is
# printed by the failure summary below.
"$BIN" -c "$CONF" > "$ROOT/server.log" 2>&1 &
SRV_PID=$!

# Wait for the listener to come up, with a hard bound so the suite cannot
# hang when the server is not (yet) serving.
UP=0
i=0
while [ $i -lt 200 ]; do
  if curl -s -o /dev/null -m 1 "$URL/healthz" 2>/dev/null; then
    UP=1
    break
  fi
  sleep 0.1
  i=$((i + 1))
done

if [ "$UP" -ne 1 ]; then
  printf '\n============================================================\n'
  printf 'ERROR: the server did not come up on port %s.\n' "$PORT"
  printf 'The network assertions below are SKIPPED, not passed. A green\n'
  printf 'result in this state means nothing was actually verified.\n'
  printf '============================================================\n\n'
fi

cleanup() {
  if [ -n "${SRV_PID:-}" ]; then
    kill "$SRV_PID" 2>/dev/null
    wait "$SRV_PID" 2>/dev/null
  fi
}
trap cleanup EXIT INT TERM

code() {
  curl -s -o /dev/null -w '%{http_code}' -m 5 "$@" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

printf 'nrhd integration tests (port %s)\n' "$PORT"

if [ "$UP" -ne 1 ]; then
  sk "/healthz returns 200" "server not serving yet"
  sk "directory autoindex" "server not serving yet"
  sk "index.html not used" "server not serving yet"
  sk "trailing slash redirect" "server not serving yet"
  sk "404 missing file" "server not serving yet"
  sk "denylist 403" "server not serving yet"
  sk "POST 501" "server not serving yet"
  sk "OPTIONS 200" "server not serving yet"
  sk "range 206 / 416" "server not serving yet"
  sk "conditional 304" "server not serving yet"
  sk "gzip + Vary" "server not serving yet"
  sk "archives" "server not serving yet"
  sk "traversal rejected" "server not serving yet"
  sk "NUL rejected" "server not serving yet"
  sk "robots.txt" "server not serving yet"
  sk "empty directory" "server not serving yet"
  sk "html escaping" "server not serving yet"
else

# /healthz
c="$(code "$URL/healthz")"
if [ "$c" = "200" ]; then ok "/healthz returns 200"; else no "/healthz returns $c"; fi

# Directory autoindex: the headline feature. A directory with NO index.html
# must still render a listing.
c="$(code "$URL/sub/")"
if [ "$c" = "200" ]; then ok "directory autoindex returns 200"; else no "directory autoindex returns $c"; fi

body="$(curl -s -m 5 "$URL/sub/" 2>/dev/null)"
case "$body" in
  *c.txt*) ok "listing contains the file name" ;;
  *) no "listing is missing the file name" ;;
esac
case "$body" in
  *..*) ok "listing contains the parent link" ;;
  *) no "listing is missing the parent link" ;;
esac

# index.html present in a directory must NOT change the directory response.
c="$(code "$URL/")"
body="$(curl -s -m 5 "$URL/" 2>/dev/null)"
case "$body" in
  *"index should NOT be used"*) no "directory served index.html" ;;
  *) ok "index.html is not used as the directory response" ;;
esac

# Trailing-slash redirect for a directory.
c="$(code "$URL/sub")"
if [ "$c" = "301" ] || [ "$c" = "308" ]; then
  ok "directory without trailing slash redirects"
else
  no "directory without trailing slash returns $c"
fi

# 404 for a missing file.
c="$(code "$URL/nope.txt")"
if [ "$c" = "404" ]; then ok "missing file returns 404"; else no "missing file returns $c"; fi

# Denylist: .env and *.key are 403 even when requested directly.
c="$(code "$URL/.env")"
if [ "$c" = "403" ]; then ok ".env returns 403"; else no ".env returns $c"; fi
c="$(code "$URL/secret.key")"
if [ "$c" = "403" ]; then ok "*.key returns 403"; else no "*.key returns $c"; fi

# POST is not supported -> 501.
c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "$URL/a.txt" 2>/dev/null)"
if [ "$c" = "501" ]; then ok "POST returns 501"; else no "POST returns $c"; fi

# OPTIONS -> 200 with Allow.
c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X OPTIONS "$URL/a.txt" 2>/dev/null)"
if [ "$c" = "200" ]; then ok "OPTIONS returns 200"; else no "OPTIONS returns $c"; fi

# Range request -> 206.
c="$(code -H 'Range: bytes=0-9' "$URL/big.bin")"
if [ "$c" = "206" ]; then ok "single range returns 206"; else no "single range returns $c"; fi

# Unsatisfiable range -> 416.
c="$(code -H 'Range: bytes=999999999-' "$URL/big.bin")"
if [ "$c" = "416" ]; then ok "unsatisfiable range returns 416"; else no "unsatisfiable range returns $c"; fi

# Conditional: ETag -> 304.
etag="$(curl -s -D - -o /dev/null -m 5 "$URL/a.txt" 2>/dev/null | grep -i '^ETag:' | sed 's/^[Ee][Tt]ag: //' | tr -d '\r')"
if [ -n "$etag" ]; then
  c="$(code -H "If-None-Match: $etag" "$URL/a.txt")"
  if [ "$c" = "304" ]; then ok "If-None-Match returns 304"; else no "If-None-Match returns $c"; fi
else
  sk "If-None-Match returns 304" "no ETag emitted"
fi

# gzip: precomputed and on-the-fly, plus Vary.
c="$(code -H 'Accept-Encoding: gzip' "$URL/a.txt")"
if [ "$c" = "200" ]; then ok "gzip request succeeds"; else no "gzip request returns $c"; fi
vary="$(curl -s -D - -o /dev/null -m 5 -H 'Accept-Encoding: gzip' "$URL/a.txt" 2>/dev/null | grep -i '^Vary:' | tr -d '\r')"
if [ -n "$vary" ]; then ok "Vary: Accept-Encoding present"; else no "Vary header missing"; fi

# Archives.
c="$(code "$URL/sub/?archive=targz")"
if [ "$c" = "200" ]; then ok "?archive=targz returns 200"; else no "?archive=targz returns $c"; fi
c="$(code "$URL/sub/?archive=zip")"
if [ "$c" = "200" ]; then ok "?archive=zip returns 200"; else no "?archive=zip returns $c"; fi

# Traversal and encoding attacks must never return 200.
for path in '/../../etc/passwd' '/%2e%2e/%2e%2e/etc/passwd' '/..%2f..%2fetc/passwd'; do
  c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 --path-as-is "$URL$path" 2>/dev/null)"
  case "$c" in
    200) no "traversal $path returned 200" ;;
    *) ok "traversal $path rejected ($c)" ;;
  esac
done

# NUL byte in the path -> rejected.
c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$URL/a%00.txt" 2>/dev/null)"
case "$c" in
  200) no "NUL byte returned 200" ;;
  *) ok "NUL byte rejected ($c)" ;;
esac

# robots.txt: served if present, else 404 (never synthesized).
c="$(code "$URL/robots.txt")"
if [ "$c" = "404" ]; then ok "robots.txt 404 when absent"; else no "robots.txt returns $c"; fi

# Empty directory still renders a valid page.
c="$(code "$URL/empty/")"
if [ "$c" = "200" ]; then ok "empty directory returns 200"; else no "empty directory returns $c"; fi

# HTML escaping of a hostile filename.
body="$(curl -s -m 5 "$URL/" 2>/dev/null)"
case "$body" in
  *"&lt;script&gt;"*) ok "hostile filename is HTML-escaped" ;;
  *"<script>"*) no "hostile filename is NOT escaped" ;;
  *) sk "hostile filename escaping" "not present in listing" ;;
esac

# ---------------------------------------------------------------------------
# /md/ markdown rendering
#
# Conditional on pandoc being present: without it the feature is off, /md/ 404s
# by design, and asserting anything else would be asserting a bug.
# ---------------------------------------------------------------------------
if command -v pandoc >/dev/null 2>&1; then

body="$(curl -s -m 10 "$URL/md/index" 2>/dev/null)"
case "$body" in
  *"<title>Project Title</title>"*) ok "/md/index title comes from the H1" ;;
  *) no "/md/index title is not the H1" ;;
esac
case "$body" in
  *"<em>emphasis</em>"*"<strong>bold</strong>"*)
    ok "/md/index renders emphasis and strong" ;;
  *) no "/md/index does not render emphasis/strong" ;;
esac
case "$body" in
  *'<h1 id='*) ok "/md/index output is HTML, not raw markdown" ;;
  *) no "/md/index output is not HTML" ;;
esac

ct="$(curl -s -o /dev/null -w '%{content_type}' -m 10 "$URL/md/index" 2>/dev/null)"
case "$ct" in
  text/html*) ok "/md/index Content-Type is text/html" ;;
  *) no "/md/index Content-Type is $ct" ;;
esac

raw="$(curl -s -m 5 "$URL/markdown/index.md" 2>/dev/null)"
case "$raw" in
  *"# Project Title"*) ok "/markdown/index.md still serves raw source" ;;
  *) no "/markdown/index.md does not serve raw source" ;;
esac
rct="$(curl -s -o /dev/null -w '%{content_type}' -m 5 "$URL/markdown/index.md" 2>/dev/null)"
case "$rct" in
  text/html*) no "/markdown/index.md is being rendered, not served raw" ;;
  *) ok "/markdown/index.md is not rendered" ;;
esac

c="$(code -m 10 "$URL/md/docs/notes")"
if [ "$c" = "200" ]; then ok "/md/docs/notes renders"; else no "/md/docs/notes returns $c"; fi

body="$(curl -s -m 10 "$URL/md/" 2>/dev/null)"
case "$body" in
  *'href="index"'*) ok "/md/ listing links to the rendered URL" ;;
  *) no "/md/ listing does not link to the rendered URL" ;;
esac
case "$body" in
  *'href="index.md"'*) no "/md/ listing links to the raw .md file" ;;
  *) ok "/md/ listing does not link to raw .md" ;;
esac

c="$(code -m 5 "$URL/md/docs")"
if [ "$c" = "301" ]; then ok "/md/docs redirects to the trailing slash"
else no "/md/docs returns $c, expected 301"; fi

c="$(code -m 5 "$URL/md/does-not-exist")"
if [ "$c" = "404" ]; then ok "/md/missing returns 404"; else no "/md/missing returns $c"; fi

c="$(code -m 5 --path-as-is "$URL/md/../../../etc/passwd")"
if [ "$c" != "200" ]; then ok "/md/ traversal is rejected ($c)"
else no "/md/ traversal returned 200"; fi

etag="$(curl -s -D - -o /dev/null -m 10 "$URL/md/index" 2>/dev/null |
         tr -d '\r' | grep -i '^etag:' | cut -d' ' -f2-)"
if [ -n "$etag" ]; then
  c="$(code -m 10 -H "If-None-Match: $etag" "$URL/md/index")"
  if [ "$c" = "304" ]; then ok "If-None-Match yields 304"
  else no "If-None-Match returns $c, expected 304"; fi
  c="$(code -m 10 -H 'If-None-Match: "stale"' "$URL/md/index")"
  if [ "$c" = "200" ]; then ok "a stale ETag falls through to 200"
  else no "a stale ETag returns $c, expected 200"; fi
else
  sk "conditional 304 on /md/" "no ETag emitted"
fi

hbody="$(curl -s -I -m 10 "$URL/md/index" 2>/dev/null)"
case "$hbody" in
  *ontent-[Ll]ength*) ok "HEAD /md/index carries Content-Length" ;;
  *) no "HEAD /md/index has no Content-Length" ;;
esac

c="$(code -m 5 "$URL/md/nrhd.css")"
if [ "$c" = "200" ]; then ok "/md/nrhd.css is served"; else no "/md/nrhd.css returns $c"; fi

else
  sk "/md/ rendering" "pandoc not installed"
fi

fi

# ---------------------------------------------------------------------------
# Config-level checks (do not need the network)
# ---------------------------------------------------------------------------

printf 'config checks\n'

if "$BIN" --check "$CONF" >/dev/null 2>&1; then
  ok "--check accepts a valid config"
else
  no "--check rejects a valid config"
fi

printf 'root = /tmp\nThreads = 1\n' > "$ROOT/bad.conf"
if "$BIN" --check "$ROOT/bad.conf" >/dev/null 2>&1; then
  no "--check accepts an invalid config"
else
  ok "--check rejects an invalid config"
fi

if "$BIN" -c "$CONF" --dump-config 2>/dev/null | grep -q "root = "; then
  ok "--dump-config prints resolved values"
else
  no "--dump-config produced no output"
fi

# ---------------------------------------------------------------------------

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"

# When anything failed, the server's own log is the first place to look. It
# is small (the suite's config logs at error level), so dumping it inline is
# cheaper than downloading an artifact and it lands next to the failures that
# prompted it.
if [ "$fail" -gt 0 ] && [ -f "$ROOT/server.log" ]; then
  printf '\n--- server log (%s) ---\n' "$ROOT/server.log"
  tail -40 "$ROOT/server.log"
  printf -- '--- end server log ---\n'
fi

# A skipped network assertion is not a pass. Once the transport vertical
# lands and the server serves, these all run for real and this stops firing.
if [ "$UP" -ne 1 ] && [ "$skip" -gt 0 ]; then
  printf '\nINCOMPLETE: %d network checks were skipped because the server\n' "$skip"
  printf 'did not serve. Treating this as a failure so CI cannot report a\n'
  printf 'false green.\n'
  exit 1
fi

[ "$fail" -eq 0 ]
