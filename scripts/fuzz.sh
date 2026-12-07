#!/bin/sh
# nrhd — scripts/fuzz.sh
# Run the fuzz targets with a persistent corpus.
#
# Usage: scripts/fuzz.sh [target] [seconds]
#   target:  http | config | util | both   (default: both)
#   seconds: per-target wall time  (default: 300)
#
# The corpus lives in tests/fuzz/corpus/<target>/ and is committed, so runs
# accumulate coverage across sessions: every interesting input a run finds is
# written back into the corpus directory and picked up by the next run.
# Crashes land in tests/fuzz/crashes/<target>/ and are never fed back in.
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

TARGET="${1:-both}"
SECS="${2:-300}"

export TMPDIR="${TMPDIR:-$REPO/build/tmp}"
mkdir -p "$TMPDIR"

COMMON_FLAGS="-max_len=65536 -rss_limit_mb=2048 -timeout=10 -artifact_prefix="

# Does the harness binary carry a libFuzzer engine? A libFuzzer build accepts
# -help=1 and prints its flag list; the standalone driver (built on toolchains
# without -fsanitize=fuzzer, e.g. OpenBSD's base clang) rejects unknown flags
# and prints its own usage instead. Probing this way keeps the script honest
# across platforms without hard-coding an OS name.
has_libfuzzer() {
  "$1" -help=1 >/dev/null 2>&1
}

run_target() {
  name="$1"
  bin="build/fuzz-$name"
  corpus="tests/fuzz/corpus/$name"
  crashes="tests/fuzz/crashes/$name"

  # The HTTP target's seeds predate the config target and live in the
  # original tests/fuzz/seeds/ directory; the config target uses its own.
  case "$name" in
    http)   seeds="tests/fuzz/seeds";      dict="tests/fuzz/http.dict" ;;
    config) seeds="tests/fuzz/config_seeds"; dict="tests/fuzz/config.dict" ;;
    util)   seeds="tests/fuzz/util_seeds";  dict="tests/fuzz/util.dict" ;;
    *)      seeds="tests/fuzz/${name}_seeds"; dict="" ;;
  esac

  if [ ! -x "$bin" ]; then
    printf '%s: %s not built; run "make fuzz" first\n' "$name" "$bin" >&2
    return 1
  fi
  mkdir -p "$corpus" "$crashes"

  printf '\n=== fuzz-%s: %ss, corpus %s ===\n' "$name" "$SECS" "$corpus"

  # Without libFuzzer there is no mutation engine in the harness, so drive it
  # with the corpus fuzzer instead. Same corpus, same dictionary, same crash
  # directory; only the engine differs.
  if ! has_libfuzzer "$bin"; then
    if [ ! -x build/corpus-fuzz ]; then
      printf '%s: no libFuzzer and build/corpus-fuzz missing; run "make fuzz" first\n' "$name" >&2
      return 1
    fi
    build/corpus-fuzz "$bin" "$corpus" "$dict" "$SECS"
    rc=$?
    if [ $rc -ne 0 ]; then
      printf '%s: CRASHER FOUND; see %s/\n' "$name" "$crashes"
    else
      printf '%s: clean run\n' "$name"
    fi
    return $rc
  fi

  # The corpus directory is both the seed corpus and the work directory:
  # libFuzzer minimises and adds to it in place, which is what makes the
  # results persist between runs.
  dict_flag=""
  [ -n "$dict" ] && [ -f "$dict" ] && dict_flag="-dict=$dict"

  "$bin" "$corpus" "$seeds" \
    $COMMON_FLAGS \
    $dict_flag \
    "-artifact_prefix=$crashes/" \
    -max_total_time="$SECS" \
    -print_final_stats=1 \
    -use_counters=0
  rc=$?

  if [ $rc -ne 0 ]; then
    printf '%s: FUZZER EXITED NONZERO (rc=%d); see %s/\n' "$name" "$rc" "$crashes"
  else
    printf '%s: clean run\n' "$name"
  fi
  return $rc
}

rc=0
case "$TARGET" in
  http)   run_target http   "$SECS"   || rc=1 ;;
  config) run_target config "$SECS"   || rc=1 ;;
  util)   run_target util   "$SECS"   || rc=1 ;;
  both)
    run_target http   "$SECS" || rc=1
    run_target config "$SECS" || rc=1
    run_target util   "$SECS" || rc=1
    ;;
  *)
    printf 'usage: %s [http|config|util|both] [seconds]\n' "$0" >&2
    exit 2
    ;;
esac

# Report what the corpus looks like now.
for d in tests/fuzz/corpus/http tests/fuzz/corpus/config tests/fuzz/corpus/util; do
  [ -d "$d" ] || continue
  printf '%s: %s entries\n' "$d" "$(ls "$d" 2>/dev/null | wc -l | tr -d ' ')"
done

exit "$rc"
