#!/bin/sh
# nrhd — scripts/test-fedora.sh
# Build and test nrhd inside a fedora:45 container.
#
# Usage: scripts/test-fedora.sh [arm64|amd64|both]   (default: both)
#
# The container is the test environment, not the host: nothing is installed on
# the machine running podman, and the repository is mounted read-write so the
# build products land in build/ where the host build would put them.
#
# Dependencies installed in the image mirror the CI jobs: a C compiler, make,
# zlib, libcurl (for the /md/ pandoc client), pandoc (for the rendering
# assertions), and curl (the test client).
#
# SPDX-License-Identifier: AGPL-3.0-or-later

set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="docker.io/library/fedora:45"
WHAT="${1:-both}"

run_one() {
  plat="$1"
  printf '\n================ fedora:45 %s ================\n' "$plat"

  # ASan's runtime crashes under qemu-user emulation (a known limitation in
  # its 32-bit-region allocator, not an nrhd bug). When the target platform
  # differs from the host, the sanitizer build cannot run, so the emulated
  # pass verifies the same code paths with the release binary instead:
  # make release exercises the hardened build, and the integration suite
  # runs against it via NRHD_BIN.
  host_arch="$(uname -m)"
  case "$host_arch" in
    arm64|aarch64) host_norm=arm64 ;;
    x86_64|amd64)  host_norm=amd64 ;;
    *)             host_norm="$host_arch" ;;
  esac
  if [ "$plat" = "$host_norm" ]; then
    emulated=0
  else
    emulated=1
  fi

  # amd64 on an arm64 host needs qemu-user emulation; if the runtime cannot
  # provide it, say so plainly instead of failing obscurely.
  if ! podman run --rm --platform "linux/$plat" "$IMAGE" true 2>/dev/null; then
    printf 'SKIP: linux/%s is not runnable here (no emulation)\n' "$plat"
    return 1
  fi

  podman run --rm --platform "linux/$plat" \
    -e EMULATED="$emulated" \
    -v "$REPO":/src:ro \
    -w /src \
    "$IMAGE" \
    sh -c '
      set -eu
      # libasan/libubsan are *weak* dependencies of gcc on Fedora and are
      # dropped by install_weak_deps=False; the default build is ASan+UBSan,
      # so the link fails without them. Install explicitly.
      dnf install -y --setopt=install_weak_deps=False \
        gcc make zlib-devel libcurl-devel pandoc curl tar gzip \
        libasan libubsan >/dev/null

      # Build in a writable copy: /src is mounted read-only, and the Makefile
      # writes objects and binaries under build/.
      #
      # Exclude build/ (host objects from another platform would be linked
      # against Linux objects) and worktrees/ (may hold root-owned files from
      # an earlier container run, which cp cannot stat as a non-root user).
      mkdir -p /work
      tar -C /src --exclude=./build --exclude=./worktrees -cf - . \
        | tar -C /work -xf -
      cd /work
      export TMPDIR=/work/build/tmp
      mkdir -p "$TMPDIR"

      echo "--- make (sanitizer build) ---"
      make -j"$(nproc)"

      if [ "$EMULATED" = "1" ]; then
        echo "--- make unit (SKIPPED: ASan does not run under qemu) ---"
      else
        echo "--- make unit ---"
        make unit
      fi

      echo "--- make integ ---"
      if [ "$EMULATED" = "1" ]; then
        make release
        NRHD_BIN=./build/nrhd-release make integ
      else
        make integ
      fi

      echo "--- release build + checksec ---"
      make release
      sh scripts/checksec.sh build/nrhd-release || true
    '
}

rc=0
case "$WHAT" in
  arm64) run_one arm64 || rc=1 ;;
  amd64) run_one amd64 || rc=1 ;;
  both)
    run_one arm64 || rc=1
    run_one amd64 || rc=1
    ;;
  *)
    printf 'usage: %s [arm64|amd64|both]\n' "$0" >&2
    exit 2
    ;;
esac

if [ "$rc" -ne 0 ]; then
  printf '\nOne or more architectures did not pass.\n'
fi
exit "$rc"
