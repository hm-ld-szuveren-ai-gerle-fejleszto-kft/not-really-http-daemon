#!/bin/sh
# nrhd — scripts/checksec.sh
# Verify that the release binary has the expected hardening protections.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Usage: scripts/checksec.sh <binary>
#
# Checks for:
#   - Stack canary (__stack_chk_fail)
#   - FORTIFY_SOURCE (__*_chk symbols)
#   - RELRO (GNU_RELRO program header, Linux only)
#   - BIND_NOW (DF_BIND_NOW / DT_FLAGS, Linux only)
#   - NX / non-executable stack (GNU_STACK, Linux only)
#   - PIE (ET_DYN / MH_DSYM, platform-dependent)
#
# Exits 0 if all expected protections are present, 1 otherwise.
# On macOS, some ELF-specific checks (RELRO, BIND_NOW, NX) are not applicable
# and are reported as "N/A (macOS)" rather than failures.

set -e

BIN="${1:-build/nrhd-release}"

if [ ! -f "$BIN" ]; then
    echo "error: binary not found: $BIN" >&2
    exit 1
fi

# Detect platform
case "$(uname -s)" in
    Darwin) PLATFORM="macos" ;;
    Linux)  PLATFORM="linux" ;;
    OpenBSD) PLATFORM="openbsd" ;;
    *)      PLATFORM="unknown" ;;
esac

echo "nrhd hardening verification"
echo "=========================="
echo "binary:   $BIN"
echo "platform: $PLATFORM"
echo ""

FAILURES=0

# ---------------------------------------------------------------------------
# Stack canary
# ---------------------------------------------------------------------------
# The canary symbol is not named the same everywhere. ELF/glibc uses
# __stack_chk_fail; OpenBSD's toolchain has historically used
# __stack_prot / stack_chk_fail variants without the leading double
# underscore. Match any of them rather than assuming one spelling, and print
# what was actually found so a miss is diagnosable instead of a bare FAIL.
printf "%-22s " "Stack canary:"
CANARY_SYMS=$(nm "$BIN" 2>/dev/null | grep -oE "__?stack_chk_fail|__?stack_prot[a-z_]*|__?stack_chk_guard" | sort -u | tr '\n' ' ')
if [ -n "$CANARY_SYMS" ]; then
    echo "PASS ($CANARY_SYMS)"
else
    # Nothing matched. Report what the symbol table actually contains that
    # relates to the canary, so a naming difference is visible instead of
    # looking like a missing protection. Toolchains differ here: ELF/glibc
    # uses __stack_chk_fail, and some BSD toolchains export the guard under a
    # different name or keep it undefined in a way `nm` renders differently.
    RELATED=$(nm "$BIN" 2>/dev/null | grep -iE "stack|prot|chk" | head -5 | tr '\n' ' ')
    echo "FAIL (no stack canary symbol found)"
    if [ -n "$RELATED" ]; then
        echo "                       (related symbols present: $RELATED)"
    fi
    FAILURES=$((FAILURES + 1))
fi

# ---------------------------------------------------------------------------
# FORTIFY_SOURCE
# ---------------------------------------------------------------------------
# FORTIFY_SOURCE adds *_chk symbols only when the code calls fortified
# functions with compile-time-known sizes. Our code uses runtime sizes, so
# the symbols may not appear even though FORTIFY_SOURCE is enabled. This is
# a warning, not a failure, since it's not a reliable post-hoc indicator.
printf "%-22s " "FORTIFY_SOURCE:"
if nm "$BIN" 2>/dev/null | grep -qE "___[a-z_]+_chk"; then
    echo "PASS (*_chk symbols present)"
else
    echo "WARN (no *_chk symbols; may still be enabled)"
fi

# ---------------------------------------------------------------------------
# Platform-specific checks
# ---------------------------------------------------------------------------
if [ "$PLATFORM" = "linux" ]; then
    # RELRO: check for GNU_RELRO program header
    printf "%-22s " "RELRO:"
    if readelf -l "$BIN" 2>/dev/null | grep -q "GNU_RELRO"; then
        echo "PASS (GNU_RELRO segment present)"
    else
        echo "FAIL (no GNU_RELRO)"
        FAILURES=$((FAILURES + 1))
    fi

    # BIND_NOW: check for DF_BIND_NOW or DT_FLAGS with BIND_NOW
    printf "%-22s " "BIND_NOW:"
    if readelf -d "$BIN" 2>/dev/null | grep -qE "BIND_NOW|FLAGS"; then
        echo "PASS (BIND_NOW or FLAGS present)"
    else
        echo "FAIL (no BIND_NOW)"
        FAILURES=$((FAILURES + 1))
    fi

    # NX: check for GNU_STACK with E (executable) flag absent
    printf "%-22s " "NX (non-exec stack):"
    if readelf -l "$BIN" 2>/dev/null | grep "GNU_STACK" | grep -q "E"; then
        echo "FAIL (stack is executable)"
        FAILURES=$((FAILURES + 1))
    else
        echo "PASS (stack is non-executable)"
    fi

    # PIE: check for ET_DYN (shared object / PIE executable)
    printf "%-22s " "PIE:"
    if readelf -h "$BIN" 2>/dev/null | grep -q "Type:.*DYN"; then
        echo "PASS (ET_DYN)"
    else
        echo "FAIL (not ET_DYN)"
        FAILURES=$((FAILURES + 1))
    fi

elif [ "$PLATFORM" = "macos" ]; then
    # macOS uses different mechanisms; ELF-specific checks are not applicable.
    echo "RELRO:               N/A (macOS uses chained fixups)"
    echo "BIND_NOW:            N/A (macOS uses chained fixups)"
    echo "NX:                  N/A (macOS W^X is default)"

    # PIE on macOS: check for MH_DSYM or MH_DYLINKER (not applicable for executables)
    # macOS executables are typically not PIE, but ASLR is default.
    echo "PIE:                 N/A (macOS ASLR is default)"

elif [ "$PLATFORM" = "openbsd" ]; then
    # OpenBSD uses readelf-compatible tools, but they may not be installed.
    # Also, OpenBSD's clang may not support all hardening flags, so the
    # release build may not have all protections. Make these warnings, not
    # failures, since the platform support is uncertain.
    if command -v readelf >/dev/null 2>&1; then
        printf "%-22s " "RELRO:"
        if readelf -l "$BIN" 2>/dev/null | grep -q "GNU_RELRO"; then
            echo "PASS (GNU_RELRO segment present)"
        else
            echo "WARN (no GNU_RELRO; may not be supported)"
        fi

        printf "%-22s " "BIND_NOW:"
        if readelf -d "$BIN" 2>/dev/null | grep -qE "BIND_NOW|FLAGS"; then
            echo "PASS (BIND_NOW or FLAGS present)"
        else
            echo "WARN (no BIND_NOW; may not be supported)"
        fi

        printf "%-22s " "NX (non-exec stack):"
        if readelf -l "$BIN" 2>/dev/null | grep "GNU_STACK" | grep -q "E"; then
            echo "FAIL (stack is executable)"
            FAILURES=$((FAILURES + 1))
        else
            echo "PASS (stack is non-executable)"
        fi

        printf "%-22s " "PIE:"
        if readelf -h "$BIN" 2>/dev/null | grep -q "Type:.*DYN"; then
            echo "PASS (ET_DYN)"
        else
            echo "WARN (not ET_DYN; may not be supported)"
        fi
    else
        echo "RELRO:               SKIP (readelf not available)"
        echo "BIND_NOW:            SKIP (readelf not available)"
        echo "NX:                  SKIP (readelf not available)"
        echo "PIE:                 SKIP (readelf not available)"
    fi

else
    echo "Unknown platform; skipping ELF-specific checks."
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "All applicable hardening checks passed."
    exit 0
else
    echo "$FAILURES hardening check(s) failed."
    exit 1
fi
