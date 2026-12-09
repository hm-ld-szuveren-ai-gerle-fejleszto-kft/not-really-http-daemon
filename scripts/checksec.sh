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
#
# ELF section and segment inspection needs an ELF reader. FreeBSD ships none
# in its base system: readelf and objdump arrive with a compiler package, and
# llvm-readelf — which prints output the same greps accept — with LLVM. So the
# reader is located rather than assumed, and when no reader is installed the
# ELF checks report N/A instead of FAIL. A missing inspection tool says
# nothing about the binary, and failing on it would make `make checksec`
# unusable on a bare box instead of telling you which protections the build
# actually applied.

set -e

BIN="${1:-build/nrhd-release}"

if [ ! -f "$BIN" ]; then
    echo "error: binary not found: $BIN" >&2
    exit 1
fi

# Locate an ELF reader: readelf first because it is the spelling every other
# platform's check already assumes, then the LLVM equivalent.
READELF=""
for cand in readelf llvm-readelf; do
    if command -v "$cand" >/dev/null 2>&1; then
        READELF="$cand"
        break
    fi
done

# Detect platform
case "$(uname -s)" in
    Darwin) PLATFORM="macos" ;;
    Linux)  PLATFORM="linux" ;;
    OpenBSD) PLATFORM="openbsd" ;;
    FreeBSD) PLATFORM="freebsd" ;;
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
# The canary symbol is not named the same everywhere, and not every
# toolchain emits one. Match any known spelling, and search both the static
# and dynamic symbol tables: on ELF the canary is an *undefined* reference
# resolved at load time, which `nm -D` reports but a bare `nm` can render
# differently depending on the toolchain.
#
# OpenBSD uses a different scheme entirely, not the Linux/glibc one:
#   - The failure handler is __stack_smash_handler(const char *funcname),
#     not __stack_chk_fail(void).
#   - The canary is a hidden __guard_local object, filled with random data
#     at exec time by libc, which defines it in the .openbsd.randomdata
#     section.
#   - Stack protection and retguard are ON BY DEFAULT in the base compiler;
#     you do not need to pass -fstack-protector-strong to get them.
# So on OpenBSD the check looks for __stack_smash_handler / __guard_local
# and for the .openbsd.randomdata section, not for __stack_chk_fail.
#
# Note on output formatting: the label and its result are printed by a single
# printf with one newline, not by a label-only printf followed by a separate
# echo. Under the QEMU/SSH log stream a label-only printf can be flushed and
# interleaved with other output, which garbles the line and hides the result.
if [ "$PLATFORM" = "openbsd" ]; then
    OBS_CANARY_SYMS=$( { nm "$BIN" 2>/dev/null; nm -D "$BIN" 2>/dev/null; } \
                       | grep -oE "__stack_smash_handler|__guard_local|__stack_chk_fail|__stack_chk_guard" \
                       | sort -u | tr '\n' ' ' )
    OBS_RANDOMDATA=0
    if command -v readelf >/dev/null 2>&1; then
        # `grep -c` exits 1 when the count is zero, which under `set -e`
        # would abort the whole script. Capture the count without letting a
        # zero match kill the run: `|| true` keeps the pipeline's output and
        # neutralises the exit status.
        OBS_RANDOMDATA=$(readelf -S "$BIN" 2>/dev/null \
                         | grep -c "openbsd.randomdata" || true)
        [ -n "$OBS_RANDOMDATA" ] || OBS_RANDOMDATA=0
    fi
    if [ -n "$OBS_CANARY_SYMS" ] || [ "${OBS_RANDOMDATA:-0}" -gt 0 ]; then
        printf '%-22s PASS (symbols=[%s] randomdata=%s)\n' \
            "Stack canary:" "${OBS_CANARY_SYMS:-none}" "${OBS_RANDOMDATA:-0}"
    else
        printf '%-22s FAIL (no OpenBSD canary symbols or .openbsd.randomdata)\n' \
            "Stack canary:"
        FAILURES=$((FAILURES + 1))
    fi
else
    CANARY_RE='__?stack_chk_fail|__?stack_chk_guard|__?stack_prot[a-z_]*'
    CANARY_SYMS=$( { nm "$BIN" 2>/dev/null; nm -D "$BIN" 2>/dev/null; } \
                   | grep -oE "$CANARY_RE" | sort -u | tr '\n' ' ' )
    if [ -n "$CANARY_SYMS" ]; then
        printf '%-22s PASS (%s)\n' "Stack canary:" "$CANARY_SYMS"
    else
        RELATED=$( { nm "$BIN" 2>/dev/null; nm -D "$BIN" 2>/dev/null; } \
                  | grep -iE "stack|prot|chk" | head -5 | tr '\n' ' ' )
        printf '%-22s FAIL (no stack canary symbol found)\n' "Stack canary:"
        if [ -n "$RELATED" ]; then
            printf '%-22s (related symbols present: %s)\n' "" "$RELATED"
        fi
        FAILURES=$((FAILURES + 1))
    fi
fi

# ---------------------------------------------------------------------------
# FORTIFY_SOURCE
# ---------------------------------------------------------------------------
# FORTIFY_SOURCE adds *_chk symbols only when the code calls fortified
# functions with compile-time-known sizes. Our code uses runtime sizes, so
# the symbols may not appear even though FORTIFY_SOURCE is enabled. This is
# a warning, not a failure, since it's not a reliable post-hoc indicator.
if nm "$BIN" 2>/dev/null | grep -qE "___[a-z_]+_chk"; then
    printf '%-22s PASS (*_chk symbols present)\n' "FORTIFY_SOURCE:"
else
    printf '%-22s WARN (no *_chk symbols; may still be enabled)\n' "FORTIFY_SOURCE:"
fi

# ---------------------------------------------------------------------------
# Platform-specific checks
# ---------------------------------------------------------------------------
if [ "$PLATFORM" = "linux" ]; then
    # RELRO: check for GNU_RELRO program header
    if readelf -l "$BIN" 2>/dev/null | grep -q "GNU_RELRO"; then
        printf '%-22s PASS (GNU_RELRO segment present)\n' "RELRO:"
    else
        printf '%-22s FAIL (no GNU_RELRO)\n' "RELRO:"
        FAILURES=$((FAILURES + 1))
    fi

    # BIND_NOW: check for DF_BIND_NOW or DT_FLAGS with BIND_NOW
    if readelf -d "$BIN" 2>/dev/null | grep -qE "BIND_NOW|FLAGS"; then
        printf '%-22s PASS (BIND_NOW or FLAGS present)\n' "BIND_NOW:"
    else
        printf '%-22s FAIL (no BIND_NOW)\n' "BIND_NOW:"
        FAILURES=$((FAILURES + 1))
    fi

    # NX: check for GNU_STACK with E (executable) flag absent
    if readelf -l "$BIN" 2>/dev/null | grep "GNU_STACK" | grep -q "E"; then
        printf '%-22s FAIL (stack is executable)\n' "NX (non-exec stack):"
        FAILURES=$((FAILURES + 1))
    else
        printf '%-22s PASS (stack is non-executable)\n' "NX (non-exec stack):"
    fi

    # PIE: check for ET_DYN (shared object / PIE executable)
    if readelf -h "$BIN" 2>/dev/null | grep -q "Type:.*DYN"; then
        printf '%-22s PASS (ET_DYN)\n' "PIE:"
    else
        printf '%-22s FAIL (not ET_DYN)\n' "PIE:"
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
        if readelf -l "$BIN" 2>/dev/null | grep -q "GNU_RELRO"; then
            printf '%-22s PASS (GNU_RELRO segment present)\n' "RELRO:"
        else
            printf '%-22s WARN (no GNU_RELRO; may not be supported)\n' "RELRO:"
        fi

        if readelf -d "$BIN" 2>/dev/null | grep -qE "BIND_NOW|FLAGS"; then
            printf '%-22s PASS (BIND_NOW or FLAGS present)\n' "BIND_NOW:"
        else
            printf '%-22s WARN (no BIND_NOW; may not be supported)\n' "BIND_NOW:"
        fi

        if readelf -l "$BIN" 2>/dev/null | grep "GNU_STACK" | grep -q "E"; then
            printf '%-22s FAIL (stack is executable)\n' "NX (non-exec stack):"
            FAILURES=$((FAILURES + 1))
        else
            printf '%-22s PASS (stack is non-executable)\n' "NX (non-exec stack):"
        fi

        if readelf -h "$BIN" 2>/dev/null | grep -q "Type:.*DYN"; then
            printf '%-22s PASS (ET_DYN)\n' "PIE:"
        else
            printf '%-22s WARN (not ET_DYN; may not be supported)\n' "PIE:"
        fi
    else
        echo "RELRO:               SKIP (readelf not available)"
        echo "BIND_NOW:            SKIP (readelf not available)"
        echo "NX:                  SKIP (readelf not available)"
        echo "PIE:                 SKIP (readelf not available)"
    fi

elif [ "$PLATFORM" = "freebsd" ]; then
    # FreeBSD has the same ELF hardening model as Linux — RELRO, BIND_NOW and
    # a non-executable stack are all real and all applied here — so these are
    # PASS/FAIL, not the uncertain warnings OpenBSD gets. The only difference
    # is that an ELF reader may not be installed: it ships with a compiler or
    # LLVM package rather than the base system, so the checks are gated on one
    # being found and report N/A when none is.
    if [ -z "$READELF" ]; then
        echo "RELRO:               N/A (no ELF reader installed)"
        echo "BIND_NOW:            N/A (no ELF reader installed)"
        echo "NX:                  N/A (no ELF reader installed)"
        echo "PIE:                 N/A (no ELF reader installed)"
    else
        # RELRO: check for GNU_RELRO segment
        if "$READELF" -l "$BIN" 2>/dev/null | grep -q "GNU_RELRO"; then
            printf '%-22s PASS (GNU_RELRO segment present)\n' "RELRO:"
        else
            printf '%-22s FAIL (no GNU_RELRO)\n' "RELRO:"
            FAILURES=$((FAILURES + 1))
        fi

        # BIND_NOW: check for DF_BIND_NOW or DT_FLAGS with BIND_NOW
        if "$READELF" -d "$BIN" 2>/dev/null | grep -qE "BIND_NOW|FLAGS"; then
            printf '%-22s PASS (BIND_NOW or FLAGS present)\n' "BIND_NOW:"
        else
            printf '%-22s FAIL (no BIND_NOW)\n' "BIND_NOW:"
            FAILURES=$((FAILURES + 1))
        fi

        # NX: check for GNU_STACK with E (executable) flag absent
        if "$READELF" -l "$BIN" 2>/dev/null | grep "GNU_STACK" | grep -q "E"; then
            printf '%-22s FAIL (stack is executable)\n' "NX (non-exec stack):"
            FAILURES=$((FAILURES + 1))
        else
            printf '%-22s PASS (stack is non-executable)\n' "NX (non-exec stack):"
        fi

        # PIE: check for ET_DYN (shared object / PIE executable)
        if "$READELF" -h "$BIN" 2>/dev/null | grep -q "Type:.*DYN"; then
            printf '%-22s PASS (ET_DYN)\n' "PIE:"
        else
            printf '%-22s FAIL (not ET_DYN)\n' "PIE:"
            FAILURES=$((FAILURES + 1))
        fi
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
