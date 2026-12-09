# nrhd — static autoindex HTTP server
# SPDX-License-Identifier: AGPL-3.0-or-later

# ---------------------------------------------------------------------------
# Toolchain selection
#
# An explicit CC is never overridden: a CC=... on the command line or in the
# environment is a statement of intent, so the selection below only fires when
# CC still holds its default value.
#
# On FreeBSD the default `cc` is the base compiler, and it does ship a
# compiler-rt with an ASan runtime, so it works. The ports LLVM is preferred
# where installed because its compiler-rt is the one kept in step with the
# LLVM release rather than with the base system's, and a sanitizer runtime
# that disagrees with the compiler it instruments is a way to lose a real
# bug report.
#
# This is a preference, not a requirement: the build never asks for llvm19 and
# a tree without it builds and tests with base clang. The path is probed
# rather than the OS named, so the rule follows the toolchain and needs no
# per-platform branch.
# ---------------------------------------------------------------------------
ifeq ($(origin CC),default)
LLVM19_CLANG := $(wildcard /usr/local/llvm19/bin/clang)
ifneq ($(LLVM19_CLANG),)
CC := $(LLVM19_CLANG)
endif
endif

CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude -Ithird_party

# Pthreads: on macOS and with glibc 2.34+ libpthread is folded into libc and
# -lpthread is a no-op, but OpenBSD (and older glibc) require it explicitly.
# Detect availability rather than hard-coding a platform branch, so a target
# without a separate pthread library still links.
PTHREAD_LIB := $(shell $(CC) -pthread -print-file-name=libpthread.so 2>/dev/null)
ifeq ($(PTHREAD_LIB),)
PTHREAD_LIB := $(shell $(CC) -pthread -print-file-name=libpthread.a 2>/dev/null)
endif
ifneq ($(PTHREAD_LIB),)
ifneq ($(PTHREAD_LIB),libpthread.so)
ifneq ($(PTHREAD_LIB),libpthread.a)
LDFLAGS ?= -lz -lpthread
endif
endif
endif
ifeq ($(LDFLAGS),)
LDFLAGS ?= -lz
endif

# ---------------------------------------------------------------------------
# libcurl (markdown rendering backend)
#
# The /md/ endpoint talks to `pandoc server` over loopback HTTP. libcurl is
# used for that one request rather than hand-rolling a client, which keeps the
# timeout, redirect, and error-handling semantics well-tested. It is detected
# rather than assumed, so a tree without it still builds everything except the
# markdown feature.
#
# NRHD_HAVE_CURL=0 forces the feature off; =1 forces it on (and fails the
# build if libcurl is genuinely missing) for CI, where a silent skip would
# hide a broken integration.
# ---------------------------------------------------------------------------
CURL_CFLAGS := $(shell curl-config --cflags 2>/dev/null)
CURL_LIBS   := $(shell curl-config --libs 2>/dev/null)
ifeq ($(CURL_LIBS),)
CURL_LIBS := -lcurl
endif

# Probe by compiling a tiny program.
#
# The trap: a '#' inside $(shell ...) starts a make comment and truncates the
# rest of the function call, yielding "unterminated call to function
# `shell'". The probe source needs '#include', so the '#' is written as the
# octal escape \043 and printf expands it. That keeps the source out of make's
# comment syntax without any string surgery.
#
# The second attempt adds /usr/local/include: OpenBSD's ports tree installs
# libcurl headers there and the base clang does not search that directory by
# default, so a plain probe fails even though the library is present.
#
# The probe must test LINKING, not just compiling. Compiling proves the header
# was found; linking proves -lcurl resolves. On OpenBSD the curl package ships
# libcurl.so.26.37 with no libcurl.so symlink, so a compile-only probe reports
# "yes" and the build then fails at link time with "unable to find library
# -lcurl". Testing the link catches that and correctly falls back to the
# subprocess renderer instead of producing a binary that will not build.
curl_probe := $(shell printf '\043include <curl/curl.h>\nint main(void){return 0;}\n' \
                 > /tmp/nrhd_curl_probe.c 2>/dev/null; \
                 $(CC) $(CURL_CFLAGS) $(CURL_LIBS) /tmp/nrhd_curl_probe.c -o /dev/null 2>/dev/null \
                 && echo yes \
                 || { $(CC) $(CURL_CFLAGS) -I/usr/local/include \
                       -L/usr/local/lib -lcurl /tmp/nrhd_curl_probe.c -o /dev/null 2>/dev/null \
                      && echo yes || echo no; })

ifeq ($(NRHD_HAVE_CURL),1)
  ifneq ($(curl_probe),yes)
    $(error NRHD_HAVE_CURL=1 but libcurl headers are not available)
  endif
  HAVE_CURL := 1
else ifeq ($(NRHD_HAVE_CURL),0)
  HAVE_CURL := 0
else
  # curl_probe echoes "yes"/"no"; normalise it to 1/0 so the ifeq below
  # matches. Comparing the probe's output directly against 1 would never
  # match, and the curl support would stay off even when the probe said yes.
  ifeq ($(curl_probe),yes)
    HAVE_CURL := 1
  else
    HAVE_CURL := 0
  endif
endif

ifeq ($(HAVE_CURL),1)
  # If the default include path did not find curl/curl.h but /usr/local/include
  # did (OpenBSD ports layout), the real build needs the same -I.
  ifneq ($(shell $(CC) $(CURL_CFLAGS) -E -include curl/curl.h /dev/null >/dev/null 2>&1 && echo yes),yes)
    CURL_CFLAGS += -I/usr/local/include
  endif
  CFLAGS  += $(CURL_CFLAGS) -DNRHD_HAVE_CURL=1 -Ithird_party/cJSON
  LDFLAGS += $(CURL_LIBS)
endif

# ---------------------------------------------------------------------------
# Sanitizer configuration
#
# ASan + UBSan are always on in the default build. TSan is a separate opt-in
# mode because it is mutually exclusive with ASan. FORTIFY_SOURCE is disabled
# in sanitizer builds because ASan already covers those cases and keeping both
# creates contradictory instrumentation.
#
# OpenBSD's clang does not support -fsanitize=address, so sanitizers are
# disabled on that platform. The release build (hardened, no sanitizers) still
# works and is tested on OpenBSD.
#
# OpenBSD stack protection notes:
#   - Stack protection and retguard are ON BY DEFAULT in the base compiler.
#   - OpenBSD uses __stack_smash_handler(const char *funcname), not
#     __stack_chk_fail(void).
#   - The canary is a hidden __guard_local object in .openbsd.randomdata.
#   - -fstack-protector-strong is still passed (harmless, and makes the
#     intent explicit), but the protection is already there.
# ---------------------------------------------------------------------------

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),OpenBSD)
SAN_CFLAGS   :=
SAN_LDFLAGS  :=
else
SAN_CFLAGS   := -fsanitize=address,undefined -fno-omit-frame-pointer -g
SAN_LDFLAGS  := -fsanitize=address,undefined
endif

# Suppressions for known-benign reports (zlib internals, etc.).
SAN_SUPPRESSIONS := sanitizer_suppressions.txt

# UBSan: recover so it reports and continues; halt on fatal errors.
# Integer overflow is enabled with suppressions for known-benign sites.
UBSAN_FLAGS  := -fsanitize-recover=all -fno-sanitize-recover=undefined

# TSan is mutually exclusive with ASan; it gets its own build mode.
TSAN_CFLAGS  := -fsanitize=thread -fno-omit-frame-pointer -g
TSAN_LDFLAGS := -fsanitize=thread

# Fuzzing: libFuzzer via clang. Apple clang does not ship the libFuzzer
# runtime; Homebrew LLVM does. On Ubuntu CI, clang is installed via apt.
# Prefer Homebrew LLVM if present, then clang in PATH, then fall back to CC
# (which will fail on GCC, but that's acceptable for non-fuzz builds).
FUZZ_CC := $(shell \
	if [ -x /opt/homebrew/opt/llvm/bin/clang ]; then \
		echo /opt/homebrew/opt/llvm/bin/clang; \
	elif command -v clang >/dev/null 2>&1; then \
		echo clang; \
	else \
		echo $(CC); \
	fi)

# ---------------------------------------------------------------------------
# Fuzz sanitizer probes
#
# Which -fsanitize= components a toolchain accepts varies wildly, and the
# combination that used to be hard-coded (fuzzer,address,undefined) is not
# available on every target:
#
#   - OpenBSD's base clang rejects every -fsanitize= component, including
#     -fsanitize=fuzzer, so the old line made `make fuzz` fail outright
#     instead of degrading.
#   - Apple clang has no libFuzzer runtime.
#   - Older GCC has no -fsanitize=fuzzer at all.
#
# So each component is probed independently and the flag set is assembled from
# only what the compiler actually accepts. A component that is missing is
# dropped, not fatal: a target built without ASan still finds crashes, it just
# reports them as signals instead of sanitizer diagnostics.
#
# The probes LINK rather than compile, because -fsanitize=fuzzer is accepted
# at compile time by some toolchains and rejected at link time by others.
#
# These probes do not pass -Werror, so a source without a trailing newline
# survives them (that was never the failure here). They are switched to the
# same newline-terminated printf as try_flag anyway, so every probe in this
# file writes its source the same way and one cannot be "fixed" by an edit
# that silently misses the others.
# ---------------------------------------------------------------------------
try_fuzz_flag = $(shell printf 'int main(void){char b[8];b[0]=0;return b[0];}\n' \
           > /tmp/nrhd_fuzzprobe.c && \
           $(FUZZ_CC) $(1) /tmp/nrhd_fuzzprobe.c -o /dev/null \
           2>/dev/null && echo yes || echo no)

FUZZ_HAVE_FUZZER := $(call try_fuzz_flag,-fsanitize=fuzzer)
FUZZ_HAVE_ASAN   := $(call try_fuzz_flag,-fsanitize=address)
FUZZ_HAVE_UBSAN  := $(call try_fuzz_flag,-fsanitize=undefined)

# Assemble the sanitizer list from the components that survived the probes.
FUZZ_SANITIZERS :=
ifneq ($(FUZZ_HAVE_FUZZER),yes)
FUZZ_HAVE_FUZZER := 0
endif
ifneq ($(FUZZ_HAVE_ASAN),yes)
FUZZ_HAVE_ASAN := 0
endif
ifneq ($(FUZZ_HAVE_UBSAN),yes)
FUZZ_HAVE_UBSAN := 0
endif
ifeq ($(FUZZ_HAVE_ASAN),1)
FUZZ_SANITIZERS += address
endif
ifeq ($(FUZZ_HAVE_UBSAN),1)
FUZZ_SANITIZERS += undefined
endif

# libFuzzer drives the harness itself. Without it there is no mutation engine,
# so the harnesses link against tests/fuzz/fuzz_driver.c instead: a small
# main() that reads one file and calls the same LLVMFuzzerTestOneInput(). The
# harness logic is unchanged either way, so a target built this way still
# finds crashes — it just cannot steer the mutation, and scripts/fuzz.sh
# drives it from the committed corpus.
ifeq ($(FUZZ_HAVE_FUZZER),1)
FUZZ_DRIVER :=
FUZZ_SANITIZERS += fuzzer
else
FUZZ_DRIVER := tests/fuzz/fuzz_driver.c
endif

# Join the surviving components into one -fsanitize= list, or leave it empty
# when the toolchain accepts none of them.
ifeq ($(FUZZ_SANITIZERS),)
FUZZ_CFLAGS  := -fno-omit-frame-pointer -g
FUZZ_LDFLAGS :=
else
FUZZ_CFLAGS  := -fsanitize=$(FUZZ_SANITIZERS) -fno-omit-frame-pointer -g
FUZZ_LDFLAGS := -fsanitize=$(FUZZ_SANITIZERS)
endif

# ---------------------------------------------------------------------------
# Hardening flags (release build)
#
# Applied with per-platform guards where a flag is unsupported. The Makefile
# probes each flag and records what the toolchain accepts.
# ---------------------------------------------------------------------------

HARDEN_CFLAGS := -fstack-protector-strong -fstack-clash-protection -fcf-protection=full
HARDEN_LDFLAGS := -Wl,-z,relro -Wl,-z,now -pie -fPIE

# FORTIFY_SOURCE: =2 for portability, =3 where the toolchain supports it.
# Probed below; disabled in sanitizer builds.
FORTIFY_CFLAGS := -D_FORTIFY_SOURCE=2

# ---------------------------------------------------------------------------
# Flag detection
#
# Test each hardening flag and record what the toolchain accepts. Unsupported
# flags are skipped with a note rather than failing the build.
# ---------------------------------------------------------------------------

# Probe: does the compiler accept a flag *under the same -Werror the real
# build uses*? A flag that clang silently drops with a warning passes a
# permissive probe but then fails the build, so the probe must be strict.
#
# The probe source deliberately contains a local array that is written to.
# With a trivial `int main(void){return 0;}` there are no address-taken
# locals, so -fstack-protector-strong emits no canary and clang can report
# the flag as unused — a false negative that would drop real protection.
# The array must be *used* as well as declared: a declared-but-unused local
# trips -Wunused-variable under -Werror and would fail every probe.
#
# The trailing \n is not cosmetic. clang diagnoses a source file that does
# not end in a newline with -Wnewline-eof, and this probe compiles under the
# same -Werror the real build uses, so a missing newline turns every single
# probe into a "no" — silently dropping stack protection, stack-clash
# protection and _FORTIFY_SOURCE from the release build and shipping a
# "hardened" binary that carries none of them. That is exactly what
# happened here: every probe answered no and the hardening list quietly
# reduced to -fPIE. printf is used for every probe rather than echo because
# only printf's \n is a guaranteed newline across shells.
try_flag = $(shell printf 'int main(void){char b[64];b[0]=0;return b[0];}\n' \
           > /tmp/nrhd_probe.c && \
           $(CC) -std=c99 -Wall -Wextra -Werror -Wpedantic $(1) \
           -c /tmp/nrhd_probe.c -o /dev/null 2>/dev/null && echo yes || echo no)

# Each hardening CFLAG is probed and filtered individually. Probing them as a
# group (as an earlier draft did) couples their fates: one unsupported flag
# would silently drop the others along with it.
HAVE_STACK_PROT := $(call try_flag,-fstack-protector-strong)
ifeq ($(HAVE_STACK_PROT),no)
HARDEN_CFLAGS := $(filter-out -fstack-protector-strong,$(HARDEN_CFLAGS))
endif

# Stack clash protection
HAVE_STACK_CLASH := $(call try_flag,-fstack-clash-protection)
ifeq ($(HAVE_STACK_CLASH),no)
HARDEN_CFLAGS := $(filter-out -fstack-clash-protection,$(HARDEN_CFLAGS))
endif

# Control flow protection
HAVE_CF_PROT := $(call try_flag,-fcf-protection=full)
ifeq ($(HAVE_CF_PROT),no)
HARDEN_CFLAGS := $(filter-out -fcf-protection=full,$(HARDEN_CFLAGS))
endif

# FORTIFY_SOURCE: try =3 first, fall back to =2
HAVE_FORTIFY3 := $(call try_flag,-D_FORTIFY_SOURCE=3)
ifeq ($(HAVE_FORTIFY3),yes)
FORTIFY_CFLAGS := -D_FORTIFY_SOURCE=3
else
HAVE_FORTIFY2 := $(call try_flag,-D_FORTIFY_SOURCE=2)
ifeq ($(HAVE_FORTIFY2),yes)
FORTIFY_CFLAGS := -D_FORTIFY_SOURCE=2
else
FORTIFY_CFLAGS :=
endif
endif

# RELRO and NOW are linker flags; probe them by attempting a link, not a
# compile, and build the flag list explicitly rather than filtering it, so a
# substring match cannot mangle the remaining flags.
#
# printf rather than echo, for the same reason: whether the probe source ends
# up with the newline clang wants should not depend on how the shell
# substituted for happens to treat echo. These three do not compile under
# -Werror, so a missing newline has been harmless here, but relying on that
# is exactly how the compile probes above came to fail unnoticed.
RELRO_FLAG := $(shell printf 'int main(void){return 0;}\n' > /tmp/nrhd_probe.c && \
                $(CC) -std=c99 -o /dev/null /tmp/nrhd_probe.c -Wl,-z,relro 2>/dev/null \
                && echo -Wl,-z,relro || echo)
NOW_FLAG := $(shell printf 'int main(void){return 0;}\n' > /tmp/nrhd_probe.c && \
              $(CC) -std=c99 -o /dev/null /tmp/nrhd_probe.c -Wl,-z,now 2>/dev/null \
              && echo -Wl,-z,now || echo)
PIE_FLAG := $(shell printf 'int main(void){char b[8];b[0]=0;return b[0];}\n' > /tmp/nrhd_probe.c && \
              $(CC) -std=c99 -Wall -Wextra -Werror -Wpedantic -o /dev/null /tmp/nrhd_probe.c -pie 2>/dev/null \
              && echo -pie || echo)

HARDEN_LDFLAGS := $(RELRO_FLAG) $(NOW_FLAG) $(PIE_FLAG) -fPIE

#
# -fPIE must be a *compile* flag, not merely a link flag. Compiling the
# objects without it and then linking with -pie makes the linker reject them:
#   "relocation R_X86_64_32 against `.rodata' can not be used when making a
#    PIE object; recompile with -fPIE"
# That is exactly what broke the release build on Linux. Append the position-
# independent compile flag whenever the linker will produce a PIE, so object
# code and link mode agree. On targets where -pie is a no-op this is still
# correct: -fPIE yields position-independent code either way.
#
ifeq ($(PIE_FLAG),-pie)
HARDEN_CFLAGS += -fPIE
endif

# ---------------------------------------------------------------------------
# Build targets
# ---------------------------------------------------------------------------

BIN        := build/nrhd
SRC        := $(wildcard src/*.c)
OBJ        := $(SRC:src/%.c=build/%.o)
TESTBIN    := build/unit
INTEG      := tests/run.sh

# Vendored third-party sources. cJSON is compiled from third_party/ so the
# tree builds with no package manager; libcurl stays a system library because
# it is large and every platform ships it.
CJSON_SRC  := third_party/cJSON/cJSON.c
CJSON_OBJ  := build/cJSON.o

# Sanitizer build (default)
SAN_OBJ     := $(SRC:src/%.c=build/san_%.o) $(CJSON_OBJ)
SAN_BIN     := build/nrhd-san
SAN_TESTBIN := build/unit-san

# TSan build
TSAN_OBJ     := $(SRC:src/%.c=build/tsan_%.o) build/tsan_cJSON.o
TSAN_BIN     := build/nrhd-tsan
TSAN_TESTBIN := build/unit-tsan

# Release build (hardened, no sanitizers)
REL_OBJ     := $(SRC:src/%.c=build/rel_%.o) build/rel_cJSON.o
REL_BIN     := build/nrhd-release
REL_TESTBIN := build/unit-release

# Valgrind run configuration. VALGRIND is empty when the tool is absent; every
# target that needs it checks for that and says what to install rather than
# failing with "command not found". The wrapper lives under build/ so it is
# cleaned with the tree and never committed.
VALGRIND        := $(shell command -v valgrind 2>/dev/null)
VG_SUPPRESSIONS  := scripts/valgrind.supp
VALGRIND_WRAPPER := build/nrhd-under-valgrind.sh
# A separate port from the default, so a `make check` still running on 18080
# and a Valgrind run started from another shell do not collide.
VG_TEST_PORT    := 18081

# Fuzz build
# The fuzz objects must be compiled with the same compiler as the link, or
# the ASan runtime versions won't match (Apple clang vs brew llvm).
FUZZ_SRC    := tests/fuzz/http_fuzz.c
FUZZ_BIN   := build/fuzz-http
FUZZ_OBJ   := $(SRC:src/%.c=build/fuzz_%.o) build/fuzz_cJSON.o

# Second target: the configuration parser. Separate binary because the
# corpora and seeds are unrelated, and separate so a crash in one does not
# hide progress in the other.
FUZZ_CFG_SRC := tests/fuzz/config_fuzz.c
FUZZ_CFG_BIN := build/fuzz-config

# Third target: the string utilities (percent-decoding, dot-segment removal,
# NFC normalisation, size/duration parsing, glob matching, HTML escaping).
# These are the pure functions the security boundary leans on.
FUZZ_UTIL_SRC := tests/fuzz/util_fuzz.c
FUZZ_UTIL_BIN := build/fuzz-util

# Corpus-driven mutation fuzzer. Built only when the toolchain has no
# libFuzzer (FUZZ_DRIVER is set), because with libFuzzer present the harness
# binaries already carry their own mutation engine and this one would be
# redundant. See tests/fuzz/corpus_fuzz.c.
CORPUS_FUZZ_SRC := tests/fuzz/corpus_fuzz.c
CORPUS_FUZZ_BIN := build/corpus-fuzz

.PHONY: all check clean test unit integ help asan ubsan tsan release fuzz leaks valgrind checksec corpus-fuzz

all: $(BIN)

# ---------------------------------------------------------------------------
# Default build: ASan + UBSan always on
# ---------------------------------------------------------------------------

$(BIN): $(SAN_OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -o $@ $(SAN_OBJ) $(LDFLAGS) $(SAN_LDFLAGS)

# cJSON is vendored and compiled once per build mode. It cannot share a single
# object across modes: an object compiled with -fsanitize=address carries an
# __asan.module_ctor and references __asan_init, so linking it into a
# sanitizer-free release binary fails with undefined __asan symbols. Each mode
# therefore gets its own, compiled with that mode's flags.
#
# cJSON is NOT held to the project's -Werror / -Wpedantic policy: cJSON 1.7
# uses sprintf(), which macOS marks deprecated, and -Werror would turn that
# into a build failure for code we do not maintain. Warnings are still shown;
# they just do not stop the build. This is the standard treatment for
# vendored dependencies.
CJSON_CFLAGS := -std=c99 -O2 -Iinclude -Ithird_party -Wno-deprecated-declarations

$(CJSON_OBJ): $(CJSON_SRC) third_party/cJSON/cJSON.h
	@mkdir -p build
	$(CC) $(CJSON_CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -c $< -o $@

build/rel_cJSON.o: $(CJSON_SRC) third_party/cJSON/cJSON.h
	@mkdir -p build
	$(CC) $(CJSON_CFLAGS) $(FORTIFY_CFLAGS) $(HARDEN_CFLAGS) -c $< -o $@

build/tsan_cJSON.o: $(CJSON_SRC) third_party/cJSON/cJSON.h
	@mkdir -p build
	$(CC) $(CJSON_CFLAGS) $(TSAN_CFLAGS) -c $< -o $@

build/fuzz_cJSON.o: $(CJSON_SRC) third_party/cJSON/cJSON.h
	@mkdir -p build
	$(FUZZ_CC) $(CJSON_CFLAGS) $(FUZZ_CFLAGS) -c $< -o $@

build/san_%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -c $< -o $@

# Unit harness links everything except main.o so it can call internals.
$(SAN_TESTBIN): $(filter-out build/san_main.o, $(SAN_OBJ)) tests/unit.c include/nrhd/nrhd.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -o $@ $(filter-out build/san_main.o, $(SAN_OBJ)) tests/unit.c $(LDFLAGS) $(SAN_LDFLAGS)

# ASan's leak detector is not present on every platform. Linux has it, but
# neither macOS arm64 nor FreeBSD does: on those, passing detect_leaks=1 makes
# ASan print "detect_leaks is not supported on this platform" and abort, so
# the server dies before it serves and the integration suite reports a wall
# of skips instead of results. That is worse than no leak checking at all,
# because it looks like a test failure and hides the fact that nothing ran.
#
# Which platforms have it is a moving target — it has been added to some
# non-Linux targets and withdrawn from others — so instead of branching on
# the name from `uname` (a third branch for every new port) this asks the
# compiler's ASan directly: build a trivial ASan binary, run it with the
# option set, and include detect_leaks=1 only if the run exits cleanly. The
# probe costs one small compile and run per make invocation, which is
# cheaper than a maintainer rediscovering the abort.
#
# The probe starts at "yes" and only turns to "no" once an ASan binary has
# actually run and refused. If the probe cannot be built at all — no writable
# temp directory, or a toolchain with no ASan runtime, in which case the real
# build fails for a louder reason — it keeps the option rather than quietly
# reporting a capability the probe never tested for.
#
# Leaks on the platforms that answer "no" are still detectable: run
# `make valgrind` there, which uses Valgrind against the release binary.
# ---------------------------------------------------------------------------
ASAN_LEAKS := $(shell p=$$(mktemp "$${TMPDIR:-/tmp}/nrhd_leakprobe.XXXXXX" 2>/dev/null); \
               r=yes; \
               if printf 'int main(void){return 0;}\n' > "$$p.c" 2>/dev/null && \
                  $(CC) -fsanitize=address -g -o "$$p" "$$p.c" >/dev/null 2>&1; then \
                 ASAN_OPTIONS=detect_leaks=1 "$$p" >/dev/null 2>&1 || r=no; \
               fi; \
               rm -f "$$p" "$$p.c"; \
               echo "$$r")
ifeq ($(ASAN_LEAKS),yes)
SAN_ASAN_OPTS := detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1
else
SAN_ASAN_OPTS := halt_on_error=1:abort_on_error=1:symbolize=1
endif

unit: $(SAN_TESTBIN)
	ASAN_OPTIONS=$(SAN_ASAN_OPTS) \
	UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 \
	LSAN_OPTIONS=suppressions=$(SAN_SUPPRESSIONS) \
	./$(SAN_TESTBIN)

integ: $(BIN)
	sh $(INTEG)

check: all unit integ

# ---------------------------------------------------------------------------
# TSan build (separate opt-in mode)
# ---------------------------------------------------------------------------

tsan: $(TSAN_BIN) $(TSAN_TESTBIN)
	./$(TSAN_TESTBIN)

$(TSAN_BIN): $(TSAN_OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) $(TSAN_CFLAGS) -o $@ $(TSAN_OBJ) $(LDFLAGS) $(TSAN_LDFLAGS)

build/tsan_%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(TSAN_CFLAGS) -c $< -o $@

$(TSAN_TESTBIN): $(filter-out build/tsan_main.o, $(TSAN_OBJ)) tests/unit.c include/nrhd/nrhd.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(TSAN_CFLAGS) -o $@ $(filter-out build/tsan_main.o, $(TSAN_OBJ)) tests/unit.c $(LDFLAGS) $(TSAN_LDFLAGS)

# ---------------------------------------------------------------------------
# Release build (hardened, no sanitizers)
# ---------------------------------------------------------------------------

release: $(REL_BIN)
	@echo ""
	@echo "hardening applied to this build:"
	@echo "  CFLAGS : $(HARDEN_CFLAGS) $(FORTIFY_CFLAGS)"
	@echo "  LDFLAGS: $(HARDEN_LDFLAGS)"
	@echo "(run 'make checksec' to verify the resulting binary)"
	@echo ""

$(REL_BIN): $(REL_OBJ)
	@mkdir -p build
	@# -Wno-unused-command-line-argument: the hardening link flags are probed
	@# before use, but some are no-ops on particular targets (macOS ignores
	@# -pie and links PIE by default). A no-op flag draws a warning, and
	@# CFLAGS carries -Werror, which would turn that warning into a build
	@# failure. The flag is genuinely supported by the toolchain; only its
	@# effect on this target is nil, so downgrade just this warning.
	$(CC) $(CFLAGS) -Wno-unused-command-line-argument \
	       $(FORTIFY_CFLAGS) $(HARDEN_CFLAGS) -o $@ $(REL_OBJ) \
	       $(LDFLAGS) $(HARDEN_LDFLAGS)

build/rel_%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(FORTIFY_CFLAGS) $(HARDEN_CFLAGS) -c $< -o $@

# The unit harness against the release objects. `make valgrind` runs these
# checks under Valgrind as well as under ASan, because the two find
# different things: ASan catches out-of-bounds accesses Valgrind does not
# model, and Valgrind catches leaks and uninitialised reads ASan on this
# target cannot.
$(REL_TESTBIN): $(filter-out build/rel_main.o, $(REL_OBJ)) tests/unit.c include/nrhd/nrhd.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Wno-unused-command-line-argument \
	       $(FORTIFY_CFLAGS) $(HARDEN_CFLAGS) -o $@ \
	       $(filter-out build/rel_main.o, $(REL_OBJ)) tests/unit.c \
	       $(LDFLAGS) $(HARDEN_LDFLAGS)

# ---------------------------------------------------------------------------
# Fuzz build
# ---------------------------------------------------------------------------

fuzz: $(FUZZ_BIN) $(FUZZ_CFG_BIN) $(FUZZ_UTIL_BIN) $(CORPUS_FUZZ_BIN)

$(FUZZ_BIN): $(FUZZ_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ))
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -o $@ $(FUZZ_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ)) $(LDFLAGS) $(FUZZ_LDFLAGS)

$(FUZZ_CFG_BIN): $(FUZZ_CFG_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ))
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -o $@ $(FUZZ_CFG_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ)) $(LDFLAGS) $(FUZZ_LDFLAGS)

$(FUZZ_UTIL_BIN): $(FUZZ_UTIL_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ))
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -o $@ $(FUZZ_UTIL_SRC) $(FUZZ_DRIVER) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ)) $(LDFLAGS) $(FUZZ_LDFLAGS)

build/fuzz_%.o: src/%.c
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -c $< -o $@

# The corpus fuzzer is a plain host tool: it drives the harness binaries, so it
# is compiled with the base compiler and no sanitizer flags. It is only built
# when the toolchain lacks libFuzzer; with libFuzzer present the harnesses
# carry their own engine and this target is a no-op.
corpus-fuzz: $(CORPUS_FUZZ_BIN)

$(CORPUS_FUZZ_BIN): $(CORPUS_FUZZ_SRC)
	@mkdir -p build
	$(CC) -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 \
	       -o $@ $(CORPUS_FUZZ_SRC)

# ---------------------------------------------------------------------------
# Leak detection
# ---------------------------------------------------------------------------

# Leak detection has two independent implementations, and which one applies is
# a property of the platform's ASan rather than of the OS name — see the
# ASAN_LEAKS probe above.
#
#   ASan's leak detector  — free, in-process, but absent on macOS arm64 and on
#                            FreeBSD, where it aborts instead of reporting.
#   Valgrind               — a full malloc/free checker, and the only option
#                            on the platforms without a leak detector.
#
# `make leaks` therefore runs whichever one this toolchain actually has, and
# says so rather than printing a note about leaks(1) and doing nothing.
#
# The prerequisite is conditional because the two branches consume different
# binaries: the ASan branch runs the sanitized build, the Valgrind branch
# builds the release one through its own target. Depending on both would make
# `make leaks` compile a binary it never runs on the platforms that have no
# leak detector.
LEAKS_DEPS :=
ifeq ($(ASAN_LEAKS),yes)
LEAKS_DEPS := $(BIN)
endif

leaks: $(LEAKS_DEPS)
ifeq ($(ASAN_LEAKS),yes)
	@echo "Running integration suite with ASan leak detection..."
	@ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1 sh $(INTEG)
else
ifeq ($(VALGRIND),)
	@echo "no leak detector available on this target."
	@echo "ASan's leak detector is not supported here, and Valgrind is not installed."
	@echo "Install Valgrind and re-run, e.g. on FreeBSD:  pkg install valgrind"
	@exit 0
else
	@$(MAKE) --no-print-directory valgrind
endif
endif

# ---------------------------------------------------------------------------
# Valgrind
# ---------------------------------------------------------------------------

# Valgrind checks the *release* binary, never the sanitized default build.
# The two cannot be mixed: an ASan-instrumented binary under Valgrind has its
# own allocator and shadow memory, and Valgrind sees none of it, so the run
# reports nothing useful while looking like it passed.
#
# --error-exitcode=9 turns "Valgrind found something" into a non-zero status
# the suite can fail on. Without it Valgrind reports and exits 0, and a leak
# would be invisible in CI.
#
# The suite is driven through a generated wrapper rather than by handing
# Valgrind the binary as NRHD_BIN: tests/run.sh invokes "$BIN" with the
# server's own arguments, so BIN must stay the program. The wrapper hard-codes
# the release path and inserts `--`, because Valgrind reads its first
# non-option argument as the program to run.
#
# Known-benign third-party reports are suppressed from scripts/valgrind.supp,
# mirroring sanitizer_suppressions.txt for the ASan side.
# Valgrind is absent on some targets (macOS arm64 has no installable Valgrind).
# Guard before the recipe so the target says what is wrong and exits cleanly
# instead of failing inside the suite with "valgrind: not found".
ifeq ($(VALGRIND),)
valgrind:
	@echo "valgrind is not installed on this target."
	@echo "On macOS arm64 Homebrew's valgrind formula is Linux-only, so there"
	@echo "is nothing to install here; use 'make leaks' where a leak detector"
	@echo "exists, or run on a platform that has Valgrind (FreeBSD, Linux)."
else
valgrind: release $(REL_TESTBIN)
	@mkdir -p $(dir $(VALGRIND_WRAPPER))
	@printf '%s\n' '#!/bin/sh' \
	       'exec valgrind --error-exitcode=9 --leak-check=full --errors-for-leak-kinds=definite --suppressions=$(VG_SUPPRESSIONS) -- $(abspath $(REL_BIN)) "$$@"' \
	       > $(VALGRIND_WRAPPER)
	@chmod +x $(VALGRIND_WRAPPER)
	@echo "Running unit and integration suites under Valgrind ($(REL_BIN))..."
	@NRHD_BIN=$(VALGRIND_WRAPPER) \
	 NRHD_TEST_PORT=$(VG_TEST_PORT) \
	 sh $(INTEG)
	@valgrind --error-exitcode=9 --leak-check=full \
	          --errors-for-leak-kinds=definite \
	          --suppressions=$(VG_SUPPRESSIONS) \
	          -- ./$(REL_TESTBIN)
endif

# ---------------------------------------------------------------------------
# Hardening verification
# ---------------------------------------------------------------------------

checksec: release
	@sh scripts/checksec.sh $(REL_BIN)

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

clean:
	rm -rf build

help:
	@echo "targets: all, check, unit, integ, clean"
	@echo "         tsan, release, fuzz, leaks, valgrind, checksec"
	@echo ""
	@echo "default build: ASan + UBSan always on"
	@echo "release:       hardened, sanitizer-free"
	@echo "tsan:           ThreadSanitizer (separate mode)"
	@echo "fuzz:           libFuzzer harness"
	@echo "leaks:          integration suite with leak detection"
	@echo "valgrind:        unit + integration suites under Valgrind (release binary)"
	@echo "checksec:       verify hardening flags"
