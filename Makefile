# nrhd — static autoindex HTTP server
# SPDX-License-Identifier: AGPL-3.0-or-later

CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude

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
FUZZ_CFLAGS  := -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g
FUZZ_LDFLAGS := -fsanitize=fuzzer,address,undefined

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
try_flag = $(shell printf 'int main(void){char b[64];b[0]=0;return b[0];}' \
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
RELRO_FLAG := $(shell echo 'int main(void){return 0;}' > /tmp/nrhd_probe.c && \
                $(CC) -std=c99 -o /dev/null /tmp/nrhd_probe.c -Wl,-z,relro 2>/dev/null \
                && echo -Wl,-z,relro || echo)
NOW_FLAG := $(shell echo 'int main(void){return 0;}' > /tmp/nrhd_probe.c && \
              $(CC) -std=c99 -o /dev/null /tmp/nrhd_probe.c -Wl,-z,now 2>/dev/null \
              && echo -Wl,-z,now || echo)
PIE_FLAG := $(shell echo 'int main(void){char b[8];b[0]=0;return b[0];}' > /tmp/nrhd_probe.c && \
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

# Sanitizer build (default)
SAN_OBJ     := $(SRC:src/%.c=build/san_%.o)
SAN_BIN     := build/nrhd-san
SAN_TESTBIN := build/unit-san

# TSan build
TSAN_OBJ     := $(SRC:src/%.c=build/tsan_%.o)
TSAN_BIN     := build/nrhd-tsan
TSAN_TESTBIN := build/unit-tsan

# Release build (hardened, no sanitizers)
REL_OBJ     := $(SRC:src/%.c=build/rel_%.o)
REL_BIN     := build/nrhd-release
REL_TESTBIN := build/unit-release

# Fuzz build
# The fuzz objects must be compiled with the same compiler as the link, or
# the ASan runtime versions won't match (Apple clang vs brew llvm).
FUZZ_SRC    := tests/fuzz/http_fuzz.c
FUZZ_BIN   := build/fuzz-http
FUZZ_OBJ   := $(SRC:src/%.c=build/fuzz_%.o)

.PHONY: all check clean test unit integ help asan ubsan tsan release fuzz leaks checksec

all: $(BIN)

# ---------------------------------------------------------------------------
# Default build: ASan + UBSan always on
# ---------------------------------------------------------------------------

$(BIN): $(SAN_OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -o $@ $(SAN_OBJ) $(LDFLAGS) $(SAN_LDFLAGS)

build/san_%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -c $< -o $@

# Unit harness links everything except main.o so it can call internals.
$(SAN_TESTBIN): $(filter-out build/san_main.o, $(SAN_OBJ)) tests/unit.c include/nrhd/nrhd.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN_CFLAGS) $(UBSAN_FLAGS) -o $@ $(filter-out build/san_main.o, $(SAN_OBJ)) tests/unit.c $(LDFLAGS) $(SAN_LDFLAGS)

# macOS arm64 does not support ASan's leak detector; use leaks(1) for
# post-mortem leak detection instead. Linux supports detect_leaks.
ifeq ($(shell uname),Darwin)
SAN_ASAN_OPTS := halt_on_error=1:abort_on_error=1:symbolize=1
else
SAN_ASAN_OPTS := detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1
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

# ---------------------------------------------------------------------------
# Fuzz build
# ---------------------------------------------------------------------------

fuzz: $(FUZZ_BIN)

$(FUZZ_BIN): $(FUZZ_SRC) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ))
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -o $@ $(FUZZ_SRC) $(filter-out build/fuzz_main.o, $(FUZZ_OBJ)) $(LDFLAGS) $(FUZZ_LDFLAGS)

build/fuzz_%.o: src/%.c
	@mkdir -p build
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_CFLAGS) -c $< -o $@

# ---------------------------------------------------------------------------
# Leak detection
# ---------------------------------------------------------------------------

leaks: $(BIN)
	@echo "Running integration suite with leak detection..."
	@ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1 sh $(INTEG)
ifeq ($(shell uname),Darwin)
	@echo "Note: on macOS, use 'leaks <pid>' manually for post-mortem leak detection."
	@echo "ASan's leak detector is less reliable on macOS arm64."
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
	@echo "         tsan, release, fuzz, leaks, checksec"
	@echo ""
	@echo "default build: ASan + UBSan always on"
	@echo "release:       hardened, sanitizer-free"
	@echo "tsan:           ThreadSanitizer (separate mode)"
	@echo "fuzz:           libFuzzer harness"
	@echo "leaks:          integration suite with leak detection"
	@echo "checksec:       verify hardening flags"
