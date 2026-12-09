# nrhd — build wrapper for platforms whose base `make` is not GNU make.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The real build logic lives in GNUmakefile and uses GNU-make syntax
# (ifeq/else/endif, $(error), $(filter-out), $(call), $(wildcard)). GNU
# make prefers GNUmakefile over Makefile, so `gmake` never reads this
# file. OpenBSD's base `make` is BSD make, which cannot parse GNU-make
# directives and would emit a wall of "Parse error" messages if it read
# GNUmakefile directly.
#
# This wrapper is written in the intersection of both dialects so that the
# documented `make` command works everywhere:
#   - GNU make: prefers GNUmakefile, never reads this file.
#   - BSD make: reads this file, detects gmake, and forwards every target.
#
# Only constructs both makes understand are used here: `!=` for shell
# substitution, `.if empty()`, and explicit target lists.

GMAKE != command -v gmake 2>/dev/null || true

# Every phony target the real build exposes. Kept in sync with the .PHONY
# line in GNUmakefile.
NRHD_TARGETS = all check clean test unit integ help asan ubsan tsan \
              release fuzz leaks valgrind checksec

.if empty(GMAKE)
all check clean test unit integ help asan ubsan tsan release fuzz leaks valgrind checksec:
	@echo "nrhd: this build requires GNU make (gmake)."
	@echo "  OpenBSD:  pkg_add gmake && gmake"
	@echo "  FreeBSD:  pkg install gmake && gmake"
	@echo "  (base make is BSD make and cannot parse the GNU-makefile)"
	@exit 1
.endif

all check clean test unit integ help asan ubsan tsan release fuzz leaks valgrind checksec:
	@$(GMAKE) -f GNUmakefile $@
