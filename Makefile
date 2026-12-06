# nrhd — static autoindex HTTP server
# SPDX-License-Identifier: AGPL-3.0-or-later

CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude
LDFLAGS ?= -lz

BIN     := build/nrhd
SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:src/%.c=build/%.o)
TESTBIN := build/unit
INTEG   := tests/run.sh

.PHONY: all check clean test unit integ help

all: $(BIN)

$(BIN): $(OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDFLAGS)

build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

# Unit harness links everything except main.o so it can call internals.
$(TESTBIN): $(filter-out build/main.o, $(OBJ)) tests/unit.c include/nrhd/nrhd.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(filter-out build/main.o, $(OBJ)) tests/unit.c $(LDFLAGS)

unit: $(TESTBIN)
	./$(TESTBIN)

integ: $(BIN)
	sh $(INTEG)

check: all unit integ

clean:
	rm -rf build

help:
	@echo "targets: all, check, unit, integ, clean"