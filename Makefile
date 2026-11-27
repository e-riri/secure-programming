CC ?= cc
CPPFLAGS ?= -D_POSIX_C_SOURCE=200809L
CFLAGS ?= -std=c17 -O2 -Wall -Wextra -Wpedantic
LDLIBS ?= -lcrypto

.PHONY: all clean test

all: file-manager

file-manager: src/main.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $< -o $@ $(LDLIBS)

test: file-manager
	python3 -m unittest discover -s tests -v

clean:
	rm -f file-manager