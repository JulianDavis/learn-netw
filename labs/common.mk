# Shared build rules for lab C exercises. Each lab's Makefile just includes this.
# Binaries land in ./bin so they stay out of version control.
CC     ?= gcc
CFLAGS ?= -O1 -g -Wall -Wextra -std=gnu11

PROGS := $(patsubst %.c,bin/%,$(wildcard *.c))

all: $(PROGS)

bin/%: %.c
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -rf bin

.PHONY: all clean
