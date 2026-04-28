CC = gcc
CFLAGS = -Wall -Wextra -O2
LDFLAGS =

TARGETS = detect_hidden_proc test_hidden_proc

.PHONY: all clean module module-clean

all: $(TARGETS)

detect_hidden_proc: detect_hidden_proc.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test_hidden_proc: test_hidden_proc.c
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

module:
	make -f Makefile.module all

module-clean:
	make -f Makefile.module clean

clean: module-clean
	rm -f $(TARGETS)
