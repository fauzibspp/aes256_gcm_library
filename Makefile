# AES-256-GCM Static Library Makefile

CC = gcc
CFLAGS = -O2 -Wall -Wextra -std=c99
AR = ar
ARFLAGS = rcs

# Library files
LIB_NAME = libaes256gcm
LIB_HEADER = aes256_gcm.h
LIB_SOURCE = aes256_gcm_lib.c
LIB_OBJECT = aes256_gcm.o
STATIC_LIB = $(LIB_NAME).a

# Example files
EXAMPLE_SOURCE = example.c
EXAMPLE_EXEC = example

.PHONY: all library example clean install

all: library example

library: $(STATIC_LIB)

$(STATIC_LIB): $(LIB_OBJECT)
	$(AR) $(ARFLAGS) $@ $^

$(LIB_OBJECT): $(LIB_SOURCE) $(LIB_HEADER)
	$(CC) $(CFLAGS) -c $(LIB_SOURCE) -o $@

example: $(EXAMPLE_EXEC)

$(EXAMPLE_EXEC): $(EXAMPLE_SOURCE) $(STATIC_LIB)
	$(CC) $(CFLAGS) $(EXAMPLE_SOURCE) -L. -laes256gcm -o $@

clean:
	rm -f $(LIB_OBJECT) $(STATIC_LIB) $(EXAMPLE_EXEC)

install: $(STATIC_LIB) $(LIB_HEADER)
	cp $(STATIC_LIB) /usr/local/lib/
	cp $(LIB_HEADER) /usr/local/include/
	ldconfig

test: example
	./$(EXAMPLE_EXEC)

# Build for debugging
debug: CFLAGS += -g -DDEBUG
debug: clean all