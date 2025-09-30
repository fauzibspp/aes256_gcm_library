#!/bin/bash

# AES-256-GCM Static Library Build Script
echo "Building AES-256-GCM Static Library..."

# Compile the library object file
echo "Compiling aes256_gcm_lib.c..."
gcc -c aes256_gcm_lib.c -o aes256_gcm.o -O2 -Wall -Wextra

# Create static library
echo "Creating static library..."
ar rcs libaes256gcm.a aes256_gcm.o

# Verify library contents
echo "Library contents:"
ar -t libaes256gcm.a

echo "Build complete! Library: libaes256gcm.a"
echo "Header file: aes256_gcm.h"