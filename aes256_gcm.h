#ifndef AES256_GCM_H
#define AES256_GCM_H

#include <stdint.h>
#include <stddef.h>

// Security enhancements
#define SECURE_CLEAR_MEMORY 1

// Error codes
typedef enum {
    AES_SUCCESS = 0,
    AES_ERROR_NULL_POINTER = -1,
    AES_ERROR_INVALID_LENGTH = -2,
    AES_ERROR_FILE_IO = -3,
    AES_ERROR_INVALID_PADDING = -4,
    AES_ERROR_MEMORY_ALLOCATION = -5,
    AES_ERROR_AUTHENTICATION_FAILED = -6,
    AES_ERROR_INVALID_TAG = -7,
    AES_ERROR_INVALID_IV_LENGTH = -8
} aes_result_t;

// Constants
#define AES_BLOCK_SIZE 16
#define AES_256_KEY_SIZE 32
#define GCM_TAG_SIZE 16
#define GCM_IV_MIN_SIZE 12
#define FILE_CHUNK_SIZE (1024 * 1024)

// GCM file header format
typedef struct {
    uint8_t iv_len;
    uint8_t iv[GCM_IV_MIN_SIZE];
    uint8_t tag[GCM_TAG_SIZE];
    uint8_t reserved[3];
} file_header;

// Public API Functions

// Memory encryption/decryption
aes_result_t aes256_gcm_encrypt(const uint8_t *key, const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext, size_t plaintext_len,
                               uint8_t *ciphertext, uint8_t *tag, size_t tag_len);

aes_result_t aes256_gcm_decrypt(const uint8_t *key, const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext, size_t ciphertext_len,
                               const uint8_t *tag, size_t tag_len,
                               uint8_t *plaintext);

// File encryption/decryption
aes_result_t aes_gcm_file_encrypt(const char *in_filename, const char *out_filename,
                                  const uint8_t *key, const uint8_t *aad, size_t aad_len);

aes_result_t aes_gcm_file_decrypt(const char *in_filename, const char *out_filename,
                                  const uint8_t *key, const uint8_t *aad, size_t aad_len);

// Utility functions
void hexdump(const char *label, const uint8_t *data, int len);
const char* aes_result_to_string(aes_result_t result);

#endif // AES256_GCM_H