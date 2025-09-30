#include <stdio.h>
#include <time.h>
#include <string.h>
#include "aes256_gcm.h"


int main() {
    printf("=== AES-256 GCM Implementation (Version 3) ===\n\n");
    
    // Test key
    uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    
    // Test IV (96-bit recommended for GCM)
    uint8_t iv[12] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b
    };
    
    // Additional authenticated data (AAD)
    uint8_t aad[] = "Authenticated but not encrypted data";
    size_t aad_len = strlen((char*)aad);
    
    // Test messages
    char test_messages[][64] = {
        "Hello, AES-256-GCM!",
        "This is a GCM test message.",
        "Short GCM",
        "A",
        ""
    };
    
    int num_tests = sizeof(test_messages) / sizeof(test_messages[0]);
    int passed_tests = 0;
    
    printf("=== GCM Mode Tests ===\n");
    for (int test_idx = 0; test_idx < num_tests; test_idx++) {
        char *plaintext = test_messages[test_idx];
        size_t plaintext_len = strlen(plaintext);
        
        printf("\nTest %d: '%s'\n", test_idx + 1, plaintext);
        printf("Length: %zu\n", plaintext_len);
        
        uint8_t ciphertext[256];
        uint8_t decrypted[256];
        uint8_t tag[GCM_TAG_SIZE];
        aes_result_t result;
        
        // GCM Encryption
        result = aes256_gcm_encrypt(key, iv, 12, aad, aad_len,
                                    (uint8_t*)plaintext, plaintext_len,
                                    ciphertext, tag, GCM_TAG_SIZE);
        
        if (result == AES_SUCCESS) {
            printf("GCM Encryption: SUCCESS\n");
            hexdump("Ciphertext", ciphertext, plaintext_len);
            hexdump("Tag", tag, GCM_TAG_SIZE);
            
            // GCM Decryption with valid tag
            result = aes256_gcm_decrypt(key, iv, 12, aad, aad_len,
                                        ciphertext, plaintext_len,
                                        tag, GCM_TAG_SIZE, decrypted);
            
            if (result == AES_SUCCESS) {
                decrypted[plaintext_len] = '\0';
                printf("GCM Decryption: SUCCESS\n");
                printf("Decrypted: '%s'\n", decrypted);
                
                if (memcmp(plaintext, decrypted, plaintext_len) == 0) {
                    printf("✅ GCM Test PASSED\n");
                    passed_tests++;
                } else {
                    printf("❌ GCM Test FAILED - Content mismatch\n");
                }
            } else {
                printf("❌ GCM Decryption failed: %s\n", 
                       aes_result_to_string(result));
            }
            
            // Test authentication failure
            uint8_t wrong_tag[GCM_TAG_SIZE];
            memcpy(wrong_tag, tag, GCM_TAG_SIZE);
            wrong_tag[0] ^= 0x01; // Corrupt the tag
            
            result = aes256_gcm_decrypt(key, iv, 12, aad, aad_len,
                                        ciphertext, plaintext_len,
                                        wrong_tag, GCM_TAG_SIZE, decrypted);
            
            if (result == AES_ERROR_AUTHENTICATION_FAILED) {
                printf("✅ Authentication failure test PASSED\n");
            } else {
                printf("❌ Authentication failure test FAILED\n");
            }
        } else {
            printf("❌ GCM Encryption failed: %s\n", 
                   aes_result_to_string(result));
        }
    }
    
    printf("\n=== Summary ===\n");
    printf("GCM Tests passed: %d/%d\n", passed_tests, num_tests);
    
    // Additional GCM feature tests
    printf("\n=== Additional GCM Features ===\n");
    
    // Test with empty AAD
    printf("Testing with empty AAD...\n");
    uint8_t test_plaintext[] = "Test with empty AAD";
    uint8_t test_ciphertext[64];
    uint8_t test_decrypted[64];
    uint8_t test_tag[GCM_TAG_SIZE];
    aes_result_t test_result; // Declare test_result here
    
    test_result = aes256_gcm_encrypt(key, iv, 12, NULL, 0,
                                     test_plaintext, strlen((char*)test_plaintext),
                                     test_ciphertext, test_tag, GCM_TAG_SIZE);
    
    if (test_result == AES_SUCCESS) {
        test_result = aes256_gcm_decrypt(key, iv, 12, NULL, 0,
                                         test_ciphertext, strlen((char*)test_plaintext),
                                         test_tag, GCM_TAG_SIZE, test_decrypted);
        
        if (test_result == AES_SUCCESS && memcmp(test_plaintext, test_decrypted, strlen((char*)test_plaintext)) == 0) {
            printf("✅ Empty AAD test PASSED\n");
        } else {
            printf("❌ Empty AAD test FAILED\n");
        }
    }
    
    // Test with different IV length
    printf("Testing with different IV length...\n");
    uint8_t long_iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                           0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    
    test_result = aes256_gcm_encrypt(key, long_iv, 16, aad, aad_len,
                                     test_plaintext, strlen((char*)test_plaintext),
                                     test_ciphertext, test_tag, GCM_TAG_SIZE);
    
    if (test_result == AES_SUCCESS) {
        test_result = aes256_gcm_decrypt(key, long_iv, 16, aad, aad_len,
                                         test_ciphertext, strlen((char*)test_plaintext),
                                         test_tag, GCM_TAG_SIZE, test_decrypted);
        
        if (test_result == AES_SUCCESS && memcmp(test_plaintext, test_decrypted, strlen((char*)test_plaintext)) == 0) {
            printf("✅ Different IV length test PASSED\n");
        } else {
            printf("❌ Different IV length test FAILED\n");
        }
    }

    // New file encryption/decryption tests
    printf("\n=== File Encryption/Decryption Tests ===\n");
    const char *test_file_in = "test_file.txt";
    const char *test_file_out = "test_file.txt.encrypted";
    const char *test_file_decrypted = "test_file.txt.decrypted";
    const char *test_file_large = "test_file_large.bin";
    const char *test_file_large_encrypted = "test_file_large.bin.encrypted";
    const char *test_file_large_decrypted = "test_file_large.bin.decrypted";
    
    // Create a small test file
    FILE *fp = fopen(test_file_in, "w");
    if (fp) {
        fprintf(fp, "This is a small test file to check file encryption and decryption. This file should be encrypted and then decrypted without any issues.\n");
        fclose(fp);
        printf("Created small test file: %s\n", test_file_in);
    } else {
        printf("❌ Failed to create small test file.\n");
    }

    // Declare result variable for file operations
    aes_result_t file_result;

    // Encrypt the small file
    file_result = aes_gcm_file_encrypt(test_file_in, test_file_out, key, aad, aad_len);
    if (file_result == AES_SUCCESS) {
        printf("✅ Small file encryption SUCCESS\n");
    } else {
        printf("❌ Small file encryption FAILED: %s\n", aes_result_to_string(file_result));
    }

    // Decrypt the small file
    file_result = aes_gcm_file_decrypt(test_file_out, test_file_decrypted, key, aad, aad_len);
    if (file_result == AES_SUCCESS) {
        printf("✅ Small file decryption SUCCESS\n");
    } else {
        printf("❌ Small file decryption FAILED: %s\n", aes_result_to_string(file_result));
    }

    // Create a large dummy file (e.g., 20 MB)
    printf("\nCreating a large dummy file...\n");
    fp = fopen(test_file_large, "wb");
    if (fp) {
        char buffer[FILE_CHUNK_SIZE];
        for (int i = 0; i < 20; i++) {
            memset(buffer, 'A' + (i % 26), FILE_CHUNK_SIZE);
            if (fwrite(buffer, 1, FILE_CHUNK_SIZE, fp) != FILE_CHUNK_SIZE) {
                printf("❌ Failed to write to large file.\n");
                fclose(fp);
                return 1;
            }
        }
        fclose(fp);
        printf("Created large file: %s\n", test_file_large);
    } else {
        printf("❌ Failed to create large dummy file.\n");
        return 1;
    }

    // Encrypt the large file
    printf("Encrypting large file...\n");
    clock_t start = clock();
    file_result = aes_gcm_file_encrypt(test_file_large, test_file_large_encrypted, key, aad, aad_len);
    clock_t end = clock();
    double cpu_time_used = ((double) (end - start)) / CLOCKS_PER_SEC;
    if (file_result == AES_SUCCESS) {
        printf("✅ Large file encryption SUCCESS (Time: %.2f seconds)\n", cpu_time_used);
    } else {
        printf("❌ Large file encryption FAILED: %s\n", aes_result_to_string(file_result));
    }
    
    // Decrypt the large file
    printf("Decrypting large file...\n");
    start = clock();
    file_result = aes_gcm_file_decrypt(test_file_large_encrypted, test_file_large_decrypted, key, aad, aad_len);
    end = clock();
    cpu_time_used = ((double) (end - start)) / CLOCKS_PER_SEC;
    if (file_result == AES_SUCCESS) {
        printf("✅ Large file decryption SUCCESS (Time: %.2f seconds)\n", cpu_time_used);
    } else {
        printf("❌ Large file decryption FAILED: %s\n", aes_result_to_string(file_result));
    }

    // Cleanup test files
    remove(test_file_in);
    remove(test_file_out);
    remove(test_file_decrypted);
    remove(test_file_large);
    remove(test_file_large_encrypted);
    remove(test_file_large_decrypted);
    
    return (passed_tests == num_tests && file_result == AES_SUCCESS) ? 0 : 1;
}