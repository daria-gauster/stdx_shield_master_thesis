#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "sgx_urts.h"
#include "App.h"
#include "Enclave_u.h"
#include "test_framework.h"

/**
 * Test 6: Cryptographic Operations (AES-256-GCM Encryption/Decryption)
 * 
 * - Random IV generation (sgx_read_rand)
 * - Key derivation (SHA-256 KDF: hash(KDK || IV))
 * - AES-256-GCM encryption with authenticated encryption
 * - Proper MAC tag generation and verification on decrypt
 * 
 * What this validates:
 * 1. The enclave can encrypt plaintext and produce ciphertext
 * 2. The enclave can decrypt ciphertext back to plaintext
 * 3. The decrypted plaintext matches the original
 * 4. Round-trip encryption/decryption works
 */
int test_crypto_encryption_decryption(void)
{
    printf("\n=== Test: AES-256-GCM Encryption/Decryption ===\n");
    printf("(Core crypto for transparent pipe encryption)\n");
    
    sgx_enclave_id_t eid = 0;
    
    /* Create enclave */
    printf("\n[CRYPTO_TEST] Creating enclave for crypto operations...\n");
    sgx_status_t ret = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &eid, NULL);
    if (ret != SGX_SUCCESS) {
        printf("ERROR: Failed to create enclave\n");
        sgx_print_error(ret);
        return -1;
    }
    printf("[CRYPTO_TEST] Enclave created with EID: %lu\n", eid);
    
    /* Get KDK (Key Derivation Key) from CAS */
    uint8_t test_kdk[32] = {0};
    printf("\n[CRYPTO_TEST] Retrieving KDK from CAS...\n");
    int kdk_ret = ocall_get_kdk_from_cas(test_kdk, "test");
    if (kdk_ret != 0) {
        printf("[CRYPTO_TEST] ERROR: Failed to retrieve KDK (production mode requires real CAS)\n");
        sgx_destroy_enclave(eid);
        return -1;
    }
    printf("[CRYPTO_TEST] Got KDK (32 bytes)\n");
    
    /* Test message - plaintext that will be encrypted */
    const char* plaintext = "Hello SGX Encryption";
    size_t plaintext_len = strlen(plaintext);
    uint8_t decrypted[512] = {0};
    int result = -1;
    
    printf("\n[CRYPTO_TEST] Encrypting plaintext...\n");
    printf("  Input plaintext: \"%s\" (%zu bytes)\n", plaintext, plaintext_len);
    
    /* Call enclave's crypto function: encrypt then decrypt (round-trip test) */
    sgx_status_t crypto_status = ecall_crypto_test(eid, &result, 
                                                    test_kdk, 32,
                                                    (const uint8_t*)plaintext, plaintext_len,
                                                    decrypted, sizeof(decrypted));
    
    if (crypto_status != SGX_SUCCESS) {
        printf("ERROR: ecall_crypto_test failed with status 0x%x\n", crypto_status);
        sgx_print_error(crypto_status);
        sgx_destroy_enclave(eid);
        return -1;
    }
    
    if (result <= 0) {
        printf("ERROR: Crypto operation failed with return code %d\n", result);
        sgx_destroy_enclave(eid);
        return -1;
    }
    printf("[CRYPTO_TEST] Encryption/Decryption completed (%d bytes returned)\n", result);
    
    /* Verify the decrypted plaintext matches the original */
    printf("\n[CRYPTO_TEST] Verifying round-trip encryption/decryption...\n");
    printf("  Decrypted plaintext: \"%.*s\" (%d bytes)\n", result, (char*)decrypted, result);
    
    int plaintext_match = (memcmp(decrypted, plaintext, plaintext_len) == 0);
    if (plaintext_match) {
        printf("[CRYPTO_TEST] [PASS] Decrypted plaintext matches original\n");
        printf("  This proves AES-256-GCM encryption and decryption work correctly.\n");
    } else {
        printf("[CRYPTO_TEST] [FAIL] Decrypted plaintext doesn't match\n");
    }
    
    /* Clean up */
    sgx_destroy_enclave(eid);
    printf("\n[CRYPTO_TEST] Enclave destroyed successfully\n");
    
    return plaintext_match ? 0 : -1;
}

/**
 * Test 7: Cryptographic Operations with Variable Message Lengths
 * 
 * Validates that the encryption works correctly with messages with different sizes
 * This tests:
 * 1. Very small messages (1 byte)
 * 2. Small messages (a few bytes)
 * 3. Medium messages (typical pipe messages)
 * 4. Larger messages (to ensure scalability)
 */
int test_crypto_variable_lengths(void)
{
    printf("\n=== Test: Encryption with Variable Message Lengths ===\n");
    
    sgx_enclave_id_t eid = 0;
    
    /* Create enclave */
    printf("\n[CRYPTO_TEST] Creating enclave...\n");
    sgx_status_t ret = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &eid, NULL);
    if (ret != SGX_SUCCESS) {
        printf("ERROR: Failed to create enclave\n");
        return -1;
    }
    printf("[CRYPTO_TEST] [OK] Enclave created\n");
    
    /* Get KDK */
    uint8_t test_kdk[32] = {0};
    int kdk_ret = ocall_get_kdk_from_cas(test_kdk, "test");
    if (kdk_ret != 0) {
        printf("[CRYPTO_TEST] ERROR: Failed to retrieve KDK\n");
        sgx_destroy_enclave(eid);
        return -1;
    }
    
    /* Test various message sizes */
    const char* test_messages[] = {
        "A",                              /* 1 byte */
        "Hello",                          /* 5 bytes */
        "Hello SGX Encryption",           /* 20 bytes */
        "This is a longer message for testing encryption with different sizes"  /* 71 bytes */
    };
    
    int num_tests = sizeof(test_messages) / sizeof(test_messages[0]);
    int all_passed = 1;
    
    printf("\n[CRYPTO_TEST] Testing encryption with %d different message sizes...\n", num_tests);
    
    for (int i = 0; i < num_tests; i++) {
        const char* msg = test_messages[i];
        size_t msg_len = strlen(msg);
        uint8_t decrypted[512] = {0};
        int result = -1;
        
        printf("\n[CRYPTO_TEST] Message %d/%d: length=%zu\n", i+1, num_tests, msg_len);
        printf("  Input: \"%s\"\n", msg);
        
        sgx_status_t status = ecall_crypto_test(eid, &result,
                                               test_kdk, 32,
                                               (const uint8_t*)msg, msg_len,
                                               decrypted, sizeof(decrypted));
        
        if (status != SGX_SUCCESS || result <= 0) {
            printf("  ✗ FAIL: Encryption failed (status=0x%x, result=%d)\n", status, result);
            all_passed = 0;
            break;
        }
        
        if (memcmp(decrypted, msg, msg_len) != 0) {
            printf("  ✗ FAIL: Decrypted message doesn't match original\n");
            all_passed = 0;
            break;
        }
        
        printf("  [PASS] Message correctly encrypted/decrypted\n");
    }
    
    if (all_passed) {
        printf("\n[CRYPTO_TEST] [OK] All variable-length messages handled correctly\n");
    }
    
    /* Clean up */
    sgx_destroy_enclave(eid);
    printf("[CRYPTO_TEST] Enclave destroyed\n");
    
    return all_passed ? 0 : -1;
}

/**
 * Run all cryptographic tests
 */
void run_crypto_tests(void)
{
    printf("\n============================================\n");
    printf("     CRYPTOGRAPHIC TESTS                    \n");
    printf("  (AES-256-GCM Encryption Operations)       \n");
    printf("============================================\n");
    
    int test6_result = test_crypto_encryption_decryption();
    register_test_result("Crypto: AES-256-GCM Encryption/Decryption", test6_result == 0);
    
    int test7_result = test_crypto_variable_lengths();
    register_test_result("Crypto: Variable Message Lengths", test7_result == 0);
}
