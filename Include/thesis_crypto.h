// thesis_crypto.h - Shared crypto utilities for StdX Shield
// Common KDF used by both enclave and shim layers

#ifndef THESIS_CRYPTO_H
#define THESIS_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Key sizes */
#define THESIS_KDK_SIZE    32  /* 256-bit Key Derivation Key */
#define THESIS_KEY_SIZE    32  /* 256-bit stream key */
#define THESIS_IV_SIZE     12  /* 96-bit IV for AES-GCM */
#define THESIS_TAG_SIZE    16  /* 128-bit GCM tag */

/* Debug logging - compile with -DTHESIS_DEBUG to enable */
#ifdef THESIS_DEBUG
  #define THESIS_LOG(fmt, ...) printf("[THESIS] " fmt, ##__VA_ARGS__)
#else
  #define THESIS_LOG(fmt, ...) ((void)0)
#endif

/* Error-level logging - always enabled */
#define THESIS_ERR(fmt, ...) fprintf(stderr, "[THESIS_ERR] " fmt, ##__VA_ARGS__)

#ifdef ENCLAVE_CONTEXT
/* Enclave-side KDF using SGX crypto */
#include <sgx_tcrypto.h>

// Derive stream key from KDK and IV using SHA-256: stream_key = SHA256(KDK || IV)
static inline int thesis_kdf_derive_key(
    const uint8_t *kdk,
    const uint8_t *iv,
    uint8_t *out_key)
{
    if (!kdk || !iv || !out_key) {
        return -1;
    }
    
    // KDK || IV
    uint8_t kdf_input[THESIS_KDK_SIZE + THESIS_IV_SIZE];
    memcpy(kdf_input, kdk, THESIS_KDK_SIZE);
    memcpy(kdf_input + THESIS_KDK_SIZE, iv, THESIS_IV_SIZE);
    
    // SHA-256 hash to derive key
    sgx_sha256_hash_t hash;
    sgx_status_t status = sgx_sha256_msg(kdf_input, sizeof(kdf_input), &hash);
    if (status != SGX_SUCCESS) {
        return -1;
    }
    
    memcpy(out_key, hash, THESIS_KEY_SIZE);
    return 0;
}

#endif /* ENCLAVE_CONTEXT */

#endif /* THESIS_CRYPTO_H */
