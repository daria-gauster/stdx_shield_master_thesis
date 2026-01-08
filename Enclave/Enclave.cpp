#include "Enclave.h"
#include "Enclave_t.h" 
#include "enclave_pipe_stdx.h" // protected_stream_ pipefunctions
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sgx_tcrypto.h>  // crypto functions
#include <sgx_trts.h>
#include <sgx_utils.h>

// Secure memory clear (prevents compiler optimization)
static void secure_memzero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

// Key derivation: SHA256(KDK || IV) for AES-256-GCM
static int crypto_kdf_derive_key(const uint8_t *kdk, size_t kdk_len,
                                  const uint8_t *iv, size_t iv_len,
                                  uint8_t *out_key, size_t key_len)
{
    if (!kdk || !iv || !out_key || key_len != 32) {
        return -1;
    }
    
    if (kdk_len != 32 || iv_len != 12) {
        return -1;
    }
    
    /* Create temporary buffer: KDK || IV */
    uint8_t kdf_input[32 + 12];
    memcpy(kdf_input, kdk, 32);
    memcpy(kdf_input + 32, iv, 12);
    
    /* Hash: SHA256(KDK || IV) = 32 bytes */
    sgx_sha256_hash_t hash_result;
    sgx_status_t status = sgx_sha256_msg(kdf_input, sizeof(kdf_input), &hash_result);
    if (status != SGX_SUCCESS) {
        printf("[CRYPTO_TEST] KDF error: sgx_sha256_msg failed with status 0x%x\n", status);
        return -1;
    }
    
    /* Copy derived key */
    memcpy(out_key, hash_result, 32);
    return 0;
}

// printf wrapper - calls OCALL to print from enclave
int printf(const char* fmt, ...)
{
    char buf[BUFSIZ] = { '\0' };
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    ocall_print_string(buf);
    return (int)strnlen(buf, BUFSIZ - 1) + 1;
}

// puts wrapper (compiler optimizes printf("%s\n") to this)
extern "C" int puts(const char* str)
{
    return printf("%s\n", str);
}

// StdX Shield ECALLs (Protected Stream Operations)
// Legacy pipe ECALLs removed. StdX Shield uses stream-based crypto with OCALLs

// Initialize protected stream with KDK from CAS
int ecall_init_protected_stream(int pipe_fd, const uint8_t *kdk, size_t kdk_len)
{
    if (!kdk || kdk_len != 32) {
        printf("[ENCLAVE] Invalid KDK length: %zu\n", kdk_len);
        return -1;
    }
    
    /* Call the actual protected stream initialization */
    int ret = protected_stream_init_kdk(pipe_fd, kdk, kdk_len);
    if (ret == 0) {
        printf("[ENCLAVE] Initialized protected stream fd=%d with KDK (len=%zu)\n", 
               pipe_fd, kdk_len);
    } else {
        printf("[ENCLAVE] Failed to initialize protected stream fd=%d\n", pipe_fd);
    }
    
    return ret;
}

/**
 * ECALL: Write encrypted data to protected stream
 * 
 * Flow:
 * 1. Generate IV on first write
 * 2. Derive stream key from KDK + IV
 * 3. Encrypt data with AES-GCM
 * 4. Write [ciphertext || tag]
 */
#define MAX_ECALL_WRITE_SIZE (8192)  /* Safety limit for write operations */

int ecall_write_protected_stream(int pipe_fd, const uint8_t *data, size_t data_len, uint8_t *iv_out)
{
    if (!data || data_len == 0) {
        return 0;
    }
    
    if (!iv_out) {
        return -1;
    }
    
    /* Input validation: check data size against enclave limits */
    if (data_len > MAX_ECALL_WRITE_SIZE) {
        printf("[ENCLAVE] ERROR: Write data size %zu exceeds max %u bytes\n", 
               data_len, MAX_ECALL_WRITE_SIZE);
        return -1;
    }
    
    /* Call the actual protected stream write (with encryption) */
    ssize_t written = protected_stream_write(pipe_fd, data, data_len, iv_out);
    if (written > 0) {
        printf("[ENCLAVE] Wrote %zd encrypted bytes to fd=%d\n", written, pipe_fd);
    } else {
        printf("[ENCLAVE] Failed to write to protected stream fd=%d\n", pipe_fd);
    }
    
    return (int)written;
}

/**
 * ECALL: Read decrypted data from protected stream
 * 
 * Flow:
 * 1. Store IV from stream (first read)
 * 2. Derive stream key from KDK + IV
 * 3. Read ciphertext + tag from pipe
 * 4. Decrypt with AES-GCM
 * 5. Return plaintext
 */
int ecall_read_protected_stream(int pipe_fd, const uint8_t *iv, uint8_t *buf, size_t max_len)
{
    if (!buf || max_len == 0) {
        return -1;
    }
    
    if (!iv) {
        printf("[ENCLAVE] IV required for stream decryption\n");
        return -1;
    }
    
    /* Call the actual protected stream read (with decryption) */
    ssize_t readlen = protected_stream_read(pipe_fd, iv, buf, max_len);
    if (readlen > 0) {
        printf("[ENCLAVE] Read %zd decrypted bytes from fd=%d\n", readlen, pipe_fd);
    } else if (readlen < 0) {
        printf("[ENCLAVE] Failed to read from protected stream fd=%d (error %zd)\n", pipe_fd, readlen);
    }
    
    return (int)readlen;
}

/**
 * ECALL: Finalize stream with termination marker
 * 
 * Addresses "incontinuous stream writes" problem
 */
int ecall_finalize_protected_stream(int pipe_fd, uint8_t marker)
{
    /* Input validation */
    if (pipe_fd < 0) {
        printf("[ENCLAVE] ERROR: Invalid pipe_fd: %d\n", pipe_fd);
        return -1;
    }
    
    printf("[ENCLAVE] Finalizing stream fd=%d with marker 0x%02x\n", pipe_fd, marker);
    
    /* TODO: Write encrypted termination marker */
    
    return 0;
}

/**
 * ECALL: Get stream status
 */
int ecall_get_stream_status(int pipe_fd)
{
    /* Input validation */
    if (pipe_fd < 0) {
        printf("[ENCLAVE] ERROR: Invalid pipe_fd: %d\n", pipe_fd);
        return -1;
    }
    
    printf("[ENCLAVE] Getting stream status for fd=%d\n", pipe_fd);
    
    /* TODO: Return stream state (initialized, encrypted, terminated, etc.) */
    
    return 0;  /* All OK */
}

/**
 * ECALL: Simple crypto test - encrypt and decrypt a message
 * Returns 0 on success, -1 on failure
 */
int ecall_crypto_test(const uint8_t *kdk, size_t kdk_len,
                      const uint8_t *plaintext, size_t plaintext_len,
                      uint8_t *decrypted_out, size_t max_out_len)
{
    if (!kdk || kdk_len != 32 || !plaintext || plaintext_len == 0 || !decrypted_out) {
        printf("[CRYPTO_TEST] Invalid parameters\n");
        return -1;
    }
    
    /* SECURITY FIX: Bounds check for buffer overflow prevention */
    if (plaintext_len > 496) {  /* 512 - 16 (tag overhead margin) */
        printf("[CRYPTO_TEST] Plaintext too large: %zu (max 496)\n", plaintext_len);
        return -1;
    }
    
    printf("[CRYPTO_TEST] Starting crypto test with plaintext_len=%zu\n", plaintext_len);
    
    /* Generate random IV */
    uint8_t iv[12];  /* 96-bit IV for AES-256-GCM */
    sgx_status_t status = sgx_read_rand(iv, 12);
    if (status != SGX_SUCCESS) {
        printf("[CRYPTO_TEST] Failed to generate IV\n");
        return -1;
    }
    printf("[CRYPTO_TEST] Generated IV\n");
    
    /* Derive stream key from KDK and IV */
    uint8_t stream_key[32];  /* 256-bit key */
    if (crypto_kdf_derive_key(kdk, 32, iv, 12, stream_key, 32) != 0) {
        printf("[CRYPTO_TEST] Failed to derive stream key\n");
        return -1;
    }
    printf("[CRYPTO_TEST] Derived stream key via KDF\n");
    
    /* Encrypt the plaintext */
    uint8_t ciphertext[512];
    sgx_aes_gcm_128bit_tag_t tag;
    
    status = sgx_aes_gcm_encrypt(stream_key, 32, plaintext, plaintext_len, 
                                 ciphertext, iv, 12, NULL, 0, &tag);
    if (status != SGX_SUCCESS) {
        printf("[CRYPTO_TEST] Encryption failed: status=0x%x\n", status);
        return -1;
    }
    printf("[CRYPTO_TEST] Encrypted %zu bytes -> ciphertext_len=%zu + tag(16)\n", 
           plaintext_len, plaintext_len);
    
    /* Decrypt the ciphertext */
    uint8_t decrypted[512];
    status = sgx_aes_gcm_decrypt(stream_key, 32, ciphertext, plaintext_len,
                                 decrypted, iv, 12, NULL, 0, &tag);
    if (status != SGX_SUCCESS) {
        printf("[CRYPTO_TEST] Decryption failed: status=0x%x\n", status);
        return -1;
    }
    printf("[CRYPTO_TEST] Decrypted successfully, plaintext_len=%zu\n", plaintext_len);
    
    /* Verify plaintext matches */
    if (plaintext_len > max_out_len) {
        printf("[CRYPTO_TEST] Output buffer too small\n");
        return -1;
    }
    
    if (memcmp(decrypted, plaintext, plaintext_len) != 0) {
        printf("[CRYPTO_TEST] Decrypted data does not match plaintext!\n");
        return -1;
    }
    
    /* Copy result to output buffer */
    memcpy(decrypted_out, decrypted, plaintext_len);
    
    /*  Use secure_memzero to prevent compiler optimization */
    secure_memzero(stream_key, sizeof(stream_key));
    secure_memzero(decrypted, sizeof(decrypted));
    secure_memzero(ciphertext, sizeof(ciphertext));
    
    printf("[CRYPTO_TEST] SUCCESS: Encryption and decryption verified\n");
    
    return (int)plaintext_len;
}

/**
 * Test CAS integration - retrieve KDK via OCALL and use it for encryption
 */
int ecall_test_cas_integration(void) {
    uint8_t kdk[32] = {0};
    const char *process_group = "default";
    
    /* Call OCALL to get KDK from CAS */
    int ocall_ret = 0;
    sgx_status_t status = ocall_get_kdk_from_cas(&ocall_ret, kdk, process_group);
    if (status != SGX_SUCCESS || ocall_ret != 0) {
        printf("[ENCLAVE] Failed to get KDK from CAS (status=0x%x, ret=%d)\n", status, ocall_ret);
        return -1;
    }
    
    /* Verify we got a valid KDK (non-zero) */
    int all_zero = 1;
    for (int i = 0; i < 32; i++) {
        if (kdk[i] != 0) {
            all_zero = 0;
            break;
        }
    }
    
    if (all_zero) {
        printf("[ENCLAVE] ERROR: KDK is all zeros\n");
        return -1;
    }
    
    printf("[ENCLAVE] Successfully retrieved KDK from CAS\n");
    return 0;
}

/**
 * Create SGX report for remote attestation
 * 
 * This ECALL generates an SGX report that can be used by the Quoting
 * Enclave (QE) to produce a remote attestation quote.
 * 
 * The report contains:
 *   - MRENCLAVE: Hash of enclave code
 *   - MRSIGNER: Hash of enclave signer's public key
 *   - ISV_PROD_ID: Product ID set at signing
 *   - ISV_SVN: Security Version Number
 *   - REPORT_DATA: User-defined data (typically session hash)
 * 
 * Parameters:
 *   qe_target_info: Target info from the Quoting Enclave (QE)
 *   report_data: User-defined data to include in report (64 bytes)
 *   report_out: Output buffer for the generated report
 * 
 * Returns: 0 on success, negative on error
 */
int ecall_create_report(
    const sgx_target_info_t *qe_target_info,
    const sgx_report_data_t *report_data,
    sgx_report_t *report_out)
{
    if (!qe_target_info || !report_data || !report_out) {
        printf("[ENCLAVE] ecall_create_report: Invalid parameters\n");
        return -1;
    }
    
    /* Create the report using SGX trusted runtime */
    sgx_status_t status = sgx_create_report(qe_target_info, report_data, report_out);
    if (status != SGX_SUCCESS) {
        printf("[ENCLAVE] sgx_create_report failed: 0x%x\n", status);
        return -2;
    }
    
    printf("[ENCLAVE] SGX report created successfully\n");
    printf("[ENCLAVE]   - MRENCLAVE: %02x%02x%02x%02x...\n",
           report_out->body.mr_enclave.m[0],
           report_out->body.mr_enclave.m[1],
           report_out->body.mr_enclave.m[2],
           report_out->body.mr_enclave.m[3]);
    printf("[ENCLAVE]   - MRSIGNER: %02x%02x%02x%02x...\n",
           report_out->body.mr_signer.m[0],
           report_out->body.mr_signer.m[1],
           report_out->body.mr_signer.m[2],
           report_out->body.mr_signer.m[3]);
    
    return 0;
}
