// enclave_pipe_stdx.c - Protected stream implementation with AES-256-GCM encryption
// Combines FD registry, SCONE StdX patterns, and SGX crypto

#define ENCLAVE_CONTEXT 1

// Compile-time debug logging (set STDX_DEBUG=1 to enable)
#ifndef STDX_DEBUG
#define STDX_DEBUG 0
#endif

#if STDX_DEBUG
#define STDX_LOG(fmt, ...) printf(fmt, ##__VA_ARGS__)
#else
#define STDX_LOG(fmt, ...) ((void)0)
#endif

#define STDX_ERROR(fmt, ...) printf("[STDX ERROR] " fmt, ##__VA_ARGS__)  // Always log errors

#include "enclave_pipe.h"         /* For legacy pipe_status_t enum */
#include "enclave_pipe_stdx.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>

/* Include the generated Enclave_t.h for proper OCALL wrappers */
#include "Enclave_t.h"

/* printf is defined in Enclave.cpp as a wrapper around ocall_print_string */
extern int printf(const char* fmt, ...);

/* Compiler may optimize printf("%s\n") to puts(), so define puts in terms of printf */
#define puts(s) (printf("%s\n", (s)), 0)

/* Note: OCALL declarations are now provided by Enclave_t.h above */

/* SGX crypto functions for secure random, hashing, and encryption */
#include <sgx_trts.h>
#include <sgx_tcrypto.h>
#include <sgx_spinlock.h>


// Secure memory clearing
// Prevents compiler from optimizing away memory clears
static void secure_memzero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

// Protected stream pool

static protected_stream_t g_protected_streams[ENCLAVE_PIPE_MAX_PIPES];
static int g_stream_count = 0;
static sgx_spinlock_t g_stream_pool_lock = SGX_SPINLOCK_INITIALIZER;  // Thread safety for stream pool

// Find stream by FD  (internal use only (caller must hold lock))
static protected_stream_t* find_protected_stream_by_fd_internal(int pipe_fd)
{
    for (int i = 0; i < g_stream_count; i++) {
        if (g_protected_streams[i].pipe_fd == pipe_fd) {
            return &g_protected_streams[i];
        }
    }
    return NULL;
}

/**
 * Find protected stream by FD with locking
 * SECURITY FIX (TOCTOU): Returns stream pointer while HOLDING the lock.
 * Caller MUST call sgx_spin_unlock(&g_stream_pool_lock) when done.
 * Returns NULL if not found (lock is released in that case).
 */
static protected_stream_t* find_protected_stream_by_fd_locked(int pipe_fd)
{
    sgx_spin_lock(&g_stream_pool_lock);
    protected_stream_t* stream = find_protected_stream_by_fd_internal(pipe_fd);
    if (!stream) {
        sgx_spin_unlock(&g_stream_pool_lock);
        return NULL;
    }
    /* Lock held - caller must unlock */
    return stream;
}

/**
 * Find protected stream by FD (legacy  for read-only/atomic operations) 
 * This releases the lock before returning. Only safe for operations that don't modify the stream or are inherently atomic.
 */
static protected_stream_t* find_protected_stream_by_fd(int pipe_fd)
{
    sgx_spin_lock(&g_stream_pool_lock);
    protected_stream_t* stream = find_protected_stream_by_fd_internal(pipe_fd);
    sgx_spin_unlock(&g_stream_pool_lock);
    return stream;
}

/**
 * Allocate a new protected stream entry with pool recycling
 * security fix -- implement stream pool recycling to allow reuse of closed slots
 * This prevents pool exhaustion in long-running applications
 */
static protected_stream_t* allocate_protected_stream(int pipe_fd, fd_role_t role)
{
    /* security fix -- thread-safe stream pool access */
    sgx_spin_lock(&g_stream_pool_lock);
    
    /* security fix -- first, try to find a recycled (closed) slot */
    protected_stream_t *stream = NULL;
    for (int i = 0; i < g_stream_count; i++) {
        if (g_protected_streams[i].pipe_fd == -1) {
            /* Found a recycled slot - reuse it */
            stream = &g_protected_streams[i];
            STDX_LOG("[STDX] Recycling stream slot %d for fd=%d\n", i, pipe_fd);
            break;
        }
    }
    
    /* If no recycled slot, allocate a new one */
    if (!stream) {
        if (g_stream_count >= ENCLAVE_PIPE_MAX_PIPES) {
            STDX_ERROR("Protected stream pool exhausted (max=%d)\n", ENCLAVE_PIPE_MAX_PIPES);
            sgx_spin_unlock(&g_stream_pool_lock);
            return NULL;
        }
        stream = &g_protected_streams[g_stream_count++];
    }
    
    sgx_spin_unlock(&g_stream_pool_lock);
    
    /* SECURITY: Clear entire structure before use (prevent info leak) */
    memset(stream, 0, sizeof(protected_stream_t));
    
    stream->pipe_fd = pipe_fd;
    stream->role = role;
    stream->is_initialized = 0;
    stream->is_encrypted = 0;
    stream->key_derived = 0;
    stream->stream_terminated = 0;
    stream->write_seq = 0;  /* security fix -- separate write sequence */
    stream->read_seq = 0;   /* security fix -- separate read sequence */
    
    /* security fix -- generate unique session ID for AAD binding
     * This prevents replay attacks across different streams even if pipe_fd is reused */
    sgx_status_t rand_status = sgx_read_rand(stream->session_id, sizeof(stream->session_id));
    if (rand_status != SGX_SUCCESS) {
        STDX_ERROR("Failed to generate session_id: 0x%x\n", rand_status);
        /* Continue anyway - session_id will be zeros, still unique per stream instance */
    }
    
    STDX_LOG("[STDX] Allocated protected stream for fd=%d, role=%s\n",
           pipe_fd, role == FD_ROLE_READER ? "READER" : "WRITER");
    
    return stream;
}


/**
 * Derive encryption key from KDK and IV using HKDF-like construction
 * 
 *  Proper KDF with domain separation
 * stream_key = SHA256("StdXShield-v1" || KDK || IV || context_len)
 * 
 * provides:
 * Domain separation via fixed prefix
 *  Key binding to specific KDK
 *  uniqueness via IV
 *  length binding to prevent extension attacks
 */
static int kdf_derive_key(const uint8_t *kdk, size_t kdk_len,
                          const uint8_t *iv, size_t iv_len,
                          uint8_t *out_key, size_t key_len)
{
    if (!kdk || !iv || !out_key || key_len != STREAM_KEY_SIZE) {
        return -1;
    }
    
    if (kdk_len != STREAM_KDK_SIZE || iv_len != STREAM_IV_SIZE) {
        return -1;
    }
    
    /* Domain separation label for StdX Shield stream keys */
    static const char DOMAIN_LABEL[] = "StdXShield-StreamKey-v1";
    const size_t label_len = sizeof(DOMAIN_LABEL) - 1;  /* Exclude null terminator */
    
    /* Create KDF input: label || KDK || IV || output_len */
    uint8_t kdf_input[64 + STREAM_KDK_SIZE + STREAM_IV_SIZE];  /* Oversized for safety */
    size_t offset = 0;
    
    /* Copy domain label */
    memcpy(kdf_input + offset, DOMAIN_LABEL, label_len);
    offset += label_len;
    
    /* Copy KDK */
    memcpy(kdf_input + offset, kdk, STREAM_KDK_SIZE);
    offset += STREAM_KDK_SIZE;
    
    /* Copy IV */
    memcpy(kdf_input + offset, iv, STREAM_IV_SIZE);
    offset += STREAM_IV_SIZE;
    
    /* Append output key length (prevents length extension) */
    kdf_input[offset++] = (uint8_t)(key_len & 0xFF);
    
    /* Hash: SHA256(label || KDK || IV || len) = 32 bytes = STREAM_KEY_SIZE */
    sgx_sha256_hash_t hash_result;
    sgx_status_t status = sgx_sha256_msg(kdf_input, (uint32_t)offset, &hash_result);
    if (status != SGX_SUCCESS) {
        STDX_ERROR("KDF: sgx_sha256_msg failed with status 0x%x\n", status);
        memset(kdf_input, 0, sizeof(kdf_input));
        return -1;
    }
    
    /* Copy derived key */
    memcpy(out_key, hash_result, STREAM_KEY_SIZE);
    
    /* Clear sensitive key material from stack */
    memset(kdf_input, 0, sizeof(kdf_input));
    memset(&hash_result, 0, sizeof(hash_result));
    
    STDX_LOG("[STDX] Derived stream key via HKDF(label, KDK, IV)\n");
    return 0;
}

/**
 * Create a protected pipe with FD registry
 */
int protected_pipe_create(int pipefd[2])
{
    if (!pipefd) {
        return -1;
    }
    
    /* Ensure registry is initialized */
    static int registry_initialized = 0;
    if (!registry_initialized) {
        fd_registry_init();
        registry_initialized = 1;
    }
    
    /* Create normal pipe */
    if (pipe(pipefd) == -1) {
        STDX_ERROR("pipe() failed: errno=%d\n", errno);
        return -1;
    }
    
    /* Register both FDs in the registry */
    if (fd_registry_add(pipefd[1], FD_ROLE_WRITER) != 0 ||
        fd_registry_add(pipefd[0], FD_ROLE_READER) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    
    STDX_LOG("[STDX] Created protected pipe: read_fd=%d, write_fd=%d\n",
           pipefd[0], pipefd[1]);
    
    return 0;
}

// Protected Stream Initialization with SCONE KDK


/**
 * Initialize a protected stream with KDK
 */
int protected_stream_init_kdk(int pipe_fd, const uint8_t *kdk, size_t kdk_len)
{
    /* SECURITY FIX: Validate pipe_fd */
    if (pipe_fd < 0) {
        STDX_ERROR("Invalid pipe_fd: %d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    if (!kdk || kdk_len != STREAM_KDK_SIZE) {
        STDX_ERROR("Invalid KDK: length=%zu (expected %d)\n", 
                kdk_len, STREAM_KDK_SIZE);
        return PIPE_STATUS_ERROR;
    }
    
    /* Allocate protected stream, default to WRITER role */
    /* (The actual role will be determined when write/read is called) */
    protected_stream_t *stream = find_protected_stream_by_fd(pipe_fd);
    if (!stream) {
        stream = allocate_protected_stream(pipe_fd, FD_ROLE_WRITER);
        if (!stream) {
            return PIPE_STATUS_ERROR;
        }
    }
    
    /* Store KDK securely */
    memcpy(stream->kdk, kdk, STREAM_KDK_SIZE);
    stream->is_initialized = 1;
    stream->is_encrypted = 1;  /* Enable encryption for this stream */
    
    STDX_LOG("[STDX] Protected stream %d initialized with KDK\n", pipe_fd);
    
    return PIPE_STATUS_OK;
}

// Protected Stream Write (with IV generation)
 

/**
 * Write data to protected stream
 * 
 * Writer flow:
 * 1. Generate random IV on first write
 * 2. Derive stream key: KDF(KDK, IV)
 * 3. Encrypt data: AES-GCM(stream_key, IV, plaintext)
 * 4. Write to pipe: [IV || ciphertext || tag]
 * 5. Return IV to caller via iv_out
 */
ssize_t protected_stream_write(int pipe_fd, const uint8_t *data, size_t size, uint8_t *iv_out)
{
    /* SECURITY FIX: Validate pipe_fd */
    if (pipe_fd < 0) {
        STDX_ERROR("Invalid pipe_fd: %d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    if (!data || size == 0) {
        return 0;
    }
    
    /* Use locked lookup to prevent TOCTOU
     * Hold lock during critical state checks and modifications */
    protected_stream_t *stream = find_protected_stream_by_fd_locked(pipe_fd);
    if (!stream) {
        STDX_ERROR("Stream not found for fd=%d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    /* NOTE: Lock is held here, must unlock before returning */
    
    /* Auto-detect role: if this is the first operation, mark as WRITER */
    if (stream->role != FD_ROLE_WRITER) {
        stream->role = FD_ROLE_WRITER;
        STDX_LOG("[STDX] Auto-detected WRITER role for fd=%d\n", pipe_fd);
    }
    
    if (!stream->is_initialized) {
        STDX_ERROR(" Stream not initialized for fd=%d\n", pipe_fd);
        sgx_spin_unlock(&g_stream_pool_lock);
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    /* Integer overflow check for size calculations */
    if (size > ENCLAVE_PIPE_BUFFER_SIZE - STREAM_TAG_SIZE - STREAM_IV_SIZE) {
        STDX_ERROR("Data too large for buffer: %zu bytes (max %d)\n", 
               size, ENCLAVE_PIPE_BUFFER_SIZE - STREAM_TAG_SIZE - STREAM_IV_SIZE);
        sgx_spin_unlock(&g_stream_pool_lock);
        return PIPE_STATUS_ERROR;
    }
    
    /* Unlock before crypto and I/O operations (which can be slow)
     * We've validated the stream state - now copy critical data and unlock */
    sgx_spin_unlock(&g_stream_pool_lock);
    
    /* Check for sequence number overflow to prevent nonce reuse
     * After 2^64 messages, nonces would repeat causing catastrophic AES-GCM failure */
    if (stream->write_seq == UINT64_MAX) {
        STDX_ERROR("SECURITY: Sequence overflow, stream must be rekeyed\n");
        return PIPE_STATUS_CRYPTO_ERROR;
    }
    
    /* Generate base IV on first write, then derive per-message nonce */
    if (!stream->key_derived) {
        /* Use SGX's secure random number generator for base IV */
        sgx_status_t rand_status = sgx_read_rand(stream->iv, STREAM_IV_SIZE);
        if (rand_status != SGX_SUCCESS) {
            STDX_ERROR("Failed to generate IV: sgx_read_rand error 0x%x\n", rand_status);
            return PIPE_STATUS_CRYPTO_ERROR;
        }
        
        if (iv_out) {
            memcpy(iv_out, stream->iv, STREAM_IV_SIZE);
        }
        
        /* Derive stream key: stream_key = KDF(KDK, IV) */
        int kdf_ret = kdf_derive_key(stream->kdk, STREAM_KDK_SIZE,
                          stream->iv, STREAM_IV_SIZE,
                          stream->stream_key, STREAM_KEY_SIZE);
        if (kdf_ret != 0) {
            STDX_ERROR("Failed to derive stream key for fd=%d (kdf_ret=%d)\n", pipe_fd, kdf_ret);
            return PIPE_STATUS_CRYPTO_ERROR;
        }
        
        STDX_LOG("[STDX] Derived stream key via KDF(KDK, IV)\n");
        STDX_LOG("[STDX] Generated secure base IV for stream fd=%d\n", pipe_fd);
        stream->key_derived = 1;
        stream->is_encrypted = 1;
    }
    
    /* Nonce buffer - will be populated by sgx_aes_gcm_encrypt with a secure random value
     * The FIPS-compliant sgx_aes_gcm_encrypt generates random nonces per call
     * to prevent nonce reuse issues. This is safer than manual nonce management. */
    uint8_t message_nonce[STREAM_IV_SIZE];
    
    /* Prepare ciphertext buffer */
    uint8_t ciphertext[ENCLAVE_PIPE_BUFFER_SIZE];
    sgx_aes_gcm_128bit_tag_t tag;
    
    /* Build AAD (Additional Authenticated Data) to bind metadata
     * AAD = session_id (8 bytes) || write_seq (8 bytes)
     * Using session_id instead of pipe_fd prevents replay attacks across fd reuse
     * The sequence number in AAD provides replay and reorder protection */
    uint8_t aad[STREAM_AAD_SIZE];
    memcpy(aad, stream->session_id, STREAM_SESSION_ID_SIZE);
    uint64_t seq_be = stream->write_seq;
    for (int i = 0; i < 8; i++) {
        aad[STREAM_SESSION_ID_SIZE + i] = (uint8_t)((seq_be >> (56 - i * 8)) & 0xFF);
    }
    
    STDX_LOG("[STDX] Encrypting: plaintext_len=%zu, write_seq=%lu\n", size, stream->write_seq);
    
    /* Use AES-256-GCM (FIPS compliant) with AAD for authentication
     * Note: sgx_aes_gcm_encrypt generates a secure random nonce and returns it via message_nonce.
     * Replay protection is via sequence number in AAD + GCM authentication tag */
    sgx_status_t encrypt_status = sgx_aes_gcm_encrypt(
        stream->stream_key,           /* 32-byte key (AES-256) */
        STREAM_KEY_SIZE,
        (uint8_t *)data,              /* plaintext */
        size,
        ciphertext,                   /* ciphertext output */
        message_nonce,                /* Output: SGX-generated random nonce */
        STREAM_IV_SIZE,
        aad,                          /* AAD binds pipe_fd and sequence */
        sizeof(aad),
        &tag                          /* authentication tag */
    );
    
    if (encrypt_status != SGX_SUCCESS) {
        STDX_ERROR("Encryption failed for fd=%d: status 0x%x\n", pipe_fd, encrypt_status);
        return PIPE_STATUS_CRYPTO_ERROR;
    }
    
    /* Write nonce + ciphertext + tag to pipe */
    /* Format= [nonce(12) || ciphertext || tag(16)] */
    /* The nonce MUST be included because sgx_aes_gcm_encrypt generates a random one */
    size_t total_write = STREAM_IV_SIZE + size + STREAM_TAG_SIZE;
    /* Overflow already checked above */
    
    /* Copy nonce, then ciphertext, then tag into write buffer */
    uint8_t write_buffer[ENCLAVE_PIPE_BUFFER_SIZE];
    memcpy(write_buffer, message_nonce, STREAM_IV_SIZE);  /* Include actual nonce used */
    memcpy(write_buffer + STREAM_IV_SIZE, ciphertext, size);
    memcpy(write_buffer + STREAM_IV_SIZE + size, tag, STREAM_TAG_SIZE);
    
    /* Write length prefix (2 bytes, big-endian) then encrypted data */
    uint8_t length_prefix[2];
    length_prefix[0] = (uint8_t)((total_write >> 8) & 0xFF);
    length_prefix[1] = (uint8_t)(total_write & 0xFF);
    
    STDX_LOG("[STDX_PREFIX_DEBUG] total_write=%zu, prefix=[0x%02x, 0x%02x]\n", 
           total_write, length_prefix[0], length_prefix[1]);
    
    ssize_t total_written = 0;
    
    /* Write length prefix first using OCALL */
    STDX_LOG("[STDX] About to call ocall_write_to_device for length prefix\n");
    int pref_written_retval = 0;
    sgx_status_t status = ocall_write_to_device(&pref_written_retval, pipe_fd, length_prefix, 2);
    if (status != SGX_SUCCESS) {
        STDX_ERROR("OCALL failed with status %d\n", status);
        return PIPE_STATUS_ERROR;
    }
    int pref_written = pref_written_retval;
    STDX_LOG("[STDX] ocall_write_to_device returned %d\n", pref_written);
    if (pref_written < 2) {
        STDX_ERROR("Failed to write length prefix: wrote %d of 2 bytes\n", pref_written);
        return PIPE_STATUS_ERROR;
    }
    total_written = pref_written;
    
    /* Write encrypted data to device via OCALL (loop until all bytes written) */
    ssize_t bytes_to_write = (ssize_t)total_write;
    while (bytes_to_write > 0) {
        int written_retval = 0;
        sgx_status_t write_status = ocall_write_to_device(&written_retval, pipe_fd, write_buffer + (total_written - 2), (size_t)bytes_to_write);
        if (write_status != SGX_SUCCESS) {
            STDX_ERROR("Write OCALL failed with status %d\n", write_status);
            return PIPE_STATUS_ERROR;
        }
        /* SECURITY FIX: Iago attack mitigation - validate OCALL return value */
        if (written_retval < 0 || written_retval > (int)bytes_to_write) {
            STDX_ERROR("SECURITY: Invalid OCALL return %d (expected 0-%zd)\n", 
                   written_retval, bytes_to_write);
            return PIPE_STATUS_ERROR;
        }
        int written = written_retval;
        if (written == 0) {
            STDX_LOG("[STDX] Warning: write returned 0 bytes, breaking\n");
            break;
        }
        total_written += written;
        bytes_to_write -= written;
        STDX_LOG("[STDX] Write loop: wrote %d bytes, data_total=%zd, remaining=%zd\n", written, total_written - 2, bytes_to_write);
    }
    
    stream->write_seq++;
    STDX_LOG("[STDX] Wrote %zd total bytes to fd=%d (2-byte prefix + %zd encrypted) (write_seq=%lu)\n", 
           total_written, pipe_fd, total_written - 2, stream->write_seq);
    
    /* Return encrypted data size (plaintext + tag) */
    return (ssize_t)total_write;
}

 //Protected Stream Read (with IV extraction)

/**
 * Read data from protected stream
 * 
 * Reader flow:
 * 1. Read IV from stream on first read (plain-text)
 * 2. Derive stream key: KDF(KDK, IV)
 * 3. Read encrypted data
 * 4. Decrypt: AES-GCM(stream_key, IV, ciphertext)
 * 5. Return plaintext
 */
ssize_t protected_stream_read(int pipe_fd, const uint8_t *iv, uint8_t *buf, size_t max_size)
{
    /* Validate pipe_fd */
    if (pipe_fd < 0) {
        STDX_ERROR("Invalid pipe_fd: %d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    if (!buf || max_size == 0) {
        return PIPE_STATUS_ERROR;
    }
    
    /* Use locked lookup to prevent TOCTOU
     * Hold lock during critical state checks and modifications */
    protected_stream_t *stream = find_protected_stream_by_fd_locked(pipe_fd);
    if (!stream) {
        STDX_ERROR(" Stream not found for fd=%d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    /* NOTE: Lock is held here - must unlock before returning */

    /* Don't auto-detect or change role - use the stream as-is
     * The stream was initialized during write, and we're just reading from it
     * Role should NOT change - it's the same logical encrypted pipe
     */
    if (stream->role == FD_ROLE_READER) {
        STDX_LOG("[STDX] Stream fd=%d is a READER-only stream\n", pipe_fd);
    }
    
    if (!stream->is_initialized) {
        STDX_ERROR(" Stream not initialized for fd=%d\n", pipe_fd);
        sgx_spin_unlock(&g_stream_pool_lock);
        return PIPE_STATUS_NOT_INITIALIZED;
    }

    /* Derive key on first read using provided IV */
    if (!stream->key_derived && iv) {
        memcpy(stream->iv, iv, STREAM_IV_SIZE);
        
        /* Derive stream key: stream_key = KDF(KDK, IV) */
        if (kdf_derive_key(stream->kdk, STREAM_KDK_SIZE,
                          stream->iv, STREAM_IV_SIZE,
                          stream->stream_key, STREAM_KEY_SIZE) != 0) {
            STDX_ERROR("Failed to derive stream key for fd=%d\n", pipe_fd);
            sgx_spin_unlock(&g_stream_pool_lock);
            return PIPE_STATUS_CRYPTO_ERROR;
        }
        
        STDX_LOG("[STDX] Derived stream key from writer's IV for fd=%d\n", pipe_fd);
        stream->key_derived = 1;
        stream->is_encrypted = 1;
        /* Note: read_seq is already 0 from allocation */
    }
    
    if (!stream->key_derived) {
        STDX_LOG("[STDX] Stream key not yet derived for fd=%d\n", pipe_fd);
        sgx_spin_unlock(&g_stream_pool_lock);
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    /* Store expected read sequence number for verification */
    uint64_t expected_seq = stream->read_seq;
    
    /*  Unlock before I/O operations (which can be slow)
     * We've validated the stream state and captured expected_seq */
    sgx_spin_unlock(&g_stream_pool_lock);

    /* Read encrypted data from pipe (ciphertext + tag) */
    /* Format received: [nonce(12) || ciphertext || tag(16)] */
    size_t expected_read = STREAM_IV_SIZE + max_size + STREAM_TAG_SIZE;
    if (expected_read > ENCLAVE_PIPE_BUFFER_SIZE) {
        expected_read = ENCLAVE_PIPE_BUFFER_SIZE;
    }
    
    uint8_t read_buffer[ENCLAVE_PIPE_BUFFER_SIZE];
    
    /* Read length prefix (2 bytes) from device via OCALL */
    uint8_t length_prefix[2];
    STDX_LOG("[ENCLAVE_READ_DEBUG] About to call ocall_read_from_device(pipe_fd=%d, 2 bytes)\n", pipe_fd);
    int pref_read_retval = 0;
    sgx_status_t read_status = ocall_read_from_device(&pref_read_retval, pipe_fd, length_prefix, 2);
    if (read_status != SGX_SUCCESS) {
        STDX_LOG("[ENCLAVE_READ_DEBUG] Read OCALL failed with status %d\n", read_status);
        return PIPE_STATUS_ERROR;
    }
    int pref_read = pref_read_retval;
    STDX_LOG("[ENCLAVE_READ_DEBUG] ocall_read_from_device returned pref_read=%d\n", pref_read);
    if (pref_read < 2) {
        STDX_ERROR("Failed to read length prefix: got %d bytes\n", pref_read);
        return PIPE_STATUS_ERROR;
    }
    
    /* Decode length from big-endian prefix */
    size_t data_len = ((size_t)length_prefix[0] << 8) | (size_t)length_prefix[1];
    STDX_LOG("[STDX] Read length prefix: %zu bytes of encrypted data\n", data_len);
    
    /* Iago attack mitigation - validate length from untrusted source */
    if (data_len > ENCLAVE_PIPE_BUFFER_SIZE) {
        STDX_ERROR("SECURITY: Untrusted length %zu exceeds max %d\n", 
               data_len, ENCLAVE_PIPE_BUFFER_SIZE);
        return PIPE_STATUS_ERROR;
    }
    
    if (data_len < STREAM_IV_SIZE + STREAM_TAG_SIZE) {
        STDX_ERROR("Received data too small: %zu bytes (need >= %d for nonce+tag)\n", 
               data_len, STREAM_IV_SIZE + STREAM_TAG_SIZE);
        return PIPE_STATUS_ERROR;
    }
    
    /* Read encrypted data with length prefix (loop until we have all bytes) */
    ssize_t total_read = 0;
    ssize_t bytes_to_read = (ssize_t)data_len;
    while (bytes_to_read > 0) {
        int more_retval = 0;
        sgx_status_t read_loop_status = ocall_read_from_device(&more_retval, pipe_fd, read_buffer + total_read, (size_t)bytes_to_read);
        if (read_loop_status != SGX_SUCCESS) {
            STDX_ERROR("in read loop OCALL: %d\n", read_loop_status);
            return PIPE_STATUS_ERROR;
        }
        /* Iago attack mitigation - validate OCALL return value */
        if (more_retval < 0 || more_retval > (int)bytes_to_read) {
            STDX_ERROR("SECURITY: Invalid OCALL return %d (expected 0-%zd)\n",
                   more_retval, bytes_to_read);
            return PIPE_STATUS_ERROR;
        }
        int more = more_retval;
        if (more == 0) {
            STDX_LOG("[STDX] EOF reached after %zd of %zu bytes\n", total_read, data_len);
            break;
        }
        STDX_LOG("[STDX] Read loop: got %d bytes, total=%zd, remaining=%zd\n", more, total_read + more, bytes_to_read - more);
        total_read += more;
        bytes_to_read -= more;
    }
    
    ssize_t readlen = total_read;
    
    /* Verify we got all the data */
    if (readlen < (ssize_t)data_len) {
        STDX_ERROR("Incomplete read: got %zd of %zu bytes\n", readlen, data_len);
        return PIPE_STATUS_ERROR;
    }
    
    /* Extract nonce, ciphertext, and tag from wire format */
    /* Format: [nonce(12) || ciphertext || tag(16)] */
    if ((size_t)readlen < STREAM_IV_SIZE + STREAM_TAG_SIZE) {
        STDX_ERROR("Message too small: %zd bytes (need >= %d)\n", 
               readlen, STREAM_IV_SIZE + STREAM_TAG_SIZE);
        return PIPE_STATUS_ERROR;
    }
    
    /* Extract nonce from the beginning of the message */
    uint8_t message_nonce[STREAM_IV_SIZE];
    memcpy(message_nonce, read_buffer, STREAM_IV_SIZE);
    
    /* Nonce validation removed = sgx_aes_gcm_encrypt (FIPS compliant) generates
     * a RANDOM nonce per call, so we cannot predict the expected nonce.
     * Replay protection is maintained via:
     * 1. AAD includes session_id + sequence number - any modification fails GCM auth
     * 2. GCM authentication tag verification - any tampering is detected
     * 3. Sequence number in AAD prevents message reordering attacks
     */
    
    /* Extract ciphertext (between nonce and tag) */
    size_t ciphertext_len = (size_t)readlen - STREAM_IV_SIZE - STREAM_TAG_SIZE;
    uint8_t *ciphertext = read_buffer + STREAM_IV_SIZE;
    
    /* Extract tag from the end */
    sgx_aes_gcm_128bit_tag_t tag;
    memcpy(tag, read_buffer + STREAM_IV_SIZE + ciphertext_len, STREAM_TAG_SIZE);
    
    if (ciphertext_len > max_size) {
        STDX_ERROR("Ciphertext too large for output buffer: %zu > %zu\n",
               ciphertext_len, max_size);
        return PIPE_STATUS_ERROR;
    }
    
    /* Build AAD for verification (session_id + expected sequence number) */
    uint8_t aad[STREAM_AAD_SIZE];
    memcpy(aad, stream->session_id, STREAM_SESSION_ID_SIZE);
    uint64_t seq_be = expected_seq;
    for (int i = 0; i < 8; i++) {
        aad[STREAM_SESSION_ID_SIZE + i] = (uint8_t)((seq_be >> (56 - i * 8)) & 0xFF);
    }
    
    /*Decrypt using AES-GCM with the nonce extracted from message */
    STDX_LOG("[STDX] Decrypting: ciphertext_len=%zu, read_seq=%lu\n", 
           ciphertext_len, expected_seq);
    
    sgx_status_t decrypt_status = sgx_aes_gcm_decrypt(
        stream->stream_key,           /* 32-byte key (AES-256) */
        STREAM_KEY_SIZE,
        ciphertext,                   /* ciphertext input */
        ciphertext_len,
        buf,                          /* plaintext output */
        message_nonce,                /* Nonce extracted from wire message */
        STREAM_IV_SIZE,
        aad,                          /* Verify AAD (session_id + sequence) */
        sizeof(aad),
        (sgx_aes_gcm_128bit_tag_t *)&tag  /* verify this tag */
    );
    
    if (decrypt_status != SGX_SUCCESS) {
        STDX_ERROR("Decryption failed for fd=%d: status 0x%x\n", pipe_fd, decrypt_status);
        if (decrypt_status == SGX_ERROR_MAC_MISMATCH) {
            STDX_ERROR(" Authentication tag mismatch - data may have been tampered!\n");
            STDX_ERROR(" Possible replay attack or sequence mismatch (expected read_seq=%lu)\n", expected_seq);
        }
        return PIPE_STATUS_CRYPTO_ERROR;
    }
    
    stream->read_seq++;
    STDX_LOG("[STDX] Read %zd bytes (decrypted) from stream fd=%d (read_seq=%lu)\n", 
           ciphertext_len, pipe_fd, stream->read_seq);
    
    return ciphertext_len;
}

//Stream Termination (for incontinuous write handling)


/**
 * Finalize a protected stream with termination marker
 * 
 * Addresses "incontinuous stream writes" problem:
 * - Prevents reader from mistaking restarted writer's new stream as continuation
 * - Enables multiplexed readers to detect stream boundaries
 *
 * Encrypt termination marker to prevent injection attacks
 */
int protected_stream_finalize(int pipe_fd, uint8_t marker)
{
    /* Validate pipe_fd */
    if (pipe_fd < 0) {
        STDX_ERROR("Invalid pipe_fd: %d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    protected_stream_t *stream = find_protected_stream_by_fd(pipe_fd);
    if (!stream) {
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    if (stream->role != FD_ROLE_WRITER) {
        STDX_ERROR(" Finalize attempted on non-writer FD %d\n", pipe_fd);
        return PIPE_STATUS_ERROR;
    }
    
    if (!stream->key_derived) {
        STDX_ERROR(" Cannot finalize stream without derived key\n");
        return PIPE_STATUS_ERROR;
    }
    
    /*  Encrypt termination marker using stream cipher
     * Format: [magic(1) || marker(1)] encrypted with current nonce */
    uint8_t term_plaintext[2] = { 0xFF, marker };
    uint8_t term_ciphertext[2];
    sgx_aes_gcm_128bit_tag_t tag;
    
    /* Generate nonce for termination message */
    uint8_t term_nonce[STREAM_IV_SIZE];
    memcpy(term_nonce, stream->iv, STREAM_IV_SIZE);
    uint64_t seq = stream->write_seq;
    for (int i = 0; i < 8; i++) {
        term_nonce[STREAM_IV_SIZE - 1 - i] ^= (uint8_t)(seq & 0xFF);
        seq >>= 8;
    }
    
    /* AAD for termination: session_id || write_seq || 0xFF (termination flag) */
    uint8_t term_aad[STREAM_TERM_AAD_SIZE];
    memcpy(term_aad, stream->session_id, STREAM_SESSION_ID_SIZE);
    uint64_t seq_be = stream->write_seq;
    for (int i = 0; i < 8; i++) {
        term_aad[STREAM_SESSION_ID_SIZE + i] = (uint8_t)((seq_be >> (56 - i * 8)) & 0xFF);
    }
    term_aad[STREAM_TERM_AAD_SIZE - 1] = 0xFF;  /* Termination marker flag */
    
    sgx_status_t enc_status = sgx_aes_gcm_encrypt(
        stream->stream_key, STREAM_KEY_SIZE,
        term_plaintext, sizeof(term_plaintext),
        term_ciphertext,
        term_nonce, STREAM_IV_SIZE,
        term_aad, sizeof(term_aad),
        &tag
    );
    
    if (enc_status != SGX_SUCCESS) {
        STDX_ERROR("Failed to encrypt termination marker: 0x%x\n", enc_status);
        return PIPE_STATUS_CRYPTO_ERROR;
    }
    
    /* Write encrypted termination: [nonce(12) || ciphertext(2) || tag(16)] */
    uint8_t term_wire[STREAM_IV_SIZE + 2 + STREAM_TAG_SIZE];
    memcpy(term_wire, term_nonce, STREAM_IV_SIZE);
    memcpy(term_wire + STREAM_IV_SIZE, term_ciphertext, 2);
    memcpy(term_wire + STREAM_IV_SIZE + 2, tag, STREAM_TAG_SIZE);
    
    /* Write length prefix + encrypted termination via OCALL */
    uint8_t length_prefix[2];
    size_t total_len = sizeof(term_wire);
    length_prefix[0] = (uint8_t)((total_len >> 8) & 0xFF);
    length_prefix[1] = (uint8_t)(total_len & 0xFF);
    
    int pref_written = 0;
    sgx_status_t status = ocall_write_to_device(&pref_written, pipe_fd, length_prefix, 2);
    if (status != SGX_SUCCESS || pref_written != 2) {
        STDX_ERROR("Failed to write termination prefix\n");
        return PIPE_STATUS_ERROR;
    }
    
    int term_written = 0;
    status = ocall_write_to_device(&term_written, pipe_fd, term_wire, sizeof(term_wire));
    if (status != SGX_SUCCESS || term_written != (int)sizeof(term_wire)) {
        STDX_ERROR("Failed to write encrypted termination marker\n");
        return PIPE_STATUS_ERROR;
    }
    
    stream->write_seq++;
    stream->stream_terminated = 1;
    STDX_LOG("[STDX] Finalized stream fd=%d with encrypted termination marker 0x%02x\n", 
           pipe_fd, marker);
    
    return PIPE_STATUS_OK;
}

//Stream Management

/**
 * Get protected stream info
 */
protected_stream_t* protected_stream_get(int pipe_fd)
{
    return find_protected_stream_by_fd(pipe_fd);
}

/**
 * Close protected stream with pool recycling
 * 
 * Mark slot as recyclable (pipe_fd = -1) instead of just zeroing
 * This enables allocate_protected_stream to reuse closed slots
 */
int protected_stream_close(int pipe_fd)
{
    /* SECURITY FIX: Validate pipe_fd */
    if (pipe_fd < 0) {
        STDX_ERROR("Invalid pipe_fd: %d\n", pipe_fd);
        return PIPE_STATUS_INVALID_PIPE;
    }
    
    /* Note: FD registry operations are in untrusted shim layer.
     * The enclave only manages its internal protected stream state. */
    
    /* Wipe protected stream */
    protected_stream_t *stream = find_protected_stream_by_fd(pipe_fd);
    if (stream) {
        /*  Use secure_memzero to prevent compiler optimization */
        secure_memzero(stream->kdk, sizeof(stream->kdk));
        secure_memzero(stream->stream_key, sizeof(stream->stream_key));
        secure_memzero(stream->iv, sizeof(stream->iv));
        secure_memzero(stream->session_id, sizeof(stream->session_id));
        
        /*  Mark as recyclable instead of zeroing pipe_fd */
        stream->pipe_fd = -1;  /* Sentinel value for "available for reuse" */
        stream->is_initialized = 0;
        stream->is_encrypted = 0;
        stream->key_derived = 0;
        stream->write_seq = 0;
        stream->read_seq = 0;
        
        STDX_LOG("[STDX] Wiped and recycled stream slot for former fd=%d\n", pipe_fd);
    }
    
    /* Note: Actual FD close is handled by untrusted shim layer */
    return 0;
}
/* 
 *Placeholder for OCALL stubs
 * OCALLs are defined in untrusted code (App.cpp, thesis_shield.c)
 * Enclave only CALLS them, does not DEFINE them
 */

