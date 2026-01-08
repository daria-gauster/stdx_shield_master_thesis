#ifndef _ENCLAVE_PIPE_STDX_H_
#define _ENCLAVE_PIPE_STDX_H_

#include <stdint.h>
#include <stddef.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

// FD Registry Integration
// Import FD registry types/API from shim layer (single source of truth)
#include "../shim/fd_registry.h"

// Stream Cipher Infrastructure (SCONE-based)

/* Pipe configuration */
#define ENCLAVE_PIPE_BUFFER_SIZE 4096
#define ENCLAVE_PIPE_MAX_PIPES 10
#define ENCLAVE_PIPE_ID_INVALID -1

// AES-256-GCM parameters
#define STREAM_KEY_SIZE 32      // AES-256
#define STREAM_IV_SIZE 12       /* 96-bit IV for AES-GCM (NIST recommended) */
#define STREAM_KDK_SIZE 32      /* Key Derivation Key from CAS */
#define STREAM_TAG_SIZE 16
#define STREAM_SESSION_ID_SIZE 8

// AAD format: session_id (8) + sequence (8) = 16 bytes
#define STREAM_AAD_SIZE (STREAM_SESSION_ID_SIZE + 8)

// Termination AAD: session_id + sequence + marker = 17 bytes
#define STREAM_TERM_AAD_SIZE (STREAM_SESSION_ID_SIZE + 8 + 1)

// Compile-time size validation
#define STATIC_ASSERT(cond, msg) typedef char static_assert_##msg[(cond) ? 1 : -1]

/* Verify AAD sizes at compile time */
STATIC_ASSERT(STREAM_AAD_SIZE == 16, aad_size_must_be_16_bytes);
STATIC_ASSERT(STREAM_TERM_AAD_SIZE == 17, term_aad_size_must_be_17_bytes);

// Status codes (extends enclave_pipe.h with crypto errors)
#ifndef PIPE_STATUS_CRYPTO_ERROR
#define PIPE_STATUS_CRYPTO_ERROR (-6)
#define PIPE_STATUS_TERMINATED (-7)
#endif

// Protected stream state
typedef struct {
    int pipe_fd;
    int pipe_id;
    
    uint8_t session_id[8];  // Unique session ID for AAD binding
    
    // SCONE KDK and derived keys
    uint8_t kdk[STREAM_KDK_SIZE];          /* Key Derivation Key (from CAS) */
    uint8_t iv[STREAM_IV_SIZE];            /* Initialization Vector (Nonce) */
    uint8_t stream_key[STREAM_KEY_SIZE];   /* Derived stream cipher key */
    
    /* Encryption/decryption state */
    uint8_t is_initialized;                /* KDK has been set */
    uint8_t is_encrypted;                  /* Using stream cipher */
    uint8_t key_derived;                   /* Stream key has been derived */
    
    /* Role and status */
    fd_role_t role;                        /* READER or WRITER */
    uint8_t stream_terminated;             // Detect discontinuous writes
    
    // Buffering for stream ops
    uint8_t buffer[ENCLAVE_PIPE_BUFFER_SIZE];
    size_t buffer_pos;
    size_t buffer_size;
    
    // Separate sequence numbers for write/read (allows same stream for both with unique nonces)
    uint64_t write_seq;
    uint64_t read_seq;                     /* Sequence number for reads (expected nonce) */
} protected_stream_t;

// Core Pipe API

// Create protected pipe - both FDs registered as READER/WRITER
int protected_pipe_create(int pipefd[2]);

// Initialize protected stream with KDK from CAS (32 bytes)
int protected_stream_init_kdk(int pipe_fd, const uint8_t *kdk, size_t kdk_len);

// Write data to protected stream - generates IV on first write, encrypts data
ssize_t protected_stream_write(int pipe_fd, const uint8_t *data, size_t size, uint8_t *iv_out);

// Read from protected stream - reads IV on first read, derives key, decrypts data
ssize_t protected_stream_read(int pipe_fd, const uint8_t *iv, uint8_t *buf, size_t max_size);

// Finalize stream (write termination marker) - prevents reader confusion
int protected_stream_finalize(int pipe_fd, uint8_t marker);

// Close protected stream and clean up
int protected_stream_close(int pipe_fd);

// Get protected stream info (returns NULL if not found)
protected_stream_t* protected_stream_get(int pipe_fd);

// SCONE CAS Integration (OCALLs)
// OCALL to retrieve KDK from SCONE CAS - declared in Enclave_u.h

/**
 * OCALL: Write encrypted data to shared character device/pipe
 * 
 * Parameters:
 *   fd   [IN] File descriptor
 *   data [IN] Data to write
 *   size [IN] Data size
 * 
 * Returns:
 *   Bytes written, or -1 on error
 *
 * NOTE: Declared in auto-generated Enclave_u.h (untrusted side only)
 */

/**
 * OCALL: Read encrypted data from shared character device/pipe
 * 
 * Parameters:
 *   fd   [IN] File descriptor
 *   buf  [OUT] Buffer for data
 *   size [IN] Max bytes to read
 * 
 * Returns:
 *   Bytes read, or -1 on error
 *
 * NOTE: Declared in auto-generated Enclave_u.h (untrusted side only)
 */

/* 
 * Enclave Lifecycle with Shim Integration
 * (App/Shim side only - not for enclave/trusted code)
 */

/* These are untrusted functions - only available in App/Shim context */
#if !defined(ENCLAVE_CONTEXT)

#include <sgx_urts.h>

/**
 * Initialize enclave with FD registry
 * (Legacy single-instance pattern, optional)
 */
int initialize_enclave(void);

/**
 * Create enclave instance (multi-instance pattern)
 */
int shield_create_enclave(sgx_enclave_id_t *out_eid);

/**
 * Destroy enclave instance
 */
void shield_destroy_enclave(sgx_enclave_id_t eid);

/**
 * Cleanup global state and FD registry
 */
void cleanup_enclave(void);

#endif /* !ENCLAVE_CONTEXT */

#ifdef __cplusplus
}
#endif

#endif /* _ENCLAVE_PIPE_STDX_H_ */
