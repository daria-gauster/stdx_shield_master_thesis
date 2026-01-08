#ifndef _ENCLAVE_PIPE_H_
#define _ENCLAVE_PIPE_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pipe configuration */
#define ENCLAVE_PIPE_BUFFER_SIZE 4096
#define ENCLAVE_PIPE_MAX_PIPES 10
#define ENCLAVE_PIPE_ID_INVALID -1

/* Pipe status codes */
typedef enum {
    PIPE_STATUS_OK = 0,
    PIPE_STATUS_ERROR = -1,
    PIPE_STATUS_FULL = -2,
    PIPE_STATUS_EMPTY = -3,
    PIPE_STATUS_INVALID_PIPE = -4,
    PIPE_STATUS_NOT_INITIALIZED = -5
} pipe_status_t;

/* Pipe structure - represents a unidirectional communication channel */
typedef struct {
    int pipe_id;                          /* Unique pipe identifier */
    uint8_t buffer[ENCLAVE_PIPE_BUFFER_SIZE];  /* Data buffer */
    size_t buffer_pos;                    /* Current read position */
    size_t buffer_size;                   /* Current data size */
    uint8_t is_open;                      /* Pipe open flag */
    uint8_t is_initialized;               /* Initialization flag */
} enclave_pipe_t;

/* Pipe pair structure - represents bidirectional communication */
typedef struct {
    enclave_pipe_t pipe_forward;          /* A -> B */
    enclave_pipe_t pipe_backward;         /* B -> A */
} enclave_pipe_pair_t;

/**
 * Initialize a pipe structure
 * 
 * Parameters:
 *   pipe [IN/OUT] Pointer to pipe structure to initialize
 *   pipe_id [IN]  Unique identifier for this pipe
 * 
 * Returns:
 *   PIPE_STATUS_OK on success, error code otherwise
 */
pipe_status_t enclave_pipe_init(enclave_pipe_t* pipe, int pipe_id);

/**
 * Deinitialize/close a pipe
 * 
 * Parameters:
 *   pipe [IN/OUT] Pointer to pipe structure
 * 
 * Returns:
 *   PIPE_STATUS_OK on success, error code otherwise
 */
pipe_status_t enclave_pipe_close(enclave_pipe_t* pipe);

/**
 * Write data to a pipe
 * 
 * Parameters:
 *   pipe [IN/OUT] Pointer to target pipe
 *   data [IN]     Data to write
 *   size [IN]     Number of bytes to write
 * 
 * Returns:
 *   Number of bytes written on success, error code otherwise
 */
int enclave_pipe_write(enclave_pipe_t* pipe, const uint8_t* data, size_t size);

/**
 * Read data from a pipe
 * 
 * Parameters:
 *   pipe [IN/OUT] Pointer to source pipe
 *   buf  [OUT]    Buffer to read data into
 *   size [IN]     Maximum bytes to read
 * 
 * Returns:
 *   Number of bytes read on success, error code otherwise
 */
int enclave_pipe_read(enclave_pipe_t* pipe, uint8_t* buf, size_t size);

/**
 * Check how much data is available in a pipe
 * 
 * Parameters:
 *   pipe [IN] Pointer to pipe
 * 
 * Returns:
 *   Number of bytes available, error code otherwise
 */
int enclave_pipe_available(const enclave_pipe_t* pipe);

/**
 * Flush/clear a pipe buffer
 * 
 * Parameters:
 *   pipe [IN/OUT] Pointer to pipe to flush
 * 
 * Returns:
 *   PIPE_STATUS_OK on success, error code otherwise
 */
pipe_status_t enclave_pipe_flush(enclave_pipe_t* pipe);

/**
 * Initialize a bidirectional pipe pair between two enclaves
 * 
 * Parameters:
 *   pair [IN/OUT]     Pointer to pipe pair structure
 *   pipe_pair_id [IN] Unique identifier for this pipe pair
 * 
 * Returns:
 *   PIPE_STATUS_OK on success, error code otherwise
 */
pipe_status_t enclave_pipe_pair_init(enclave_pipe_pair_t* pair, int pipe_pair_id);

/**
 * Close a bidirectional pipe pair
 * 
 * Parameters:
 *   pair [IN/OUT] Pointer to pipe pair to close
 * 
 * Returns:
 *   PIPE_STATUS_OK on success, error code otherwise
 */
pipe_status_t enclave_pipe_pair_close(enclave_pipe_pair_t* pair);

/**
 * Write to the forward pipe of a pair (A -> B)
 * 
 * Parameters:
 *   pair [IN/OUT] Pointer to pipe pair
 *   data [IN]     Data to write
 *   size [IN]     Number of bytes to write
 * 
 * Returns:
 *   Number of bytes written on success, error code otherwise
 */
int enclave_pipe_pair_write_forward(enclave_pipe_pair_t* pair, const uint8_t* data, size_t size);

/**
 * Read from the backward pipe of a pair (B -> A)
 * 
 * Parameters:
 *   pair [IN/OUT] Pointer to pipe pair
 *   buf  [OUT]    Buffer to read data into
 *   size [IN]     Maximum bytes to read
 * 
 * Returns:
 *   Number of bytes read on success, error code otherwise
 */
int enclave_pipe_pair_read_backward(enclave_pipe_pair_t* pair, uint8_t* buf, size_t size);

/**
 * Write to the backward pipe of a pair (B -> A)
 * 
 * Parameters:
 *   pair [IN/OUT] Pointer to pipe pair
 *   data [IN]     Data to write
 *   size [IN]     Number of bytes to write
 * 
 * Returns:
 *   Number of bytes written on success, error code otherwise
 */
int enclave_pipe_pair_write_backward(enclave_pipe_pair_t* pair, const uint8_t* data, size_t size);

/**
 * Read from the forward pipe of a pair (A -> B)
 * 
 * Parameters:
 *   pair [IN/OUT] Pointer to pipe pair
 *   buf  [OUT]    Buffer to read data into
 *   size [IN]     Maximum bytes to read
 * 
 * Returns:
 *   Number of bytes read on success, error code otherwise
 */
int enclave_pipe_pair_read_forward(enclave_pipe_pair_t* pair, uint8_t* buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _ENCLAVE_PIPE_H_ */
