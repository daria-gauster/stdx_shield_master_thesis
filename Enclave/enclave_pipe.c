#include "enclave_pipe.h"
#include <string.h>

/**
 * Initialize a pipe structure
 */
pipe_status_t enclave_pipe_init(enclave_pipe_t* pipe, int pipe_id)
{
    if (!pipe) {
        return PIPE_STATUS_ERROR;
    }
    
    pipe->pipe_id = pipe_id;
    pipe->buffer_pos = 0;
    pipe->buffer_size = 0;
    pipe->is_open = 1;
    pipe->is_initialized = 1;
    
    /* Initialize buffer */
    int i;
    for (i = 0; i < ENCLAVE_PIPE_BUFFER_SIZE; i++) {
        pipe->buffer[i] = 0;
    }
    
    return PIPE_STATUS_OK;
}

/**
 * Deinitialize/close a pipe
 */
pipe_status_t enclave_pipe_close(enclave_pipe_t* pipe)
{
    if (!pipe || !pipe->is_initialized) {
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    pipe->is_open = 0;
    pipe->buffer_size = 0;
    pipe->buffer_pos = 0;
    
    return PIPE_STATUS_OK;
}

/**
 * Write data to a pipe
 */
int enclave_pipe_write(enclave_pipe_t* pipe, const uint8_t* data, size_t size)
{
    if (!pipe || !pipe->is_initialized || !pipe->is_open) {
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    if (!data || size == 0) {
        return 0;
    }
    
    /* Check if buffer has space */
    if (pipe->buffer_size + size > ENCLAVE_PIPE_BUFFER_SIZE) {
        /* Compact buffer first by removing read data */
        if (pipe->buffer_pos > 0) {
            memmove(pipe->buffer, 
                   pipe->buffer + pipe->buffer_pos,
                   pipe->buffer_size - pipe->buffer_pos);
            pipe->buffer_size -= pipe->buffer_pos;
            pipe->buffer_pos = 0;
        }
        
        /* Check again after compaction */
        if (pipe->buffer_size + size > ENCLAVE_PIPE_BUFFER_SIZE) {
            return PIPE_STATUS_FULL;
        }
    }
    
    /* Write data to buffer */
    memcpy(pipe->buffer + pipe->buffer_size, data, size);
    pipe->buffer_size += size;
    
    return (int)size;
}

/**
 * Read data from a pipe
 */
int enclave_pipe_read(enclave_pipe_t* pipe, uint8_t* buf, size_t size)
{
    if (!pipe || !pipe->is_initialized || !pipe->is_open) {
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    if (!buf || size == 0) {
        return 0;
    }
    
    /* Calculate how much data is available */
    size_t available = pipe->buffer_size - pipe->buffer_pos;
    if (available == 0) {
        return PIPE_STATUS_EMPTY;
    }
    
    /* Read min(available, requested size) */
    size_t to_read = (available < size) ? available : size;
    
    memcpy(buf, pipe->buffer + pipe->buffer_pos, to_read);
    pipe->buffer_pos += to_read;
    
    /* Compact buffer if all data has been read */
    if (pipe->buffer_pos >= pipe->buffer_size) {
        pipe->buffer_pos = 0;
        pipe->buffer_size = 0;
    }
    
    return (int)to_read;
}

/**
 * Check how much data is available in a pipe
 */
int enclave_pipe_available(const enclave_pipe_t* pipe)
{
    if (!pipe || !pipe->is_initialized || !pipe->is_open) {
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    return (int)(pipe->buffer_size - pipe->buffer_pos);
}

/**
 * Flush/clear a pipe buffer
 */
pipe_status_t enclave_pipe_flush(enclave_pipe_t* pipe)
{
    if (!pipe || !pipe->is_initialized) {
        return PIPE_STATUS_NOT_INITIALIZED;
    }
    
    pipe->buffer_pos = 0;
    pipe->buffer_size = 0;
    memset(pipe->buffer, 0, ENCLAVE_PIPE_BUFFER_SIZE);
    
    return PIPE_STATUS_OK;
}

/**
 * Initialize a bidirectional pipe pair between two enclaves
 */
pipe_status_t enclave_pipe_pair_init(enclave_pipe_pair_t* pair, int pipe_pair_id)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    pipe_status_t ret1 = enclave_pipe_init(&pair->pipe_forward, pipe_pair_id * 2);
    pipe_status_t ret2 = enclave_pipe_init(&pair->pipe_backward, pipe_pair_id * 2 + 1);
    
    if (ret1 != PIPE_STATUS_OK || ret2 != PIPE_STATUS_OK) {
        return PIPE_STATUS_ERROR;
    }
    
    return PIPE_STATUS_OK;
}

/**
 * Close a bidirectional pipe pair
 */
pipe_status_t enclave_pipe_pair_close(enclave_pipe_pair_t* pair)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    enclave_pipe_close(&pair->pipe_forward);
    enclave_pipe_close(&pair->pipe_backward);
    
    return PIPE_STATUS_OK;
}

/**
 * Write to the forward pipe of a pair (A -> B)
 */
int enclave_pipe_pair_write_forward(enclave_pipe_pair_t* pair, const uint8_t* data, size_t size)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    return enclave_pipe_write(&pair->pipe_forward, data, size);
}

/**
 * Read from the backward pipe of a pair (B -> A)
 */
int enclave_pipe_pair_read_backward(enclave_pipe_pair_t* pair, uint8_t* buf, size_t size)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    return enclave_pipe_read(&pair->pipe_backward, buf, size);
}

/**
 * Write to the backward pipe of a pair (B -> A)
 */
int enclave_pipe_pair_write_backward(enclave_pipe_pair_t* pair, const uint8_t* data, size_t size)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    return enclave_pipe_write(&pair->pipe_backward, data, size);
}

/**
 * Read from the forward pipe of a pair (A -> B)
 */
int enclave_pipe_pair_read_forward(enclave_pipe_pair_t* pair, uint8_t* buf, size_t size)
{
    if (!pair) {
        return PIPE_STATUS_ERROR;
    }
    
    return enclave_pipe_read(&pair->pipe_forward, buf, size);
}
