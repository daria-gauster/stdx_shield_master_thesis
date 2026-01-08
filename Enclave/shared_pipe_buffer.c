/* Shared pipe buffer implementation for inter-enclave communication
 * This is compiled into both the enclave and app to avoid SGX OCALL marshalling issues
 * 
 * The buffer lives in the untrusted app space, but both enclave and app can access it
 * through regular function calls (no OCALL marshalling needed).
 */

#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include "sgx_trts.h"  /* For printf in enclave */

#define MAX_PIPE_DATA 1024

/* Global buffers for pipe communication between enclaves */
struct {
    uint8_t data[MAX_PIPE_DATA];
    size_t write_pos;
    size_t read_pos;
} g_shared_pipe_buffers[2] = {0};  /* 2 buffers for 2 bidirectional pipes */

/* Helper to map FD to buffer index
 * Pipe 1->2: FDs 3 (read end) and 9 (write end) -> buffer[0]
 * Pipe 2->1: FDs 10 (read end) and 11 (write end) -> buffer[1]
 */
static int shared_fd_to_buf_idx(int fd) {
    switch(fd) {
        case 3:   return 0;  /* pipefd_1to2[0] (read) */
        case 9:   return 0;  /* pipefd_1to2[1] (write) */
        case 10:  return 1;  /* pipefd_2to1[0] (read) */
        case 11:  return 1;  /* pipefd_2to1[1] (write) */
        default:  return -1;
    }
}

/* Direct implementation for pipe writing - NO OCALL! */
int shared_write_to_device(int fd, const uint8_t *data, size_t size)
{
    int idx = shared_fd_to_buf_idx(fd);
    if (idx < 0 || !data || size == 0) {
        printf("[SHARED_WRITE] Invalid fd=%d or size=%zu\n", fd, size);
        return -1;
    }
    
    /* Check if write would exceed buffer */
    if (g_shared_pipe_buffers[idx].write_pos + size > MAX_PIPE_DATA) {
        printf("[SHARED_WRITE] Buffer overflow: fd=%d, write_pos=%zu, requested=%zu, max=%d\n",
               fd, g_shared_pipe_buffers[idx].write_pos, size, MAX_PIPE_DATA);
        return 0;
    }
    
    /* Append data to buffer */
    memcpy(g_shared_pipe_buffers[idx].data + g_shared_pipe_buffers[idx].write_pos, data, size);
    g_shared_pipe_buffers[idx].write_pos += size;
    
    printf("[SHARED_WRITE] Wrote %zu bytes to buffer fd=%d (total: %zu)\n", 
           size, fd, g_shared_pipe_buffers[idx].write_pos - g_shared_pipe_buffers[idx].read_pos);
    return (int)size;
}

/* Direct implementation for pipe reading - NO OCALL! */
int shared_read_from_device(int fd, uint8_t *buf, size_t size)
{
    int idx = shared_fd_to_buf_idx(fd);
    if (idx < 0 || !buf || size == 0) {
        printf("[SHARED_READ] Invalid fd=%d or buf\n", fd);
        return 0;
    }
    
    /* Check how much data is available */
    size_t available = g_shared_pipe_buffers[idx].write_pos - g_shared_pipe_buffers[idx].read_pos;
    if (available == 0) {
        printf("[SHARED_READ] No data in buffer fd=%d\n", fd);
        return 0;
    }
    
    /* Read up to size bytes */
    size_t to_read = (available < size) ? available : size;
    memcpy(buf, g_shared_pipe_buffers[idx].data + g_shared_pipe_buffers[idx].read_pos, to_read);
    g_shared_pipe_buffers[idx].read_pos += to_read;
    
    /* Reset if fully consumed */
    if (g_shared_pipe_buffers[idx].read_pos >= g_shared_pipe_buffers[idx].write_pos) {
        g_shared_pipe_buffers[idx].read_pos = 0;
        g_shared_pipe_buffers[idx].write_pos = 0;
    }
    
    printf("[SHARED_READ] Read %zu bytes from buffer fd=%d (remaining: %zu)\n", 
           to_read, fd, g_shared_pipe_buffers[idx].write_pos - g_shared_pipe_buffers[idx].read_pos);
    return (int)to_read;
}
