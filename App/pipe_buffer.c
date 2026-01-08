/* Shared pipe buffer implementation for inter-enclave communication
 * This is linked directly (not via OCALL) to avoid SGX marshalling issues
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

#define MAX_PIPE_DATA 1024

/* Global buffers for pipe communication between enclaves */
struct {
    uint8_t data[MAX_PIPE_DATA];
    size_t write_pos;
    size_t read_pos;
} g_pipe_buffers[2] = {0};  /* 2 buffers for 2 bidirectional pipes */

/* Helper to map FD to buffer index
 * Pipe 1->2: FDs 3 (read end) and 9 (write end) -> buffer[0]
 * Pipe 2->1: FDs 10 (read end) and 11 (write end) -> buffer[1]
 */
static int fd_to_buf_idx(int fd) {
    switch(fd) {
        case 3:   return 0;  /* pipefd_1to2[0] (read) */
        case 9:   return 0;  /* pipefd_1to2[1] (write) */
        case 10:  return 1;  /* pipefd_2to1[0] (read) */
        case 11:  return 1;  /* pipefd_2to1[1] (write) */
        default:  return -1;
    }
}

/* Direct implementation (not OCALL) for pipe writing */
int direct_write_to_device(int fd, const uint8_t *data, size_t size)
{
    int idx = fd_to_buf_idx(fd);
    if (idx < 0 || !data || size == 0) {
        printf("[DIRECT_WRITE] Invalid fd=%d or size=%zu\n", fd, size);
        return -1;
    }
    
    /* Check if write would exceed buffer */
    if (g_pipe_buffers[idx].write_pos + size > MAX_PIPE_DATA) {
        printf("[DIRECT_WRITE] Buffer overflow: fd=%d, write_pos=%zu, requested=%zu, max=%d\n",
               fd, g_pipe_buffers[idx].write_pos, size, MAX_PIPE_DATA);
        return 0;  /* Can't write, buffer full */
    }
    
    /* Append data to buffer */
    memcpy(g_pipe_buffers[idx].data + g_pipe_buffers[idx].write_pos, data, size);
    g_pipe_buffers[idx].write_pos += size;
    
    printf("[DIRECT_WRITE] Wrote %zu bytes to buffer fd=%d (total in buffer: %zu)\n", 
           size, fd, g_pipe_buffers[idx].write_pos - g_pipe_buffers[idx].read_pos);
    return (int)size;
}

/* Direct implementation (not OCALL) for pipe reading */
int direct_read_from_device(int fd, uint8_t *buf, size_t size)
{
    int idx = fd_to_buf_idx(fd);
    if (idx < 0 || !buf || size == 0) {
        printf("[DIRECT_READ] Invalid fd=%d or buf\n", fd);
        return 0;
    }
    
    /* Check how much data is available to read */
    size_t available = g_pipe_buffers[idx].write_pos - g_pipe_buffers[idx].read_pos;
    if (available == 0) {
        printf("[DIRECT_READ] No data in buffer fd=%d\n", fd);
        return 0;
    }
    
    /* Read up to size bytes from buffer */
    size_t to_read = (available < size) ? available : size;
    memcpy(buf, g_pipe_buffers[idx].data + g_pipe_buffers[idx].read_pos, to_read);
    g_pipe_buffers[idx].read_pos += to_read;
    
    /* Reset if buffer is fully consumed */
    if (g_pipe_buffers[idx].read_pos >= g_pipe_buffers[idx].write_pos) {
        g_pipe_buffers[idx].read_pos = 0;
        g_pipe_buffers[idx].write_pos = 0;
    }
    
    printf("[DIRECT_READ] Read %zu bytes from buffer fd=%d (remaining: %zu)\n", 
           to_read, fd, g_pipe_buffers[idx].write_pos - g_pipe_buffers[idx].read_pos);
    return (int)to_read;
}
