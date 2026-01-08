#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <pthread.h>  /* SECURITY FIX: Thread safety */

# include <unistd.h>
# include <pwd.h>
# define MAX_PATH FILENAME_MAX

#include "sgx_urts.h"
#include "sgx_error.h"
#include "App.h"
#include "Enclave_u.h"
#include "test_framework.h"

/* Global EID shared by multiple threads */
sgx_enclave_id_t global_eid = 0;
static pthread_mutex_t g_buffer_mutex = PTHREAD_MUTEX_INITIALIZER;  // Thread-safe buffer access

// App-side pipe buffers (untrusted memory)
#define MAX_PIPE_DATA 1024
struct {
    uint8_t data[MAX_PIPE_DATA];
    size_t write_pos;
    size_t read_pos;
} g_pipe_buffers[2] = {{{0}, 0, 0}, {{0}, 0, 0}};

// Map FD to buffer index (pairs map to same buffer)
int fd_to_buf_idx(int fd) {
    // Hardcoded pipe mappings
    switch(fd) {
        case 3:   return 0;   /* pipefd_1to2[0] (read) */
        case 9:   return 0;   /* pipefd_1to2[1] (write) */
        case 10:  return 1;   /* pipefd_2to1[0] (read) */
        case 11:  return 1;   /* pipefd_2to1[1] (write) */
    }
    
    // Dynamic pipes: map consecutive pairs to alternating buffers
    // FDs 3-4→buf[0], 5-6→buf[1], 7-8→buf[0], etc.
    if (fd < 3 || fd > 99) {
        return -1;
    }
    
    return ((fd >> 1) % 2);
}

// Debug flag: STDX_RELEASE_BUILD=1 for production
#ifdef STDX_RELEASE_BUILD
#define STDX_DEBUG_FLAG 0
#else
#define STDX_DEBUG_FLAG SGX_DEBUG_FLAG
#endif

int initialize_enclave(void)
{
    sgx_status_t ret = SGX_ERROR_UNEXPECTED;
    
    ret = sgx_create_enclave(ENCLAVE_FILENAME, STDX_DEBUG_FLAG, NULL, NULL, &global_eid, NULL);
    if (ret != SGX_SUCCESS) {
        sgx_print_error(ret);
        return -1;
    }

    return 0;
}

// Create a new enclave instance (returns EID via out_eid pointer)
int create_enclave_instance(sgx_enclave_id_t* out_eid)
{
    if (!out_eid) {
        printf("Error: out_eid pointer is NULL\n");
        return -1;
    }
    
    sgx_enclave_id_t eid = 0;
    sgx_status_t ret = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, 
                                          NULL, NULL, &eid, NULL);
    
    if (ret != SGX_SUCCESS) {
        sgx_print_error(ret);
        return -1;
    }
    
    *out_eid = eid;
    printf("Successfully created enclave instance with EID: %lu\n", eid);
    return 0;
}

// Create multiple enclave instances at once
int create_multiple_enclaves(int count, sgx_enclave_id_t* out_eids)
{
    if (!out_eids || count <= 0) {
        printf("Error: invalid parameters for create_multiple_enclaves\n");
        return 0;
    }
    
    int created = 0;
    for (int i = 0; i < count; i++) {
        if (create_enclave_instance(&out_eids[i]) == 0) {
            created++;
            printf("Created enclave instance %d/%d\n", created, count);
        } else {
            printf("Failed to create enclave instance %d\n", i);
            break;
        }
    }
    
    return created;
}

/**
 * destroy_enclave_instance()
 * Destroy a single enclave instance.
 * 
 * Parameters:
 *   eid The enclave ID to destroy
 * 
 * Returns:
 *   0  on success
 *  -1  on failure
 */
int destroy_enclave_instance(sgx_enclave_id_t eid)
{
    if (!eid) {
        printf("Warning: destroy_enclave_instance called with NULL EID\n");
        return -1;
    }
    
    sgx_status_t ret = sgx_destroy_enclave(eid);
    
    if (ret != SGX_SUCCESS) {
        printf("Warning: failed to destroy enclave %lu\n", eid);
        sgx_print_error(ret);
        return -1;
    }
    
    printf("Successfully destroyed enclave instance: %lu\n", eid);
    return 0;
}

/**
 * destroy_multiple_enclaves()
 * Convenience function to destroy multiple enclave instances.
 * 
 * Parameters:
 *   eids  Array of enclave IDs to destroy
 *   count Number of IDs in array
 */
void destroy_multiple_enclaves(sgx_enclave_id_t* eids, int count)
{
    if (!eids || count <= 0) {
        return;
    }
    
    for (int i = 0; i < count; i++) {
        if (eids[i] != 0) {
            destroy_enclave_instance(eids[i]);
        }
    }
}

/* OCall functions */
extern "C" {

void ocall_print_string(const char *str)
{
    /* Proxy/Bridge will check the length and null-terminate 
     * the input string to prevent buffer overflow. 
     */
    printf("%s", str);
}

/* Global counters to track OCALL execution */
int ocall_write_count = 0;
int ocall_read_count = 0;

/* SECURITY: Control debug output via compile flag
 * Default to 0 for production - set -DSTDX_DEBUG=1 for debug builds */
#ifndef STDX_DEBUG
#define STDX_DEBUG 0
#endif

int ocall_write_to_device(int fd, const uint8_t *data, size_t size)
{
#if STDX_DEBUG
    fprintf(stderr, "ocall_write_to_device called with fd=%d size=%zu\n", fd, size);
    fflush(stderr);
#endif
    
    /* SECURITY FIX: Removed debug file writes that leaked crypto data to /tmp */
    
    /* SECURITY FIX: Thread-safe buffer access */
    pthread_mutex_lock(&g_buffer_mutex);
    
    ocall_write_count++;
    
    int idx = fd_to_buf_idx(fd);
    
    if (idx < 0 || !data || size == 0) {
        pthread_mutex_unlock(&g_buffer_mutex);
        return -1;
    }
    
    /* SECURITY FIX: Integer overflow check */
    if (size > MAX_PIPE_DATA || g_pipe_buffers[idx].write_pos > MAX_PIPE_DATA - size) {
        pthread_mutex_unlock(&g_buffer_mutex);
        return 0;
    }
    
    /* Append data to buffer */
    memcpy(g_pipe_buffers[idx].data + g_pipe_buffers[idx].write_pos, data, size);
    g_pipe_buffers[idx].write_pos += size;
    
    pthread_mutex_unlock(&g_buffer_mutex);
    return (int)size;
}

int ocall_read_from_device(int fd, uint8_t *buf, size_t size)
{
#if STDX_DEBUG
    fprintf(stderr, "ocall_read_from_device called with fd=%d size=%zu\n", fd, size);
    fflush(stderr);
#endif
    
    /* SECURITY FIX: Removed debug file writes that could leak data */
    
    /* SECURITY FIX: Thread-safe buffer access */
    pthread_mutex_lock(&g_buffer_mutex);
    
    ocall_read_count++;
    
    int idx = fd_to_buf_idx(fd);
    
    if (idx < 0 || !buf || size == 0) {
        pthread_mutex_unlock(&g_buffer_mutex);
        return 0;
    }
    
    /* Check how much data is available to read */
    size_t available = g_pipe_buffers[idx].write_pos - g_pipe_buffers[idx].read_pos;
    
    if (available == 0) {
        pthread_mutex_unlock(&g_buffer_mutex);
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
    
    pthread_mutex_unlock(&g_buffer_mutex);
    return (int)to_read;
}

}  /* extern "C" */


/* Application entry */
int SGX_CDECL main(int argc, char *argv[])
{
    (void)(argc);
    (void)(argv);

    fprintf(stderr, "[APP_MAIN] Application started\n");
    fflush(stderr);

    /* Initialize test framework */
    init_test_framework();

    printf("\n=============================================\n");
    printf("          SGX ENCLAVE TEST SUITE\n");
    printf("  (Focused Tests: Basic, Crypto, Pipes)\n");
    printf("=============================================\n");

    /* Run test suites */
    run_basic_tests();
    run_crypto_tests();
    run_pipe_tests();

    /* Print final summary */
    print_test_summary();
    
    printf("\n[DEBUG] === START OF DEBUG INFO ===\n");
    
    /* Print OCALL counter information */
    printf("[DEBUG] OCALL Counters: writes=%d, reads=%d\n", ocall_write_count, ocall_read_count);
    
    /* Print buffer states */
    printf("[DEBUG] Buffer[0] state: write_pos=%zu, read_pos=%zu\n", 
           g_pipe_buffers[0].write_pos, g_pipe_buffers[0].read_pos);
    printf("[DEBUG] Buffer[1] state: write_pos=%zu, read_pos=%zu\n", 
           g_pipe_buffers[1].write_pos, g_pipe_buffers[1].read_pos);
    
    printf("[DEBUG] === END OF DEBUG INFO ===\n");

    /* Skip getchar() for automated testing */
    // printf("\nEnter a character before exit ...\n");
    // getchar();
    
    return (g_test_stats.failed_tests == 0) ? 0 : 1;
}

