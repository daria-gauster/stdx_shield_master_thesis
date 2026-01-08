/*
 * Performance Evaluation Tests for SGX Protected Pipes with SCONE CAS Integration
 * 
 * This file contains performance benchmarks for thesis evaluation ( chapter 5):
 * - Encryption/decryption throughput
 * - Latency measurements
 * - CAS integration overhead
 * - Cache hit rate impact
 * - Memory usage
 * - Scalability tests
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
#include "sgx_urts.h"
#include "App.h"
#include "Enclave_u.h"
#include "test_framework.h"

extern sgx_enclave_id_t global_eid;

/* Performance metrics structure */
typedef struct {
    double min_latency_us;
    double max_latency_us;
    double avg_latency_us;
    double median_latency_us;
    double p95_latency_us;
    double p99_latency_us;
    double throughput_mbps;
    size_t total_bytes;
    size_t total_operations;
    double total_time_ms;
} perf_metrics_t;

/* Get current time in microseconds */
static double get_time_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000000.0 + tv.tv_usec;
}

/* Compare function for qsort */
static int compare_double(const void *a, const void *b) {
    double diff = *(const double *)a - *(const double *)b;
    if (diff < 0) return -1;
    if (diff > 0) return 1;
    return 0;
}

/* Calculate statistics from latency samples */
static void calculate_statistics(double *samples, size_t count, perf_metrics_t *metrics) {
    if (count == 0) return;
    
    /* Sort samples for percentile calculation */
    qsort(samples, count, sizeof(double), compare_double);
    
    /* Min and max */
    metrics->min_latency_us = samples[0];
    metrics->max_latency_us = samples[count - 1];
    
    /* Average */
    double sum = 0.0;
    for (size_t i = 0; i < count; i++) {
        sum += samples[i];
    }
    metrics->avg_latency_us = sum / count;
    
    /* Median (p50) */
    metrics->median_latency_us = samples[count / 2];
    
    /* P95 */
    size_t p95_idx = (size_t)(count * 0.95);
    metrics->p95_latency_us = samples[p95_idx];
    
    /* P99 */
    size_t p99_idx = (size_t)(count * 0.99);
    metrics->p99_latency_us = samples[p99_idx];
}

/* Print performance metrics */
static void print_metrics(const char *test_name, perf_metrics_t *metrics) {
    printf("\n");
    printf("=================================================================\n");
    printf("Performance Results: %s\n", test_name);
    printf("=================================================================\n");
    printf("Operations:       %zu\n", metrics->total_operations);
    printf("Total Bytes:      %zu (%.2f MB)\n", 
           metrics->total_bytes, metrics->total_bytes / (1024.0 * 1024.0));
    printf("Total Time:       %.2f ms\n", metrics->total_time_ms);
    printf("Throughput:       %.2f MB/s\n", metrics->throughput_mbps);
    printf("\n");
    printf("Latency Statistics (microseconds):\n");
    printf("  Min:            %.2f µs\n", metrics->min_latency_us);
    printf("  Average:        %.2f µs\n", metrics->avg_latency_us);
    printf("  Median (p50):   %.2f µs\n", metrics->median_latency_us);
    printf("  P95:            %.2f µs\n", metrics->p95_latency_us);
    printf("  P99:            %.2f µs\n", metrics->p99_latency_us);
    printf("  Max:            %.2f µs\n", metrics->max_latency_us);
    printf("=================================================================\n");
}

/* Test 1: Encryption throughput with varying block sizes */
static void test_encryption_throughput(void) {
    printf("\n[PERF TEST 1] Encryption Throughput with Varying Block Sizes\n");
    
    size_t block_sizes[] = {64, 256, 1024, 4096, 16384, 65536};
    int num_sizes = sizeof(block_sizes) / sizeof(block_sizes[0]);
    
    for (int i = 0; i < num_sizes; i++) {
        size_t block_size = block_sizes[i];
        const int iterations = 1000;
        
        uint8_t *plaintext = malloc(block_size);
        uint8_t *ciphertext = malloc(block_size + 16); /* +16 for GCM tag */
        double *latencies = malloc(iterations * sizeof(double));
        
        if (!plaintext || !ciphertext || !latencies) {
            printf("Memory allocation failed\n");
            free(plaintext);
            free(ciphertext);
            free(latencies);
            continue;
        }
        
        /* Fill with test data */
        for (size_t j = 0; j < block_size; j++) {
            plaintext[j] = (uint8_t)(j & 0xFF);
        }
        
        /* Create a test KDK */
        uint8_t test_kdk[32];
        for (int j = 0; j < 32; j++) {
            test_kdk[j] = (uint8_t)j;
        }
        
        /* Warmup */
        for (int j = 0; j < 10; j++) {
            sgx_status_t ret;
            int result;
            ecall_crypto_test(global_eid, &result, test_kdk, 32, plaintext, block_size, 
                            ciphertext, block_size + 16);
        }
        
        /* Benchmark */
        double start_time = get_time_us();
        
        for (int j = 0; j < iterations; j++) {
            double op_start = get_time_us();
            
            sgx_status_t ret;
            int result;
            ret = ecall_crypto_test(global_eid, &result, test_kdk, 32, plaintext, block_size,
                                   ciphertext, block_size + 16);
            
            double op_end = get_time_us();
            latencies[j] = op_end - op_start;
        }
        
        double end_time = get_time_us();
        
        /* Calculate metrics */
        perf_metrics_t metrics = {0};
        metrics.total_operations = iterations;
        metrics.total_bytes = block_size * iterations;
        metrics.total_time_ms = (end_time - start_time) / 1000.0;
        metrics.throughput_mbps = (metrics.total_bytes / (1024.0 * 1024.0)) / 
                                  (metrics.total_time_ms / 1000.0);
        
        calculate_statistics(latencies, iterations, &metrics);
        
        char test_name[128];
        snprintf(test_name, sizeof(test_name), "Encryption (Block Size: %zu bytes)", block_size);
        print_metrics(test_name, &metrics);
        
        free(plaintext);
        free(ciphertext);
        free(latencies);
    }
}

/* Test 2: End-to-end pipe write/read latency */
static void test_pipe_latency(void) {
    printf("\n[PERF TEST 2] End-to-End Pipe Write/Read Latency\n");
    printf("Note: This test requires protected stream initialization - skipped for now\n");
    printf("See encryption throughput tests for core performance metrics\n");
    
    /* FUTURE WORK: Implement full protected pipe latency test */
}

/* Test 3: CAS request latency (requires mock server) */
static void test_cas_latency(void) {
    printf("\n[PERF TEST 3] CAS KDK Request Latency\n");
    printf("Note: This test requires SCONE_CAS_ADDR environment variable\n");
    
    const char *cas_addr = getenv("SCONE_CAS_ADDR");
    if (!cas_addr) {
        printf("SCONE_CAS_ADDR not set - skipping CAS latency test\n");
        return;
    }
    
    const int iterations = 100; /* Fewer iterations for network requests */
    double *latencies = malloc(iterations * sizeof(double));
    
    if (!latencies) {
        printf("Memory allocation failed\n");
        return;
    }
    
    /* get one KDK to establish connection */
    uint8_t kdk[32];
    double start_time = get_time_us();
    
    for (int i = 0; i < iterations; i++) {
        double op_start = get_time_us();
        
        /* Call OCALL to get KDK from CAS */
        sgx_status_t ret;
        int result;
        ret = ecall_test_cas_integration(global_eid, &result);
        
        double op_end = get_time_us();
        latencies[i] = op_end - op_start;
        
        /* Small delay to avoid overwhelming CAS */
        usleep(10000); /* 10ms */
    }
    
    double end_time = get_time_us();
    
    /* Calculate metrics */
    perf_metrics_t metrics = {0};
    metrics.total_operations = iterations;
    metrics.total_bytes = 32 * iterations; /* 32-byte KDK per request */
    metrics.total_time_ms = (end_time - start_time) / 1000.0;
    
    calculate_statistics(latencies, iterations, &metrics);
    print_metrics("CAS KDK Request", &metrics);
    
    free(latencies);
}

/* Test 4: Cache hit vs miss latency */
static void test_cache_performance(void) {
    printf("\n[PERF TEST 4] KDK Cache Hit vs Miss Performance\n");
    
    const int iterations = 50;
    double cache_hit_latencies[iterations];
    double cache_miss_latencies[iterations];
    
    /* Test cache misses (new session each time) */
    printf("Testing cache misses (changing sessions)...\n");
    for (int i = 0; i < iterations; i++) {
        /* Change session to invalidate cache */
        char session_id[64];
        snprintf(session_id, sizeof(session_id), "session-%d", i);
        setenv("SCONE_SESSION_ID", session_id, 1);
        
        double op_start = get_time_us();
        
        sgx_status_t ret;
        int result;
        ecall_test_cas_integration(global_eid, &result);
        
        double op_end = get_time_us();
        cache_miss_latencies[i] = op_end - op_start;
        
        usleep(10000); /* 10ms delay */
    }
    
    /* Test cache hits (same session) */
    printf("Testing cache hits (same session)...\n");
    setenv("SCONE_SESSION_ID", "same-session-123", 1);
    
    /* First request will be a miss */
    sgx_status_t ret;
    int result;
    ecall_test_cas_integration(global_eid, &result);
    usleep(10000);
    
    /* Subsequent requests will be hits */
    for (int i = 0; i < iterations; i++) {
        double op_start = get_time_us();
        
        ecall_test_cas_integration(global_eid, &result);
        
        double op_end = get_time_us();
        cache_hit_latencies[i] = op_end - op_start;
        
        usleep(10000); /* 10ms delay */
    }
    
    /* Calculate metrics for misses */
    perf_metrics_t miss_metrics = {0};
    miss_metrics.total_operations = iterations;
    calculate_statistics(cache_miss_latencies, iterations, &miss_metrics);
    
    /* Calculate metrics for hits */
    perf_metrics_t hit_metrics = {0};
    hit_metrics.total_operations = iterations;
    calculate_statistics(cache_hit_latencies, iterations, &hit_metrics);
    
    /* Print comparison */
    printf("\n");
    printf("=================================================================\n");
    printf("Cache Performance Comparison\n");
    printf("=================================================================\n");
    printf("Cache MISS Latency:\n");
    printf("  Average:  %.2f µs\n", miss_metrics.avg_latency_us);
    printf("  Median:   %.2f µs\n", miss_metrics.median_latency_us);
    printf("  P95:      %.2f µs\n", miss_metrics.p95_latency_us);
    printf("\n");
    printf("Cache HIT Latency:\n");
    printf("  Average:  %.2f µs\n", hit_metrics.avg_latency_us);
    printf("  Median:   %.2f µs\n", hit_metrics.median_latency_us);
    printf("  P95:      %.2f µs\n", hit_metrics.p95_latency_us);
    printf("\n");
    printf("Speedup: %.2fx faster with cache\n", 
           miss_metrics.avg_latency_us / hit_metrics.avg_latency_us);
    printf("=================================================================\n");
}

/* Test 5: Scalability - concurrent operations */
static void test_scalability(void) {
    printf("\n[PERF TEST 5] Scalability Test\n");
    printf("Testing throughput with increasing load...\n");
    
    size_t message_size = 1024;
    int load_levels[] = {10, 50, 100, 500, 1000};
    int num_levels = sizeof(load_levels) / sizeof(load_levels[0]);
    
    for (int level = 0; level < num_levels; level++) {
        int iterations = load_levels[level];
        
        uint8_t *plaintext = malloc(message_size);
        uint8_t *ciphertext = malloc(message_size + 16);
        
        if (!plaintext || !ciphertext) continue;
        
        memset(plaintext, 0xBB, message_size);
        
        /* Create test KDK */
        uint8_t test_kdk[32];
        for (int j = 0; j < 32; j++) {
            test_kdk[j] = (uint8_t)j;
        }
        
        double start_time = get_time_us();
        
        for (int i = 0; i < iterations; i++) {
            sgx_status_t ret;
            int result;
            ecall_crypto_test(global_eid, &result, test_kdk, 32, plaintext, message_size,
                            ciphertext, message_size + 16);
        }
        
        double end_time = get_time_us();
        double total_time_ms = (end_time - start_time) / 1000.0;
        double throughput_mbps = ((message_size * iterations) / (1024.0 * 1024.0)) / 
                                (total_time_ms / 1000.0);
        double avg_latency_us = (end_time - start_time) / iterations;
        
        printf("  Load: %4d ops | Time: %8.2f ms | Throughput: %7.2f MB/s | Avg Latency: %7.2f µs\n",
               iterations, total_time_ms, throughput_mbps, avg_latency_us);
        
        free(plaintext);
        free(ciphertext);
    }
}

/* Main performance test runner */
void run_performance_tests(void) {
    printf("\n");
    printf("===============================================================\n");
    printf("     Performance Evaluation - SGX Protected Pipes + SCONE    \n");
    printf("===============================================================\n");
    printf("\n");
    
    /* Test 1: Encryption throughput */
    test_encryption_throughput();
    
    /* Test 2: Pipe latency */
    test_pipe_latency();
    
    /* Test 3: CAS request latency (if configured) */
    test_cas_latency();
    
    /* Test 4: Cache performance */
    test_cache_performance();
    
    /* Test 5: Scalability */
    test_scalability();
    
    printf("\n");
    printf("===============================================================\n");
    printf("            Performance Evaluation Complete                  \n");
    printf("===============================================================\n");
    printf("\n");
}
