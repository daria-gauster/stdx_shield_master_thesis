#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include <stdio.h>
#include <string.h>

typedef struct {
    int total_tests;
    int passed_tests;
    int failed_tests;
    char failed_names[20][128];
} test_stats_t;

extern test_stats_t g_test_stats;

#ifdef __cplusplus
extern "C" {
#endif

void init_test_framework(void);
void register_test_result(const char* test_name, int passed);
void print_test_summary(void);
void run_basic_tests(void);
void run_crypto_tests(void);
void run_pipe_tests(void);
void run_performance_tests(void);

#ifdef __cplusplus
}
#endif

#endif
