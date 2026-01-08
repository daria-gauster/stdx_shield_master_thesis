#include <stdio.h>
#include <string.h>
#include "test_framework.h"

test_stats_t g_test_stats = {0};

void init_test_framework(void)
{
    memset(&g_test_stats, 0, sizeof(test_stats_t));
}

void register_test_result(const char* test_name, int passed)
{
    g_test_stats.total_tests++;
    
    if (passed) {
        g_test_stats.passed_tests++;
        printf("  [PASS] %s PASSED\n", test_name);
    } else {
        g_test_stats.failed_tests++;
        printf("  [FAIL] %s FAILED\n", test_name);
        
        /* Record failed test name */
        if (g_test_stats.failed_tests <= 20) {
            strncpy(g_test_stats.failed_names[g_test_stats.failed_tests - 1], 
                   test_name, sizeof(g_test_stats.failed_names[0]) - 1);
        }
    }
}

void print_test_summary(void)
{
    printf("\n============================================\n");
    printf("            TEST SUMMARY REPORT           \n");
    printf("============================================\n");
    printf("  Total Tests:  %3d                       \n", g_test_stats.total_tests);
    printf("  Passed:       %3d                       \n", g_test_stats.passed_tests);
    printf("  Failed:       %3d                       \n", g_test_stats.failed_tests);
    printf("============================================\n");
    
    if (g_test_stats.total_tests > 0) {
        float pass_rate = (float)g_test_stats.passed_tests / g_test_stats.total_tests * 100.0f;
        printf("  Pass Rate: %.1f%%\n", pass_rate);
    }
    
    if (g_test_stats.failed_tests > 0) {
        printf("\n  Failed Tests:\n");
        for (int i = 0; i < g_test_stats.failed_tests && i < 20; i++) {
            printf("    - %s\n", g_test_stats.failed_names[i]);
        }
    }
    
    if (g_test_stats.failed_tests == 0 && g_test_stats.total_tests > 0) {
        printf("\n  [OK] ALL TESTS PASSED!\n");
    }
}
