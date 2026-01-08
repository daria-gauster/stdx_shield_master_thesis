#include <stdio.h>
#include <string.h>
#include "sgx_urts.h"
#include "App.h"
#include "Enclave_u.h"
#include "test_framework.h"

// Test 1: Single enclave creation and destruction
int test_single_instance_enclave(void)
{
    printf("\n=========================================================\n");
    printf("  Test: Single Instance Enclave Creation\n");
    printf("=========================================================\n");
    
    sgx_enclave_id_t eid = 0;
    
    printf("\n[BASIC_TEST] Creating enclave...\n");
    sgx_status_t ret = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &eid, NULL);
    if (ret != SGX_SUCCESS) {
        printf("ERROR: Failed to create enclave\n");
        sgx_print_error(ret);
        return -1;
    }
    
    printf("[BASIC_TEST] [OK] Enclave successfully created with EID: %lu\n", eid);
    
    sgx_destroy_enclave(eid);
    printf("[BASIC_TEST] [OK] Enclave successfully destroyed\n");
    
    return 0;
}

/**
 * Test 2: Multi-Instance Enclave Isolation
 * 
 * Tests that multiple enclave instances are properly isolated.
 * This validates:
 * 1. Two enclaves can be created independently
 * 2. Each enclave receives a unique EID (Enclave ID)
 * 3. The enclaves are truly separate instances (not reusing the same one)
 * 
 * This is critical for the thesis because protected pipes may need
 * to work between multiple enclave instances with proper isolation.
 */
int test_multi_instance_isolation(void)
{
    printf("\n=========================================================\n");
    printf("  Test: Multi-Instance Enclave Isolation\n");
    printf("  (Validates independent enclave instances)\n");
    printf("=========================================================\n");
    
    sgx_enclave_id_t eid1 = 0;
    sgx_enclave_id_t eid2 = 0;
    
    /* Create first enclave instance */
    printf("\n[BASIC_TEST] Creating first enclave instance...\n");
    sgx_status_t ret1 = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &eid1, NULL);
    if (ret1 != SGX_SUCCESS) {
        printf("ERROR: Failed to create first enclave\n");
        sgx_print_error(ret1);
        return -1;
    }
    printf("[BASIC_TEST] [OK] Enclave 1 created with EID: %lu\n", eid1);
    
    /* Create second enclave instance */
    printf("\n[BASIC_TEST] Creating second enclave instance...\n");
    sgx_status_t ret2 = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &eid2, NULL);
    if (ret2 != SGX_SUCCESS) {
        printf("ERROR: Failed to create second enclave\n");
        sgx_print_error(ret2);
        sgx_destroy_enclave(eid1);
        return -1;
    }
    printf("[BASIC_TEST] [OK] Enclave 2 created with EID: %lu\n", eid2);
    
    /* Verify they are different instances */
    printf("\n[BASIC_TEST] Verifying enclave isolation...\n");
    int isolation_ok = (eid1 != eid2 && eid1 != 0 && eid2 != 0);
    if (isolation_ok) {
        printf("[BASIC_TEST] [PASS] eid1 (%lu) != eid2 (%lu) - properly isolated\n", eid1, eid2);
    } else {
        printf("[BASIC_TEST] [FAIL] Enclaves not properly isolated\n");
    }
    
    /* Clean up */
    sgx_destroy_enclave(eid1);
    sgx_destroy_enclave(eid2);
    printf("\n[BASIC_TEST] [OK] Both enclaves destroyed successfully\n");
    
    return isolation_ok ? 0 : -1;
}

/**
 * Run all basic tests
 */
void run_basic_tests(void)
{
    printf("\n=============================================\n");
    printf("  BASIC TESTS (Enclave Creation/Isolation)\n");
    printf("=============================================\n");
    
    int test1_result = test_single_instance_enclave();
    register_test_result("Single Instance Enclave", test1_result == 0);
    
    int test2_result = test_multi_instance_isolation();
    register_test_result("Multi-Instance Isolation", test2_result == 0);
}
