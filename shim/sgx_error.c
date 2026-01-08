#include "sgx_error.h"

void sgx_print_error(sgx_status_t ret)
{
    const char* error_msg;
    
    switch (ret) {
        case SGX_ERROR_UNEXPECTED:
            error_msg = "Unexpected error occurred.";
            break;
        case SGX_ERROR_INVALID_PARAMETER:
            error_msg = "Invalid parameter.";
            break;
        case SGX_ERROR_OUT_OF_MEMORY:
            error_msg = "Out of memory.";
            break;
        case SGX_ERROR_ENCLAVE_LOST:
            error_msg = "Power transition occurred.";
            break;
        case SGX_ERROR_INVALID_ENCLAVE:
            error_msg = "Invalid enclave image.";
            break;
        case SGX_ERROR_INVALID_ENCLAVE_ID:
            error_msg = "Invalid enclave identification.";
            break;
        case SGX_ERROR_INVALID_SIGNATURE:
            error_msg = "Invalid enclave signature.";
            break;
        case SGX_ERROR_OUT_OF_EPC:
            error_msg = "Out of EPC memory.";
            break;
        case SGX_ERROR_NO_DEVICE:
            error_msg = "Invalid SGX device. Please make sure SGX module is enabled in the BIOS.";
            break;
        case SGX_ERROR_MEMORY_MAP_CONFLICT:
            error_msg = "Memory map conflicted.";
            break;
        case SGX_ERROR_INVALID_METADATA:
            error_msg = "Invalid enclave metadata.";
            break;
        case SGX_ERROR_DEVICE_BUSY:
            error_msg = "SGX device was busy.";
            break;
        case SGX_ERROR_INVALID_VERSION:
            error_msg = "Enclave version was invalid.";
            break;
        case SGX_ERROR_INVALID_ATTRIBUTE:
            error_msg = "Enclave was not authorized.";
            break;
        case SGX_ERROR_ENCLAVE_FILE_ACCESS:
            error_msg = "Can't open enclave file.";
            break;
        case SGX_ERROR_MEMORY_MAP_FAILURE:
            error_msg = "Failed to reserve memory for the enclave.";
            break;
        default:
            error_msg = "Unknown SGX error.";
            break;
    }
    
    printf("[SGX ERROR] %s (Error code: 0x%X)\n", error_msg, ret);
}
