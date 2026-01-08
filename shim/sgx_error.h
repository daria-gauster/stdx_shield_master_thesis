#ifndef SGX_ERROR_H
#define SGX_ERROR_H

#include <stdio.h>
#include <sgx_error.h>
#include <sgx_urts.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Print SGX error message */
void sgx_print_error(sgx_status_t ret);

#ifdef __cplusplus
}
#endif

#endif /* SGX_ERROR_H */
