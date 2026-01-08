// Shim layer: intercepts pipe syscalls and encrypts data in SGX enclave
// Handles enclave lifecycle, FD tracking, and SCONE CAS integration

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <poll.h>
#include <stdint.h>
#include <time.h>
#include <ctype.h>
#include <sgx_urts.h>

/* SGX attestation support for SCONE CAS */
#include <sgx_uae_quote_ex.h>
#include <sgx_quote.h>
#include <sgx_report.h>

/*  Production mode flag - set via environment or compile flag
 * When STDX_PRODUCTION_MODE=1, test KDK generation is DISABLED */
#ifndef STDX_PRODUCTION_MODE
#define STDX_PRODUCTION_MODE 0
#endif

// Secure memory clear - uses volatile so compiler can't optimize it away
static void secure_memzero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

// libcurl for HTTPS CAS client (set HAVE_LIBCURL=0 to disable)
#define HAVE_LIBCURL 1
#if HAVE_LIBCURL
  #include <curl/curl.h>
#endif

#include "Enclave_u.h"
#include "thesis_shield.h"
#include "fd_registry.h"
#include "sgx_error.h"

/* Use the global enclave ID from App.cpp */
extern sgx_enclave_id_t global_eid;

// Forward declarations
static char* get_attestation_quote_base64(sgx_enclave_id_t eid, const char *session_id);

// Prefer global_eid, fall back to local
#define GET_ENCLAVE_ID() (global_eid ? global_eid : g_enclave_id)

static sgx_enclave_id_t g_enclave_id = 0;  // fallback EID for single-instance mode

// Cleanup on exit
__attribute__((constructor)) static void setup_atexit(void)
{
    atexit(cleanup_enclave);
}

// Debug flag: STDX_RELEASE_BUILD=1 for production
#ifdef STDX_RELEASE_BUILD
#define STDX_DEBUG_FLAG 0
#else
#define STDX_DEBUG_FLAG SGX_DEBUG_FLAG
#endif

int initialize_enclave(void)
{
    sgx_status_t ret = sgx_create_enclave("enclave.signed.so", STDX_DEBUG_FLAG,
                                          NULL, NULL, &g_enclave_id, NULL);

    if (ret != SGX_SUCCESS)
    {
        sgx_print_error(ret);
        return -1;
    }

    fd_registry_init();
    printf("[THESIS] Enclave initialized with ID: %lu\n", g_enclave_id);
    return 0;
}

int shield_create_enclave(sgx_enclave_id_t* out_eid)
{
    if (!out_eid) return -1;
    sgx_enclave_id_t eid = 0;
    sgx_status_t ret = sgx_create_enclave("enclave.signed.so", SGX_DEBUG_FLAG,
                                          NULL, NULL, &eid, NULL);
    if (ret != SGX_SUCCESS) {
        sgx_print_error(ret);
        return -1;
    }
    *out_eid = eid;
    return 0;
}

void shield_destroy_enclave(sgx_enclave_id_t eid)
{
    if (eid) sgx_destroy_enclave(eid);
}

void cleanup_enclave(void)
{
    if (g_enclave_id)
    {
        sgx_status_t ret = sgx_destroy_enclave(g_enclave_id);
        if (ret != SGX_SUCCESS) {
            fprintf(stderr, "[THESIS] Warning: failed to destroy enclave %lu: 0x%x\n", g_enclave_id, ret);
        } else {
            printf("[THESIS] Destroyed enclave instance: %lu\n", g_enclave_id);
        }
        g_enclave_id = 0;
    }
    fd_registry_cleanup();
    printf("[THESIS] FD registry cleaned up.\n");
}

// ocall_print_string is defined in App.cpp


// SCONE CAS Client - Retrieve KDK via HTTPS
// POST /kdk with JSON: {"process_group", "session_id", "enclave_id"}
// Returns JSON: {"kdk": "<base64>", "status": "success"}
// Uses HTTPS, certificate validation, 5s timeout, retry logic

#if HAVE_LIBCURL
// Base64 tables for encoding/decoding
static const int base64_table[256] = {
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,62, -1,-1,-1,63,
    52,53,54,55, 56,57,58,59, 60,61,-1,-1, -1,-1,-1,-1,
    -1, 0, 1, 2,  3, 4, 5, 6,  7, 8, 9,10, 11,12,13,14,
    15,16,17,18, 19,20,21,22, 23,24,25,-1, -1,-1,-1,-1,
    -1,26,27,28, 29,30,31,32, 33,34,35,36, 37,38,39,40,
    41,42,43,44, 45,46,47,48, 49,50,51,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1,
    -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1, -1,-1,-1,-1
};

// Decode base64 to binary - validates input and bounds
#define MAX_BASE64_INPUT_LEN 4096

static int base64_decode(const char *input, uint8_t *output, size_t output_len)
{
    if (!input || !output || output_len < 1) {
        return -1;
    }
    
    // Check input length
    size_t input_len = 0;
    while (input[input_len] != '\0' && input_len < MAX_BASE64_INPUT_LEN) {
        input_len++;
    }
    if (input_len == MAX_BASE64_INPUT_LEN && input[input_len] != '\0') {
        printf("[CAS_CLIENT] Base64: Input too long (max %d)\n", MAX_BASE64_INPUT_LEN);
        return -1;
    }
    
    if (input_len < 2) {
        printf("[CAS_CLIENT] Base64: Input too short\n");
        return -1;
    }
    
    size_t output_pos = 0;
    
    // Process in 4-char groups
    for (size_t i = 0; i < input_len; i += 4) {
        if (i + 1 >= input_len) {
            printf("[CAS_CLIENT] Base64: Incomplete group at position %zu\n", i);
            return -1;
        }
        
        int b1 = base64_table[(unsigned char)input[i]];
        int b2 = base64_table[(unsigned char)input[i+1]];
        int b3 = (i+2 < input_len) ? base64_table[(unsigned char)input[i+2]] : 0;
        int b4 = (i+3 < input_len) ? base64_table[(unsigned char)input[i+3]] : 0;
        
        if (b1 < 0 || b2 < 0 || 
            (i+2 < input_len && input[i+2] != '=' && b3 < 0) ||
            (i+3 < input_len && input[i+3] != '=' && b4 < 0)) {
            printf("[CAS_CLIENT] Base64: Invalid character in input\n");
            return -1;
        }
        
        // Decode 3 bytes from 4 base64 chars
        if (output_pos >= output_len) return -1;
        output[output_pos++] = (uint8_t)((b1 << 2) | (b2 >> 4));
        
        if (i+2 < input_len && input[i+2] != '=') {
            if (output_pos >= output_len) return -1;
            output[output_pos++] = (uint8_t)(((b2 & 0xF) << 4) | (b3 >> 2));
        }
        
        if (i+3 < input_len && input[i+3] != '=') {
            if (output_pos >= output_len) return -1;
            output[output_pos++] = (uint8_t)(((b3 & 0x3) << 6) | b4);
        }
    }
    
    return (int)output_pos;
}

/* Base64 encoding table */
static const char base64_encode_table[] = 
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Base64 encode binary to string - output must be at least ((input_len * 4 / 3) + 4) bytes
static int base64_encode(const uint8_t *input, size_t input_len, 
                         char *output, size_t output_len)
{
    if (!input || !output || output_len < 4) {
        return -1;
    }
    
    size_t needed = ((input_len + 2) / 3) * 4 + 1;  /* +1 for null terminator */
    if (output_len < needed) {
        return -1;
    }
    
    size_t out_pos = 0;
    
    for (size_t i = 0; i < input_len; i += 3) {
        uint8_t b0 = input[i];
        uint8_t b1 = (i + 1 < input_len) ? input[i + 1] : 0;
        uint8_t b2 = (i + 2 < input_len) ? input[i + 2] : 0;
        
        output[out_pos++] = base64_encode_table[b0 >> 2];
        output[out_pos++] = base64_encode_table[((b0 & 0x03) << 4) | (b1 >> 4)];
        
        if (i + 1 < input_len) {
            output[out_pos++] = base64_encode_table[((b1 & 0x0F) << 2) | (b2 >> 6)];
        } else {
            output[out_pos++] = '=';
        }
        
        if (i + 2 < input_len) {
            output[out_pos++] = base64_encode_table[b2 & 0x3F];
        } else {
            output[out_pos++] = '=';
        }
    }
    
    output[out_pos] = '\0';
    return 0;
}

/* Buffer for HTTP response (2KB) */
#define CAS_RESPONSE_BUFFER_SIZE 2048
static char g_cas_response_buffer[CAS_RESPONSE_BUFFER_SIZE] = {0};
static size_t g_cas_response_size = 0;

/**
 * CURL write callback - collects HTTP response data
 * Note: Renamed to cas_write_callback to avoid collision with libcurl's curl_write_callback typedef
 */
static size_t cas_write_callback(char *contents, size_t size, size_t nmemb, void *userp)
{
    (void)userp;  /* Unused */
    
    /* SECURITY FIX: Check for integer overflow in multiplication */
    if (size != 0 && nmemb > SIZE_MAX / size) {
        printf("[CAS_CLIENT] Integer overflow in callback size calculation\n");
        return 0;
    }
    
    size_t realsize = size * nmemb;
    
    /* SECURITY FIX: Bounds check with overflow protection */
    if (realsize > CAS_RESPONSE_BUFFER_SIZE - 1 - g_cas_response_size) {
        printf("[CAS_CLIENT] Response buffer overflow\n");
        return 0;
    }
    
    /* Append to response buffer */
    memcpy(g_cas_response_buffer + g_cas_response_size, contents, realsize);
    g_cas_response_size += realsize;
    g_cas_response_buffer[g_cas_response_size] = '\0';
    
    return realsize;
}

// Extract KDK from CAS JSON response
// Expected format: {"type":"kdk_response","kdk":"<base64-32-bytes>","status":"success"}
// Returns 0 on success, -1 on error
static int extract_kdk_from_response(const char *response, uint8_t *kdk_out)
{
    if (!response || !kdk_out) {
        return -1;
    }
    
    printf("[CAS_CLIENT] Parsing CAS response\n");
    
    // Check status field if present
    const char *status_start = strstr(response, "\"status\":");
    if (status_start) {
        status_start += 9;
        
        while (*status_start == ' ' || *status_start == '\t') status_start++;
        
        if (*status_start == '"') {
            status_start++;
            
            if (strncmp(status_start, "success", 7) != 0) {
                const char *status_end = strchr(status_start, '"');
                if (status_end && (size_t)(status_end - status_start) < 64) {
                    char status_msg[64] = {0};
                    memcpy(status_msg, status_start, (size_t)(status_end - status_start));
                    printf("[CAS_CLIENT] ERROR: CAS returned status '%s'\n", status_msg);
                } else {
                    printf("[CAS_CLIENT] ERROR: CAS returned non-success status\n");
                }
                return -1;
            }
            printf("[CAS_CLIENT] Status field validated: success\n");
        }
    } else {
        printf("[CAS_CLIENT] WARNING: No 'status' field in response\n");
    }
    
    // Find "kdk" field in JSON
    const char *kdk_start = strstr(response, "\"kdk\":");
    if (!kdk_start) {
        printf("[CAS_CLIENT] No 'kdk' field in response\n");
        return -1;
    }
    
    kdk_start += 6;
    
    while (*kdk_start == ' ' || *kdk_start == '\t') kdk_start++;
    
    if (*kdk_start != '"') {
        printf("[CAS_CLIENT] Expected quote after 'kdk:'\n");
        return -1;
    }
    kdk_start++;
    
    const char *kdk_end = strchr(kdk_start, '"');
    if (!kdk_end) {
        printf("[CAS_CLIENT] Malformed KDK value in response\n");
        return -1;
    }
    
    /* Extract base64 string */
    size_t b64_len = (size_t)(kdk_end - kdk_start);
    if (b64_len > 256) {
        printf("[CAS_CLIENT] KDK base64 string too long (%zu bytes)\n", b64_len);
        return -1;
    }
    
    char b64_kdk[256] = {0};
    memcpy(b64_kdk, kdk_start, b64_len);
    b64_kdk[b64_len] = '\0';
    
    printf("[CAS_CLIENT] Extracted base64 KDK (%zu chars)\n", b64_len);
    
    int decoded_len = base64_decode(b64_kdk, kdk_out, 32);
    if (decoded_len != 32) {
        printf("[CAS_CLIENT] Base64 decode error: got %d bytes, expected 32\n", decoded_len);
        return -1;
    }
    
    printf("[CAS_CLIENT] Successfully decoded 32-byte KDK from CAS response\n");
    return 0;
}

// Get KDK from SCONE CAS via HTTPS
// Retries 3x with exponential backoff (1s, 2s, 4s) on transient errors
static int get_kdk_from_cas_service(const char *cas_addr, const char *session_id,
                                     const char *process_group, uint8_t *kdk_out,
                                     size_t kdk_len)
{
    if (!cas_addr || !session_id || !process_group || !kdk_out || kdk_len != 32) {
        printf("[CAS_CLIENT] Invalid parameters\n");
        return -1;
    }
    
    printf("[CAS_CLIENT] ========================================\n");
    printf("[CAS_CLIENT] Phase 3b: Retrieve real KDK from CAS\n");
    printf("[CAS_CLIENT] CAS Address: %s\n", cas_addr);
    printf("[CAS_CLIENT] Session ID: %s\n", session_id);
    printf("[CAS_CLIENT] Process Group: %s\n", process_group);
    printf("[CAS_CLIENT] ========================================\n");
    
    /* Check if libcurl is available */
#if HAVE_LIBCURL
    
    /* Retry configuration for production resilience */
    const int MAX_RETRIES = 3;
    const int BASE_RETRY_DELAY_MS = 1000;  /* 1 second base delay */
    
    for (int attempt = 1; attempt <= MAX_RETRIES; attempt++) {
        printf("[CAS_CLIENT] Attempt %d/%d\n", attempt, MAX_RETRIES);
        
        /* Initialize libcurl */
        CURL *curl = curl_easy_init();
        if (!curl) {
            printf("[CAS_CLIENT] ERROR: Failed to initialize CURL\n");
            if (attempt < MAX_RETRIES) {
                int delay_ms = BASE_RETRY_DELAY_MS * (1 << (attempt - 1));
                printf("[CAS_CLIENT] Retrying in %d ms...\n", delay_ms);
                usleep(delay_ms * 1000);
                continue;
            }
            return -1;
        }
        
        /* Build URL - use HTTPS by default, HTTP for testing if SCONE_CAS_INSECURE=1 */
        char url[512] = {0};
        
#if STDX_PRODUCTION_MODE
        /* SECURITY FIX HIGH-1: HTTP disabled in production mode */
        snprintf(url, sizeof(url) - 1, "https://%s/kdk", cas_addr);
#else
        const char *insecure_env = getenv("SCONE_CAS_INSECURE");
        int use_http = (insecure_env && strcmp(insecure_env, "1") == 0);
        
        if (use_http) {
            snprintf(url, sizeof(url) - 1, "http://%s/kdk", cas_addr);
            printf("[CAS_CLIENT] WARNING: Using insecure HTTP for testing!\n");
        } else {
            snprintf(url, sizeof(url) - 1, "https://%s/kdk", cas_addr);
        }
#endif
        printf("[CAS_CLIENT] URL: %s\n", url);
    
    /* SECURITY FIX: Validate process_group and session_id to prevent JSON injection */
    for (const char *p = process_group; *p; p++) {
        if (!(*p >= 'a' && *p <= 'z') && !(*p >= 'A' && *p <= 'Z') &&
            !(*p >= '0' && *p <= '9') && *p != '_' && *p != '-') {
            printf("[CAS_CLIENT] ERROR: Invalid character in process_group\n");
            curl_easy_cleanup(curl);
            return -1;
        }
    }
    for (const char *p = session_id; *p; p++) {
        if (!(*p >= 'a' && *p <= 'z') && !(*p >= 'A' && *p <= 'Z') &&
            !(*p >= '0' && *p <= '9') && *p != '_' && *p != '-') {
            printf("[CAS_CLIENT] ERROR: Invalid character in session_id\n");
            curl_easy_cleanup(curl);
            return -1;
        }
    }
    
    /* Build JSON request payload with optional attestation */
    char *json_payload = NULL;
    size_t json_size = 0;
    
    /* Check if attestation is required (SCONE_REQUIRE_ATTESTATION=1) */
    const char *require_att = getenv("SCONE_REQUIRE_ATTESTATION");
    int use_attestation = require_att && strcmp(require_att, "1") == 0;
    
    /* Try to get attestation quote if attestation is enabled */
    char *quote_b64 = NULL;
    if (use_attestation) {
        printf("[CAS_CLIENT] Attestation required - generating quote...\n");
        quote_b64 = get_attestation_quote_base64(global_eid, session_id);
        if (!quote_b64) {
            printf("[CAS_CLIENT] WARNING: Could not generate attestation quote\n");
            if (strcmp(require_att, "1") == 0) {
                printf("[CAS_CLIENT] ERROR: Attestation required but failed\n");
                curl_easy_cleanup(curl);
                return -1;
            }
        }
    }
    
    /* Calculate payload size and allocate */
    if (quote_b64) {
        /* With attestation: larger buffer needed */
        json_size = 512 + strlen(quote_b64) + 64;  /* Extra for JSON structure */
        json_payload = (char*)malloc(json_size);
        if (!json_payload) {
            free(quote_b64);
            curl_easy_cleanup(curl);
            return -1;
        }
        snprintf(json_payload, json_size - 1,
                 "{\"type\":\"kdk_request\",\"process_group\":\"%s\","
                 "\"session_id\":\"%s\",\"attestation\":{\"type\":\"sgx\","
                 "\"quote\":\"%s\"}}",
                 process_group, session_id, quote_b64);
        free(quote_b64);
        printf("[CAS_CLIENT] Request with SGX attestation\n");
    } else {
        /* Without attestation: simple request */
        json_size = 512;
        json_payload = (char*)malloc(json_size);
        if (!json_payload) {
            curl_easy_cleanup(curl);
            return -1;
        }
        snprintf(json_payload, json_size - 1,
                 "{\"type\":\"kdk_request\",\"process_group\":\"%s\",\"session_id\":\"%s\"}",
                 process_group, session_id);
    }
    printf("[CAS_CLIENT] Request payload: %.100s%s\n", json_payload, 
           strlen(json_payload) > 100 ? "..." : "");
    
    /* Reset response buffer */
    g_cas_response_size = 0;
    memset(g_cas_response_buffer, 0, sizeof(g_cas_response_buffer));
    
    /* Configure CURL for HTTPS POST request */
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_payload);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cas_write_callback);
    
    /* Timeout configuration - use environment variable or default 5s */
    const char *timeout_env = getenv("SCONE_CAS_TIMEOUT");
    long timeout_secs = timeout_env ? atol(timeout_env) : 5L;
    if (timeout_secs <= 0) timeout_secs = 5L;
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_secs);
    
    /* SSL/TLS Configuration - PRODUCTION READY */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);  /* Verify server certificate */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);  /* Verify hostname matches cert */
    
    /* Certificate management:
     * Priority order:
     * 1. Environment variable: SCONE_CAS_CA_CERT or CURL_CA_BUNDLE
     * 2. SCONE-specific paths: /scone/cas/ca-cert.pem, /scone/tls/ca-cert.pem
     * 3. System default CA bundle (libcurl default)
     */
    
    /* Check environment variable for custom CA bundle */
    const char *env_ca = getenv("SCONE_CAS_CA_CERT");
    if (!env_ca) env_ca = getenv("CURL_CA_BUNDLE");
    
    if (env_ca && access(env_ca, R_OK) == 0) {
        curl_easy_setopt(curl, CURLOPT_CAINFO, env_ca);
        printf("[CAS_CLIENT] Using CA bundle from environment: %s\n", env_ca);
    } else {
        /* Check for SCONE-specific CA bundle paths */
        const char *scone_ca_paths[] = {
            "/scone/cas/ca-cert.pem",
            "/scone/tls/ca-cert.pem",
            NULL
        };
        
        int ca_found = 0;
        for (int i = 0; scone_ca_paths[i] != NULL; i++) {
            if (access(scone_ca_paths[i], R_OK) == 0) {
                curl_easy_setopt(curl, CURLOPT_CAINFO, scone_ca_paths[i]);
                printf("[CAS_CLIENT] Using SCONE CA bundle: %s\n", scone_ca_paths[i]);
                ca_found = 1;
                break;
            }
        }
        
        if (!ca_found) {
            printf("[CAS_CLIENT] Using system default CA bundle\n");
        }
    }
    
    /* mTLS Client Certificate Support for SCONE CAS
     * Environment variables:
     *   SCONE_CAS_CLIENT_CERT - Path to client certificate (PEM)
     *   SCONE_CAS_CLIENT_KEY  - Path to client private key (PEM)
     *   SCONE_CAS_CLIENT_KEY_PASS - Optional passphrase for encrypted key
     */
    const char *client_cert = getenv("SCONE_CAS_CLIENT_CERT");
    const char *client_key = getenv("SCONE_CAS_CLIENT_KEY");
    
    if (client_cert && access(client_cert, R_OK) == 0) {
        curl_easy_setopt(curl, CURLOPT_SSLCERT, client_cert);
        printf("[CAS_CLIENT] Using mTLS client certificate: %s\n", client_cert);
        
        if (client_key && access(client_key, R_OK) == 0) {
            curl_easy_setopt(curl, CURLOPT_SSLKEY, client_key);
            printf("[CAS_CLIENT] Using mTLS client key: %s\n", client_key);
            
            /* Check for key passphrase */
            const char *key_pass = getenv("SCONE_CAS_CLIENT_KEY_PASS");
            if (key_pass) {
                curl_easy_setopt(curl, CURLOPT_KEYPASSWD, key_pass);
            }
        } else if (client_key) {
            printf("[CAS_CLIENT] WARNING: Client key file not readable: %s\n", client_key);
        }
    } else if (client_cert) {
        printf("[CAS_CLIENT] WARNING: Client cert file not readable: %s\n", client_cert);
    }
    
    printf("[CAS_CLIENT] Sending HTTPS request...\n");
    
    /* Execute request */
    CURLcode res = curl_easy_perform(curl);
    
    /* Cleanup headers */
    curl_slist_free_all(headers);
    
    /* Check for CURL errors with retry logic */
    if (res != CURLE_OK) {
        printf("[CAS_CLIENT] ERROR (attempt %d/%d): %s\n", 
               attempt, MAX_RETRIES, curl_easy_strerror(res));
        
        /* Log detailed error information for debugging */
        if (res == CURLE_OPERATION_TIMEDOUT) {
            printf("[CAS_CLIENT] → Connection timeout - CAS may be unreachable\n");
        } else if (res == CURLE_SSL_CONNECT_ERROR || res == CURLE_PEER_FAILED_VERIFICATION) {
            printf("[CAS_CLIENT] → SSL/TLS error - check certificates and CAS configuration\n");
        } else if (res == CURLE_COULDNT_CONNECT || res == CURLE_COULDNT_RESOLVE_HOST) {
            printf("[CAS_CLIENT] → Network error - check CAS address and connectivity\n");
        }
        
        curl_easy_cleanup(curl);
        
        /* Retry on transient errors with exponential backoff */
        if (attempt < MAX_RETRIES) {
            int delay_ms = BASE_RETRY_DELAY_MS * (1 << (attempt - 1));
            printf("[CAS_CLIENT] Retrying in %d ms...\n", delay_ms);
            usleep(delay_ms * 1000);
            free(json_payload);  /* SECURITY FIX: Free before retry to prevent leak */
            json_payload = NULL;
            continue;
        }
        free(json_payload);
        return -1;
    }
    
    /* Get HTTP response code */
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    printf("[CAS_CLIENT] HTTP response code: %ld\n", http_code);
    
    if (http_code != 200) {
        printf("[CAS_CLIENT] ERROR: CAS returned HTTP %ld (attempt %d/%d)\n", 
               http_code, attempt, MAX_RETRIES);
        printf("[CAS_CLIENT] Response: %s\n", g_cas_response_buffer);
        curl_easy_cleanup(curl);
        
        /* Retry on 5xx errors (server errors), but not 4xx (client errors) */
        if (http_code >= 500 && attempt < MAX_RETRIES) {
            int delay_ms = BASE_RETRY_DELAY_MS * (1 << (attempt - 1));
            printf("[CAS_CLIENT] Server error - retrying in %d ms...\n", delay_ms);
            usleep(delay_ms * 1000);
            free(json_payload);  /* SECURITY FIX: Free before retry to prevent leak */
            json_payload = NULL;
            continue;
        }
        free(json_payload);
        return -1;
    }
    
    printf("[CAS_CLIENT] Received %zu bytes\n", g_cas_response_size);
    printf("[CAS_CLIENT] Response: %s\n", g_cas_response_buffer);
    
    /* Cleanup curl and payload */
    curl_easy_cleanup(curl);
    free(json_payload);
    json_payload = NULL;
    
    /* Parse JSON response and extract KDK */
    if (extract_kdk_from_response(g_cas_response_buffer, kdk_out) != 0) {
        printf("[CAS_CLIENT] ERROR: Failed to extract KDK from response\n");
        secure_memzero(g_cas_response_buffer, sizeof(g_cas_response_buffer));
        g_cas_response_size = 0;
        return -1;
    }
    
    /* SECURITY FIX: Clear response buffer after use (contains sensitive KDK) */
    secure_memzero(g_cas_response_buffer, sizeof(g_cas_response_buffer));
    g_cas_response_size = 0;
    
    printf("[CAS_CLIENT] Successfully retrieved KDK from SCONE CAS\n");
    printf("[CAS_CLIENT] ========================================\n");
    return 0;
    
    }  /* end retry loop */
    
    /* If we get here, all retries exhausted */
    printf("[CAS_CLIENT] ERROR: All %d attempts failed\n", MAX_RETRIES);
    return -1;
    
#else  /* HAVE_LIBCURL not defined or 0 */
    printf("[CAS_CLIENT] WARNING: libcurl not available - cannot retrieve real KDK\n");
    printf("[CAS_CLIENT] Compile with HAVE_LIBCURL=1 and -lcurl to enable HTTPS support\n");
    return -1;  /* No libcurl, cannot proceed */
#endif  /* HAVE_LIBCURL */
}

#endif  /* HAVE_LIBCURL - close guard for all Phase 3b HTTP/HTTPS functions */


/* SCONE Environment Variable Names */
#define SCONE_CAS_ADDR_ENV "SCONE_CAS_ADDR"
#define SCONE_SESSION_ID_ENV "SCONE_SESSION_ID"
#define SCONE_PROCESS_GROUP_ENV "SCONE_PROCESS_GROUP"
#define SCONE_ATTESTATION_SERVICE_ENV "SCONE_ATTESTATION_SERVICE"

/* Default values when running outside SCONE */
#define DEFAULT_CAS_ADDR "127.0.0.1:8081"
#define DEFAULT_PROCESS_GROUP "default"

/* ============================================================================
 * SGX ATTESTATION FOR SCONE CAS
 * ============================================================================
 * 
 * Generates SGX quote for remote attestation with SCONE CAS.
 * The quote proves enclave identity (MRENCLAVE/MRSIGNER) to CAS.
 * 
 * Quote Generation Flow:
 * 1. Get attestation key ID
 * 2. Get quote size
 * 3. Generate report with user data
 * 4. Get quote from QE
 * 5. Encode as base64 for JSON transport
 */

/* Maximum quote size (typically ~4KB with DCAP) */
#define MAX_QUOTE_SIZE 8192

/* Global attestation state */
static sgx_att_key_id_t g_att_key_id = {0};
static int g_att_key_id_initialized = 0;

/**
 * Initialize attestation key ID (called once)
 * 
 * Returns: 0 on success, -1 on error
 */
static int init_attestation_key(void)
{
    if (g_att_key_id_initialized) {
        return 0;  /* Already initialized */
    }
    
    printf("[ATTESTATION] Initializing attestation key...\n");
    
    sgx_status_t status = sgx_select_att_key_id(NULL, 0, &g_att_key_id);
    if (status != SGX_SUCCESS) {
        printf("[ATTESTATION] Warning: sgx_select_att_key_id failed: 0x%x\n", status);
        printf("[ATTESTATION] Attestation may not be available on this platform\n");
        return -1;
    }
    
    g_att_key_id_initialized = 1;
    printf("[ATTESTATION] Attestation key initialized successfully\n");
    return 0;
}

/**
 * Generate SGX quote for remote attestation
 * 
 * Parameters:
 *   eid: Enclave ID to generate quote for
 *   user_data: 64 bytes of user data to include in report (e.g., hash of session_id)
 *   quote_out: Buffer for quote (at least MAX_QUOTE_SIZE)
 *   quote_len_out: Actual quote length
 * 
 * Returns: 0 on success, -1 on error
 */
static int generate_sgx_quote(sgx_enclave_id_t eid, const uint8_t *user_data,
                              uint8_t *quote_out, size_t *quote_len_out)
{
    if (!quote_out || !quote_len_out) {
        return -1;
    }
    
    (void)eid;  /* Used when calling enclave to generate report */
    
    printf("[ATTESTATION] Generating SGX quote...\n");
    
    /* Initialize attestation key if needed */
    if (init_attestation_key() != 0) {
        printf("[ATTESTATION] Using fallback (no quote available)\n");
        *quote_len_out = 0;
        return -1;
    }
    
    /* Get quote size */
    uint32_t quote_size = 0;
    sgx_status_t status = sgx_get_quote_size_ex(&g_att_key_id, &quote_size);
    if (status != SGX_SUCCESS) {
        printf("[ATTESTATION] sgx_get_quote_size_ex failed: 0x%x\n", status);
        return -1;
    }
    
    printf("[ATTESTATION] Quote size: %u bytes\n", quote_size);
    
    if (quote_size > MAX_QUOTE_SIZE) {
        printf("[ATTESTATION] Quote too large: %u > %d\n", quote_size, MAX_QUOTE_SIZE);
        return -1;
    }
    
    /* Create target info for QE */
    sgx_target_info_t qe_target_info = {0};
    size_t pub_key_id_size = 0;
    
    /* First call to get pub_key_id_size */
    status = sgx_init_quote_ex(&g_att_key_id, &qe_target_info, &pub_key_id_size, NULL);
    if (status != SGX_SUCCESS) {
        printf("[ATTESTATION] sgx_init_quote_ex (get size) failed: 0x%x\n", status);
        return -1;
    }
    
    /* Allocate and get pub_key_id if needed */
    uint8_t *pub_key_id = NULL;
    if (pub_key_id_size > 0) {
        pub_key_id = (uint8_t*)malloc(pub_key_id_size);
        if (!pub_key_id) {
            return -1;
        }
        status = sgx_init_quote_ex(&g_att_key_id, &qe_target_info, &pub_key_id_size, pub_key_id);
        if (status != SGX_SUCCESS) {
            printf("[ATTESTATION] sgx_init_quote_ex failed: 0x%x\n", status);
            free(pub_key_id);
            return -1;
        }
    }
    
    /* Create report data with user data (e.g., session hash) */
    sgx_report_data_t report_data = {0};
    if (user_data) {
        memcpy(report_data.d, user_data, 64);  /* SGX report_data is 64 bytes */
    }
    
    /* Generate report inside enclave using ECALL
     * This is the secure way - the report is generated inside the enclave
     * and contains the enclave's MRENCLAVE/MRSIGNER measurements */
    sgx_report_t report = {0};
    int ecall_ret = 0;
    status = ecall_create_report(eid, &ecall_ret, &qe_target_info, &report_data, &report);
    
    if (status != SGX_SUCCESS) {
        printf("[ATTESTATION] ecall_create_report failed: SGX status 0x%x\n", status);
        if (pub_key_id) free(pub_key_id);
        return -1;
    }
    
    if (ecall_ret != 0) {
        printf("[ATTESTATION] ecall_create_report returned error: %d\n", ecall_ret);
        if (pub_key_id) free(pub_key_id);
        return -1;
    }
    
    printf("[ATTESTATION] SGX report generated via ECALL\n");
    
    /* Get the quote */
    status = sgx_get_quote_ex(&report, &g_att_key_id, NULL, quote_out, quote_size);
    
    /* Cleanup pub_key_id */
    if (pub_key_id) {
        free(pub_key_id);
    }
    
    if (status != SGX_SUCCESS) {
        printf("[ATTESTATION] sgx_get_quote_ex failed: 0x%x\n", status);
        printf("[ATTESTATION] Note: This is expected if running in simulation mode\n");
        return -1;
    }
    
    *quote_len_out = quote_size;
    printf("[ATTESTATION] Quote generated successfully (%zu bytes)\n", *quote_len_out);
    return 0;
}

/**
 * Generate base64-encoded quote for CAS request
 * 
 * Returns: Allocated base64 string (caller must free), or NULL on error
 */
static char* get_attestation_quote_base64(sgx_enclave_id_t eid, const char *session_id)
{
    uint8_t quote[MAX_QUOTE_SIZE] = {0};
    size_t quote_len = 0;
    
    /* Create user data from session_id hash */
    uint8_t user_data[64] = {0};
    if (session_id) {
        /* Simple hash: copy session_id bytes (truncated/padded to 64) */
        size_t sid_len = strlen(session_id);
        memcpy(user_data, session_id, sid_len < 64 ? sid_len : 64);
    }
    
    /* Generate quote */
    if (generate_sgx_quote(eid, user_data, quote, &quote_len) != 0 || quote_len == 0) {
        printf("[ATTESTATION] Quote generation failed - returning NULL\n");
        return NULL;
    }
    
    /* Encode as base64 */
    size_t b64_size = ((quote_len + 2) / 3) * 4 + 1;
    char *b64_quote = (char*)malloc(b64_size);
    if (!b64_quote) {
        return NULL;
    }
    
    if (base64_encode(quote, quote_len, b64_quote, b64_size) != 0) {
        free(b64_quote);
        return NULL;
    }
    
    printf("[ATTESTATION] Quote encoded as base64 (%zu chars)\n", strlen(b64_quote));
    return b64_quote;
}


#ifndef STDX_KDK_CACHE_ENABLED
#define STDX_KDK_CACHE_ENABLED 0  /* SECURITY: Disabled by default */
#endif

#if STDX_KDK_CACHE_ENABLED
#define KDK_CACHE_TTL_SECONDS 300  /* 5 minutes - shorter for better security */

/* KDK Cache Structure (Phase 3c - caching optimization) */
typedef struct {
    uint8_t kdk[32];
    char process_group[64];
    char session_id[128];
    int valid;  /* 1 if cache entry is valid, 0 otherwise */
    time_t timestamp;  /* Unix timestamp when KDK was cached */
} kdk_cache_entry_t;

/* Global KDK cache (singleton) */
static kdk_cache_entry_t g_kdk_cache = {0};
#endif  /* STDX_KDK_CACHE_ENABLED */

static int g_scone_environment_detected = 0;
static char g_cas_addr[256] = {0};
static char g_session_id[256] = {0};



#if STDX_KDK_CACHE_ENABLED
/**
 * SECURITY: Clear KDK cache - securely zeroes the cached key
 */
static void clear_kdk_cache(void)
{
    secure_memzero(g_kdk_cache.kdk, sizeof(g_kdk_cache.kdk));
    secure_memzero(g_kdk_cache.process_group, sizeof(g_kdk_cache.process_group));
    secure_memzero(g_kdk_cache.session_id, sizeof(g_kdk_cache.session_id));
    g_kdk_cache.timestamp = 0;
    g_kdk_cache.valid = 0;
    printf("[KDK_CACHE] Cache cleared (secure wipe)\n");
}

/**
 * Check if cached KDK is valid for given process group and session
 * 
 * Returns: 1 if valid cached KDK found, 0 otherwise
 */
static int is_kdk_cache_valid(const char *process_group, const char *session_id)
{
    if (!g_kdk_cache.valid) {
        return 0;
    }
    
    /* Check if process group matches */
    if (strcmp(g_kdk_cache.process_group, process_group) != 0) {
        printf("[KDK_CACHE] Cache miss: process group mismatch\n");
        /* SECURITY FIX: Clear cache on mismatch */
        clear_kdk_cache();
        return 0;
    }
    
    /* Check if session ID matches */
    if (strcmp(g_kdk_cache.session_id, session_id) != 0) {
        printf("[KDK_CACHE] Cache miss: session ID changed\n");
        /* SECURITY FIX: Clear cache on session change */
        clear_kdk_cache();
        return 0;
    }
    
    /* Check TTL */
    time_t current_time = time(NULL);
    time_t age = current_time - g_kdk_cache.timestamp;
    
    if (age > KDK_CACHE_TTL_SECONDS) {
        printf("[KDK_CACHE] Cache expired: age=%ld seconds (TTL=%d)\n", 
               (long)age, KDK_CACHE_TTL_SECONDS);
        /* SECURITY FIX: Clear expired KDK immediately */
        clear_kdk_cache();
        return 0;
    }
    
    printf("[KDK_CACHE] Cache hit: age=%ld seconds\n", (long)age);
    return 1;
}

/**
 * Get KDK from cache
 * 
 * Returns: 0 on success, -1 if cache miss
 */
static int get_kdk_from_cache(uint8_t *kdk_out, const char *process_group, const char *session_id)
{
    if (!kdk_out || !process_group || !session_id) {
        return -1;
    }
    
    if (!is_kdk_cache_valid(process_group, session_id)) {
        return -1;
    }
    
    /* Copy cached KDK */
    memcpy(kdk_out, g_kdk_cache.kdk, 32);
    printf("[KDK_CACHE] Retrieved KDK from cache\n");
    return 0;
}

/**
 * Store KDK in cache
 */
static void store_kdk_in_cache(const uint8_t *kdk, const char *process_group, const char *session_id)
{
    if (!kdk || !process_group || !session_id) {
        return;
    }
    
    /* Store KDK */
    memcpy(g_kdk_cache.kdk, kdk, 32);
    
    /* Store metadata */
    strncpy(g_kdk_cache.process_group, process_group, sizeof(g_kdk_cache.process_group) - 1);
    g_kdk_cache.process_group[sizeof(g_kdk_cache.process_group) - 1] = '\0';
    
    strncpy(g_kdk_cache.session_id, session_id, sizeof(g_kdk_cache.session_id) - 1);
    g_kdk_cache.session_id[sizeof(g_kdk_cache.session_id) - 1] = '\0';
    
    g_kdk_cache.timestamp = time(NULL);
    g_kdk_cache.valid = 1;
    
    printf("[KDK_CACHE] Cached KDK for process_group='%s', session='%s'\n", 
           process_group, session_id);
}
#else  /* KDK cache disabled */
/* Stub functions when cache is disabled */
static int get_kdk_from_cache(uint8_t *kdk_out, const char *process_group, const char *session_id)
{
    (void)kdk_out; (void)process_group; (void)session_id;
    return -1;  /* Always cache miss when disabled */
}

static void store_kdk_in_cache(const uint8_t *kdk, const char *process_group, const char *session_id)
{
    (void)kdk; (void)process_group; (void)session_id;
    /* No-op when cache disabled */
}
#endif  /* STDX_KDK_CACHE_ENABLED */

#if STDX_KDK_CACHE_ENABLED
/**
 * Invalidate cache (e.g., on session change or manual flush)
 * 
 * Note: Currently available for future use (manual cache invalidation,
 * session change detection, or administrative flush operations)
 */
__attribute__((unused))
static void invalidate_kdk_cache(void)
{
    if (g_kdk_cache.valid) {
        printf("[KDK_CACHE] Invalidating cache\n");
        secure_memzero(&g_kdk_cache, sizeof(g_kdk_cache));
    }
}
#endif  /* STDX_KDK_CACHE_ENABLED */


static int is_scone_environment(void)
{
    /* Already detected? Return cached result */
    if (g_scone_environment_detected) {
        return 1;  /* Assume detected on first call */
    }
    
    /* Check for SCONE environment variables */
    const char *cas_addr = getenv(SCONE_CAS_ADDR_ENV);
    const char *session_id = getenv(SCONE_SESSION_ID_ENV);
    
    if (cas_addr || session_id) {
        printf("[SCONE_CONFIG] SCONE environment detected\n");
        printf("  - %s: %s\n", SCONE_CAS_ADDR_ENV, cas_addr ? cas_addr : "(not set)");
        printf("  - %s: %s\n", SCONE_SESSION_ID_ENV, session_id ? session_id : "(not set)");
        g_scone_environment_detected = 1;
        return 1;
    }
    
    printf("[SCONE_CONFIG] SCONE environment NOT detected - running in offline/test mode\n");
    return 0;
}

/**
 * Read and validate SCONE CAS configuration
 * 
 * Parameters:
 *   out_cas_addr: Buffer to store CAS address (must be at least 256 bytes)
 *   out_session_id: Buffer to store session ID (must be at least 256 bytes)
 * 
 * Returns: 0 on success, -1 on invalid configuration
 * 
 * Configuration priority:
 * 1. Environment variable (highest priority - explicit user configuration)
 * 2. Default value (fallback - safe offline operation)
 * 
 * Validation:
 * - CAS address format: IP:PORT or hostname:PORT
 * - Session ID: alphanumeric + underscore
 * - Process group: alphanumeric + underscore + hyphen
 */
static int read_scone_configuration(char *out_cas_addr, size_t cas_addr_len,
                                    char *out_session_id, size_t session_id_len)
{
    if (!out_cas_addr || cas_addr_len < 256 || !out_session_id || session_id_len < 256) {
        return -1;
    }
    
    /* Get CAS address */
    const char *cas_env = getenv(SCONE_CAS_ADDR_ENV);
    if (cas_env && strlen(cas_env) < cas_addr_len) {
        strncpy(out_cas_addr, cas_env, cas_addr_len - 1);
        out_cas_addr[cas_addr_len - 1] = '\0';
        printf("[SCONE_CONFIG] Using SCONE CAS address from environment: %s\n", out_cas_addr);
    } else {
        strncpy(out_cas_addr, DEFAULT_CAS_ADDR, cas_addr_len - 1);
        out_cas_addr[cas_addr_len - 1] = '\0';
        printf("[SCONE_CONFIG] Using default CAS address: %s\n", out_cas_addr);
    }
    
    /* Get session ID */
    const char *session_env = getenv(SCONE_SESSION_ID_ENV);
    if (session_env && strlen(session_env) < session_id_len) {
        strncpy(out_session_id, session_env, session_id_len - 1);
        out_session_id[session_id_len - 1] = '\0';
        printf("[SCONE_CONFIG] Using SCONE session ID from environment: %s\n", out_session_id);
    } else {
        /* Generate placeholder session ID if not in SCONE */
        snprintf(out_session_id, session_id_len - 1, "local-%lu", (unsigned long)time(NULL));
        out_session_id[session_id_len - 1] = '\0';
        printf("[SCONE_CONFIG] Using generated session ID: %s\n", out_session_id);
    }
    
    return 0;
}

/**
 * Generate deterministic test KDK for offline/development use
 * 
 * SECURITY WARNING:
 * This KDK should ONLY be used for:
 * - Development and testing
 * - Demonstration purposes
 * - Offline operation when CAS is unavailable
 * 
 * DO NOT use in production without real SCONE CAS!
 * 
 * Pattern: Deterministic but non-trivial test data
 * Future: Could seed from SGX report for more security
 */
static int generate_test_kdk(uint8_t *kdk_out, const char *process_group)
{
    if (!kdk_out) return -1;
    
    /* SECURITY FIX: Check production mode - FAIL if test KDK requested in production */
#if STDX_PRODUCTION_MODE
    (void)process_group;
    printf("[SCONE_KDK] FATAL: Test KDK generation disabled in PRODUCTION MODE\n");
    printf("[SCONE_KDK] ERROR: Real CAS integration required. Set SCONE_CAS_ADDR.\n");
    return -1;  /* FAIL - do not allow test KDK in production */
#else
    /* Also check runtime environment variable for production mode */
    const char *prod_mode = getenv("STDX_PRODUCTION_MODE");
    if (prod_mode && (strcmp(prod_mode, "1") == 0 || strcmp(prod_mode, "true") == 0)) {
        printf("[SCONE_KDK] FATAL: Test KDK generation disabled (STDX_PRODUCTION_MODE=1)\n");
        return -1;
    }
    
    printf("[SCONE_KDK] WARNING: Generating test KDK for process group: %s\n", 
           process_group ? process_group : "default");
    
    /* SECURITY FIX CRITICAL-1: Use /dev/urandom for random test KDK
     * This prevents predictable test keys while still being a 'test' key */
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom) {
        size_t read_bytes = fread(kdk_out, 1, 32, urandom);
        fclose(urandom);
        if (read_bytes == 32) {
            printf("[SCONE_KDK] Generated 32-byte RANDOM test KDK (OFFLINE MODE)\n");
            printf("[SCONE_KDK] *** WARNING: This is a RANDOM TEST KEY (not reproducible) ***\n");
            printf("[SCONE_KDK] *** Set STDX_PRODUCTION_MODE=1 for production ***\n");
            return 0;
        }
    }
    
    /* Fallback if /dev/urandom fails - use time-based seed + process info */
    printf("[SCONE_KDK] WARNING: /dev/urandom unavailable, using seeded PRNG\n");
    unsigned int seed = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    for (int i = 0; i < 32; i++) {
        seed = seed * 1103515245 + 12345;  /* LCG */
        kdk_out[i] = (uint8_t)((seed >> 16) & 0xFF);
    }
    
    printf("[SCONE_KDK] Generated 32-byte seeded test KDK (OFFLINE MODE)\n");
    printf("[SCONE_KDK] *** WARNING: This is a TEST KEY ***\n");
    printf("[SCONE_KDK] *** Set STDX_PRODUCTION_MODE=1 for production ***\n");
    return 0;
#endif
}

/**
 * OCALLs for SCONE CAS Integration - Phase 3a: Environment Configuration
 * 
 * OCALL: Get KDK from SCONE Configuration and Attestation Service
 * 
 * This OCALL handles:
 * 1. Environment detection (is SCONE running?)
 * 2. Configuration loading (CAS address, session ID, process group)
 * 3. Future: KDK retrieval from CAS (Phase 3b)
 * 4. Fallback: Test KDK generation (offline mode)
 * 
 * Execution flow:
 *   Enclave calls: protected_stream_init_kdk()
 *     ↓
 *   Calls ECALL: ecall_init_protected_stream()
 *     ↓
 *   Calls OCALL: ocall_get_kdk_from_cas()  ← YOU ARE HERE
 *     ↓
 *   Returns untrusted (KDK stored in buffer)
 *   Enclave validates and uses KDK for encryption
 * 
 * Security model:
 * - KDK is sensitive - should be cleared after use
 * - Only used within enclave protected memory
 * - OCALL marshalls data, but KDK stays in enclave memory
 * 
 * Error handling:
 * - Returns 0 on success
 * - Returns -1 on error
 * - Gracefully degrades to test mode on configuration error
 */
int ocall_get_kdk_from_cas(uint8_t *kdk_out, const char *process_group)
{
    if (!kdk_out) {
        printf("[SCONE_KDK] Error: kdk_out buffer is NULL\n");
        return -1;
    }
    
    if (!process_group) {
        process_group = DEFAULT_PROCESS_GROUP;
    }
    
    printf("[SCONE_KDK] ========================================\n");
    printf("[SCONE_KDK] OCALL: Get KDK for process group: '%s'\n", process_group);
    printf("[SCONE_KDK] ========================================\n");
    
    /* ========================================================================
     *  Environment Configuration
     * ======================================================================== */
    
    /* Step 1: Detect SCONE environment */
    int in_scone = is_scone_environment();
    
    /* Step 2: Read configuration */
    char cas_addr[256] = {0};
    char session_id[256] = {0};
    
    if (read_scone_configuration(cas_addr, sizeof(cas_addr), 
                                session_id, sizeof(session_id)) != 0) {
        printf("[SCONE_KDK] Warning: Failed to read SCONE configuration\n");
        printf("[SCONE_KDK] Falling back to test mode\n");
        if (generate_test_kdk(kdk_out, process_group) != 0) {
            printf("[SCONE_KDK] FATAL: Cannot generate test KDK (production mode?)\n");
            return -1;
        }
        return 0;
    }
    
    /* Step 3: Cache configuration for future use */
    strncpy(g_cas_addr, cas_addr, sizeof(g_cas_addr) - 1);
    strncpy(g_session_id, session_id, sizeof(g_session_id) - 1);
    
    printf("[SCONE_KDK] Configuration loaded:\n");
    printf("[SCONE_KDK]   CAS Address: %s\n", g_cas_addr);
    printf("[SCONE_KDK]   Session ID: %s\n", g_session_id);
    printf("[SCONE_KDK]   Process Group: %s\n", process_group);
    printf("[SCONE_KDK]   Environment: %s\n", in_scone ? "SCONE DETECTED" : "OFFLINE MODE");
    
    /* ========================================================================
     * RESULT: Configuration Ready
     * ======================================================================== */
    
    /* ========================================================================
     *  KDK Caching - Check cache before CAS request
     * ======================================================================== */
    
    if (get_kdk_from_cache(kdk_out, process_group, g_session_id) == 0) {
        printf("[SCONE_KDK] Using cached KDK (no CAS request needed)\n");
        printf("[SCONE_KDK] ========================================\n");
        return 0;  /* Cache hit - return immediately */
    }
    
    /* ========================================================================
     * HTTP/HTTPS Client - Try to retrieve real KDK from CAS
     * ======================================================================== */
    
    if (in_scone) {
        printf("[SCONE_KDK] Running in SCONE environment\n");
        printf("[SCONE_KDK] ========================================\n");
        printf("[SCONE_KDK] Phase 3b: Attempting real KDK retrieval\n");
        
#if HAVE_LIBCURL
        /* Try to get real KDK from CAS service */
        if (get_kdk_from_cas_service(g_cas_addr, g_session_id, process_group, 
                                     kdk_out, 32) == 0) {
            /* Phase 3c: Store KDK in cache for future use */
            store_kdk_in_cache(kdk_out, process_group, g_session_id);
            
            printf("[SCONE_KDK] Using REAL KDK from SCONE CAS\n");
            printf("[SCONE_KDK] ========================================\n");
            return 0;  /* Success with real KDK */
        }
        
#if STDX_PRODUCTION_MODE
        /* SECURITY FIX CRITICAL-2: NO fallback in production mode - FAIL HARD */
        printf("[SCONE_KDK] FATAL: CAS retrieval failed and NO fallback allowed in production\n");
        printf("[SCONE_KDK] ERROR: Ensure SCONE CAS is reachable at %s\n", g_cas_addr);
        printf("[SCONE_KDK] ========================================\n");
        return -1;  /* HARD FAIL - no silent fallback */
#else
        /* Fallback to test KDK if CAS retrieval failed (development only) */
        printf("[SCONE_KDK] WARNING: Falling back to test KDK (development mode)\n");
#endif
#else
        printf("[SCONE_KDK] WARNING: Phase 3b HTTP/HTTPS client not enabled\n");
        printf("[SCONE_KDK] Set HAVE_LIBCURL=1 and link -lcurl to enable CAS integration\n");
#if STDX_PRODUCTION_MODE
        printf("[SCONE_KDK] FATAL: Cannot proceed without CAS in production mode\n");
        return -1;
#else
        printf("[SCONE_KDK] Falling back to test KDK (development mode)\n");
#endif
#endif
        
    } else {
#if STDX_PRODUCTION_MODE
        /* SECURITY FIX: In production, require SCONE environment */
        printf("[SCONE_KDK] FATAL: Not running in SCONE environment\n");
        printf("[SCONE_KDK] ERROR: Production mode requires SCONE container with CAS\n");
        printf("[SCONE_KDK] ========================================\n");
        return -1;
#else
        printf("[SCONE_KDK] Running in offline mode (development)\n");
        printf("[SCONE_KDK] Using test KDK for local testing\n");
#endif
    }
    
#if !STDX_PRODUCTION_MODE
    /* Generate test KDK with configuration context (development only) */
    if (generate_test_kdk(kdk_out, process_group) != 0) {
        printf("[SCONE_KDK] FATAL: Cannot generate KDK\n");
        return -1;
    }
    
    printf("[SCONE_KDK] KDK ready for enclave (32 bytes)\n");
    printf("[SCONE_KDK] ========================================\n");
    
    return 0;  /* Success: Test KDK loaded (development mode only) */
#else
    /* Should never reach here in production */
    return -1;
#endif
}

int pipe_s(int pipefd[2])
{

    static int registry_initialized = 0;
    if (!registry_initialized)
    {
        fd_registry_init();
        registry_initialized = 1;
    }

    // Create normal pipe first
    if (pipe(pipefd) == -1)
    {
        return -1;
    }

    // Register both FDs as protected with proper role enums
    if (fd_registry_add(pipefd[1], FD_ROLE_WRITER) != 0 || // write end
        fd_registry_add(pipefd[0], FD_ROLE_READER) != 0)
    { // read end
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    /* Set up peer relationship: reader <-> writer */
    fd_entry_t *writer_entry = fd_registry_get(pipefd[1]);
    fd_entry_t *reader_entry = fd_registry_get(pipefd[0]);
    if (writer_entry && reader_entry)
    {
        writer_entry->peer_fd = pipefd[0];  /* Writer knows about reader */
        reader_entry->peer_fd = pipefd[1];  /* Reader knows about writer */
        printf("[THESIS] Set up peer relationship: reader_fd=%d <-> writer_fd=%d\n",
               pipefd[0], pipefd[1]);
    }

    printf("[THESIS] Created protected pipe: read_fd=%d, write_fd=%d\n",
           pipefd[0], pipefd[1]);

    return 0;
}

ssize_t thesis_read(int fd, void *buf, size_t count)
{
    fd_entry_t *entry = fd_registry_get(fd);

    if (entry == NULL)
    {
        /* Not a protected FD, use normal read */
        return read(fd, buf, count);
    }

    /* Role check: must be a reader */
    if (entry->role != FD_ROLE_READER)
    {
        errno = EBADF;
        return -1;
    }

    sgx_enclave_id_t eid = GET_ENCLAVE_ID();
    if (!eid)
    {
        fprintf(stderr, "[THESIS] Error: enclave not initialized\n");
        errno = EIO;
        return -1;
    }

    /* For reading, we need to use the peer (writer) FD because that's where
     * the encrypted stream is stored in the enclave */
    int stream_fd = (entry->peer_fd >= 0) ? entry->peer_fd : fd;

    /* Call enclave to read and decrypt data
     * The enclave's protected_stream_read() handles:
     * - Reading [length || ciphertext || tag] from device via OCALL
     * - Deriving stream key: KDF(KDK, IV)
     * - AES-GCM decryption and tag verification
     * - Returning decrypted plaintext
     */
    uint8_t decrypted_buf[4096];
    int read_retval = 0;
    
    sgx_status_t read_status = ecall_read_protected_stream(eid,
                                                            &read_retval,
                                                            stream_fd,  /* Use writer FD */
                                                            entry->iv,
                                                            decrypted_buf,
                                                            sizeof(decrypted_buf));

    if (read_status != SGX_SUCCESS || read_retval < 0)
    {
        fprintf(stderr, "[THESIS] Decryption ECALL failed: sgx_status=0x%x, retval=%d\n", 
                read_status, read_retval);
        errno = EIO;
        return -1;
    }

    if (read_retval == 0)
    {
        /* EOF or no data */
        printf("[THESIS] Read EOF from encrypted fd=%d\n", fd);
        return 0;
    }

    /* Clamp to caller's buffer size */
    size_t to_copy = (size_t)read_retval;
    if (to_copy > count)
    {
        to_copy = count;
    }

    /* Copy decrypted plaintext to caller's buffer */
    memcpy(buf, decrypted_buf, to_copy);

    printf("[THESIS] Read and decrypted %zu bytes from fd=%d\n", to_copy, fd);
    return (ssize_t)to_copy;
}

ssize_t thesis_write(int fd, const void *buf, size_t count)
{
    fd_entry_t *entry = fd_registry_get(fd);

    if (entry == NULL)
    {
        /* Not protected, use normal write */
        return write(fd, buf, count);
    }

    /* Check if FD is a writer */
    if (entry->role != FD_ROLE_WRITER)
    {
        errno = EBADF;
        return -1;
    }

    sgx_enclave_id_t eid = GET_ENCLAVE_ID();
    if (!eid)
    {
        fprintf(stderr, "[THESIS] Error: enclave not initialized\n");
        errno = EIO;
        return -1;
    }

    /* On first write: initialize protected stream in enclave */
    if (!entry->iv_initialized)
    {
        /* Get KDK from CAS via OCALL */
        uint8_t kdk[32];
        int kdk_ret = ocall_get_kdk_from_cas(kdk, "default");
        if (kdk_ret != 0)
        {
            fprintf(stderr, "[THESIS] Failed to get KDK from CAS\n");
            secure_memzero(kdk, sizeof(kdk));  /* SECURITY FIX: Clear KDK on error */
            errno = EIO;
            return -1;
        }

        /* Initialize protected stream in enclave with KDK */
        int init_retval = 0;
        sgx_status_t init_ret = ecall_init_protected_stream(eid, &init_retval, fd, kdk, 32);
        
        /* SECURITY FIX: Clear KDK from untrusted memory immediately after use */
        secure_memzero(kdk, sizeof(kdk));
        
        if (init_ret != SGX_SUCCESS || init_retval != 0)
        {
            fprintf(stderr, "[THESIS] Failed to init protected stream: sgx_status=0x%x, retval=%d\n", 
                    init_ret, init_retval);
            errno = EIO;
            return -1;
        }

        printf("[THESIS] Initialized protected stream fd=%d with KDK\n", fd);
        entry->iv_initialized = 1;
    }

    /* Prepare output buffer for IV (12 bytes = STREAM_IV_SIZE) */
    uint8_t iv_out[12];
    memset(iv_out, 0, sizeof(iv_out));
    int write_retval = 0;
    
    /* Call enclave to encrypt and write data */
    /* The enclave's protected_stream_write() handles:
     * - IV generation (on first write)
     * - KDF: derive_key(KDK, IV)
     * - AES-GCM encryption
     * - Writing [length || ciphertext || tag] via OCALL
     */
    sgx_status_t write_status = ecall_write_protected_stream(eid,
                                                              &write_retval,
                                                              fd,
                                                              (const uint8_t *)buf,
                                                              count,
                                                              iv_out);

    if (write_status != SGX_SUCCESS || write_retval < 0)
    {
        fprintf(stderr, "[THESIS] Encryption ECALL failed: sgx_status=0x%x, retval=%d\n", 
                write_status, write_retval);
        errno = EIO;
        return -1;
    }

    /* Store IV for later reads (12 bytes) */
    memcpy(entry->iv, iv_out, 12);

    printf("[THESIS] Write encrypted %zu plaintext bytes to fd=%d (enclave wrote %d bytes)\n", 
           count, fd, write_retval);
    
    return (ssize_t)count;  /* Return count of plaintext bytes written */
}

// ssize_t thesis_read(int fd, void *buf, size_t count)
// {
//     int idx = is_protected_fd(fd);

//     if (idx == -1)
//     {
//         // Not a protected FD, use normal read
//         return read(fd, buf, count);
//     }

//     // TODO: Handle IV reading on first read

//     // TODO: Read encrypted data

//     // TODO: Decrypt data in enclave

//     if (ret != SGX_SUCCESS)
//     {
//         errno = EIO;
//         return -1;
//     }

//     printf("[THESIS] Read and decrypted %zu bytes from fd=%d\n", decrypted_len, fd);
//     return -1;

//     // ssize_t n = write(fd, buf, count);
//     // if (n >= 0) {
//     //     printf("[THESIS] Wrote %zd bytes to fd=%d\n", n, fd);
//     // }
//     // return n;
// }

// Poll multiple FDs (for non-blocking I/O).
int thesis_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    // just pass through to regular poll
    // TODO: Handle encryption state for protected FDs
    return poll(fds, nfds, timeout);
}

// Close a protected/unprotected FD
int thesis_close(int fd)
{
    fd_entry_t *entry = fd_registry_get(fd);

    if (entry != NULL)
    {
        // TODO: Call ecall_cleanup_stream(g_enclave_id, fd) to wipe keys

        if (fd_registry_remove(fd) != 0)
        {
            fprintf(stderr, "[THESIS] Warning: failed to remove fd %d from registry\n", fd);
        }
        printf("[THESIS] Cleaned up protected fd=%d\n", fd);
    }

    return close(fd);
}


