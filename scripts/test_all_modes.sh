#!/bin/bash

################################################################################
# Comprehensive Thesis Testing - All SGX Modes
################################################################################
# Tests the thesis implementation across:
# - HW Debug (SGX_MODE=HW SGX_DEBUG=1)
# - HW PreRelease (SGX_MODE=HW SGX_PRERELEASE=1)
# - SIM Debug (SGX_MODE=SIM SGX_DEBUG=1)
# - SIM Release (SGX_MODE=SIM SGX_DEBUG=0)
################################################################################

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Output directory
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_DIR="./thesis_all_modes_${TIMESTAMP}"
mkdir -p "$OUTPUT_DIR"

print_header() {
    echo ""
    echo -e "${CYAN}╔════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║  $1${NC}"
    echo -e "${CYAN}╚════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

print_step() {
    echo -e "${BLUE}▶${NC} $1"
}

print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

print_info() {
    echo -e "${YELLOW}ℹ${NC} $1"
}

cd "$(dirname "$0")/.."

print_header "COMPREHENSIVE THESIS TESTING - ALL MODES"
echo "Output Directory: $OUTPUT_DIR"
echo "Start Time: $(date)"
echo ""

# System info
print_step "Collecting system information..."
{
    echo "==================================================================="
    echo "System Configuration"
    echo "==================================================================="
    echo "Date: $(date)"
    echo "Hostname: $(hostname)"
    echo ""
    echo "CPU:"
    lscpu | grep -E "(Model name|CPU\(s\)|Thread|Core)" || true
    echo ""
    echo "Memory:"
    free -h
    echo ""
    echo "SGX Driver:"
    ls -l /dev/isgx /dev/sgx* 2>/dev/null || echo "  No SGX driver detected"
    echo ""
} > "$OUTPUT_DIR/00_system_info.txt"
print_success "System info saved"

# Test modes
MODES=(
    "HW:1:0:0:HW_debug_dev"
    "SIM:1:0:0:SIM_debug_dev"
    "SIM:0:0:0:SIM_release_prod"
)

TOTAL_MODES=${#MODES[@]}
PASSED_MODES=0
FAILED_MODES=0

# Summary file
SUMMARY="$OUTPUT_DIR/00_SUMMARY.txt"
{
    echo "==================================================================="
    echo "THESIS COMPREHENSIVE TEST SUMMARY"
    echo "==================================================================="
    echo "Test Run: $TIMESTAMP"
    echo "Total Modes: $TOTAL_MODES"
    echo ""
} > "$SUMMARY"

for MODE_CONFIG in "${MODES[@]}"; do
    IFS=':' read -r SGX_MODE SGX_DEBUG SGX_PRERELEASE SGX_RELEASE MODE_NAME <<< "$MODE_CONFIG"
    
    print_header "Testing Mode: $MODE_NAME"
    print_info "SGX_MODE=$SGX_MODE SGX_DEBUG=$SGX_DEBUG SGX_PRERELEASE=$SGX_PRERELEASE"
    
    MODE_DIR="$OUTPUT_DIR/$MODE_NAME"
    mkdir -p "$MODE_DIR"
    
    # Clean
    print_step "Cleaning..."
    make clean > /dev/null 2>&1
    
    # Build
    print_step "Building..."
    BUILD_LOG="$MODE_DIR/build.log"
    # First pass: sequential to generate EDL headers, then parallel
    # Override STDX_PRODUCTION_MODE=0 for tests (allow test KDK generation)
    if SGX_MODE=$SGX_MODE SGX_DEBUG=$SGX_DEBUG SGX_PRERELEASE=$SGX_PRERELEASE STDX_PRODUCTION_MODE=0 make -j1 > "$BUILD_LOG" 2>&1 && \
       SGX_MODE=$SGX_MODE SGX_DEBUG=$SGX_DEBUG SGX_PRERELEASE=$SGX_PRERELEASE STDX_PRODUCTION_MODE=0 make -j4 >> "$BUILD_LOG" 2>&1; then
        print_success "Build successful"
        echo "[$MODE_NAME] Build: PASS" >> "$SUMMARY"
    else
        print_error "Build failed"
        echo "[$MODE_NAME] Build: FAIL" >> "$SUMMARY"
        FAILED_MODES=$((FAILED_MODES + 1))
        continue
    fi
    
    # Check for signed enclave
    if [ ! -f "./enclave.signed.so" ]; then
        print_error "Missing enclave.signed.so"
        echo "[$MODE_NAME] Enclave: MISSING" >> "$SUMMARY"
        FAILED_MODES=$((FAILED_MODES + 1))
        continue
    fi
    print_success "Enclave signed: $(ls -lh enclave.signed.so | awk '{print $5}')"
    
    # Run functional tests
    print_step "Running functional tests..."
    FUNC_LOG="$MODE_DIR/functional.log"
    
    # Set LD_LIBRARY_PATH for SIM mode
    if [ "$SGX_MODE" = "SIM" ]; then
        export LD_LIBRARY_PATH="/opt/intel/sgxsdk/lib64:$LD_LIBRARY_PATH"
    fi
    
    if timeout 60 ./app > "$FUNC_LOG" 2>&1; then
        # Check for actual test results in output
        if grep -q "ALL TESTS PASSED" "$FUNC_LOG"; then
            print_success "All tests passed"
            echo "[$MODE_NAME] Functional: PASS" >> "$SUMMARY"
            PASSED_MODES=$((PASSED_MODES + 1))
        else
            print_error "Tests completed but some failed"
            echo "[$MODE_NAME] Functional: FAIL" >> "$SUMMARY"
            FAILED_MODES=$((FAILED_MODES + 1))
        fi
    else
        print_error "Functional tests failed or timed out"
        echo "[$MODE_NAME] Functional: TIMEOUT/FAIL" >> "$SUMMARY"
        FAILED_MODES=$((FAILED_MODES + 1))
    fi
    
    # Extract key metrics
    if grep -q "Test Summary" "$FUNC_LOG"; then
        grep -A 5 "Test Summary" "$FUNC_LOG" > "$MODE_DIR/summary.txt"
    fi
    
    echo "" >> "$SUMMARY"
done

# Final summary
print_header "FINAL RESULTS"

{
    echo ""
    echo "==================================================================="
    echo "FINAL SUMMARY"
    echo "==================================================================="
    echo "Total Modes Tested: $TOTAL_MODES"
    echo "Passed: $PASSED_MODES"
    echo "Failed: $FAILED_MODES"
    echo ""
    echo "Completion Time: $(date)"
    echo ""
} | tee -a "$SUMMARY"

if [ $FAILED_MODES -eq 0 ]; then
    print_success "All modes passed!"
    echo "Status: ALL PASS" >> "$SUMMARY"
else
    print_error "$FAILED_MODES mode(s) failed"
    echo "Status: SOME FAILURES" >> "$SUMMARY"
fi

print_info "Full results: $OUTPUT_DIR"
print_info "Summary: $SUMMARY"

exit $FAILED_MODES
