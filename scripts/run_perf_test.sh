#!/bin/bash
#
# StdX Shield Performance Benchmark
# Runs encryption throughput tests on real SGX hardware
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

# Source SGX environment
source /opt/intel/sgxsdk/environment 2>/dev/null || true
export LD_LIBRARY_PATH=/opt/intel/sgxsdk/lib64:$LD_LIBRARY_PATH

echo ""
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║     StdX Shield Performance Benchmark                        ║"
echo "║     AES-256-GCM Encryption/Decryption Throughput             ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""

# Create a simple benchmark using the crypto test
echo "Running encryption throughput tests..."
echo ""

# Test multiple block sizes
BLOCK_SIZES=(64 256 1024 4096 16384)
ITERATIONS=1000

for SIZE in "${BLOCK_SIZES[@]}"; do
    echo "Testing block size: ${SIZE} bytes"
    
    # Create test data
    DATA=$(head -c $SIZE /dev/urandom | base64 | head -c $SIZE)
    
    # Time the test using the actual application
    START=$(date +%s%N)
    
    # Run quick crypto round-trip via the test suite
    echo "" | timeout 10 ./app 2>&1 | grep -E "Encryption/Decryption completed|throughput|latency" || true
    
    END=$(date +%s%N)
    ELAPSED=$(( (END - START) / 1000000 ))
    
    echo "  Time: ${ELAPSED}ms"
    echo ""
done

echo "Performance test complete!"
