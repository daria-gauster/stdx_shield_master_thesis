#!/bin/bash

################################################################################
# Performance Benchmark Runner for SGX Protected Pipes with SCONE CAS
################################################################################

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Configuration
RESULTS_DIR="./performance_results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RESULT_FILE="$RESULTS_DIR/perf_${TIMESTAMP}.txt"
CSV_FILE="$RESULTS_DIR/perf_${TIMESTAMP}.csv"

print_header() {
    echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

# Create results directory
mkdir -p "$RESULTS_DIR"

print_header "SGX Protected Pipes Performance Benchmarks"

# System information
print_info "Collecting system information..."

{
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║           System Configuration                                  ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo ""
    echo "Date: $(date)"
    echo "Hostname: $(hostname)"
    echo ""
    echo "CPU Information:"
    lscpu | grep -E "(Model name|CPU\(s\)|Thread|Core|Socket|MHz)"
    echo ""
    echo "Memory Information:"
    free -h
    echo ""
    echo "SGX Information:"
    if command -v sgx-detect &> /dev/null; then
        sgx-detect | grep -E "(SGX|EPC)"
    else
        echo "  sgx-detect not available"
    fi
    echo ""
    echo "Compiler Information:"
    gcc --version | head -1
    echo ""
    echo "SGX SDK Version:"
    if [ -f /opt/intel/sgxsdk/version ]; then
        cat /opt/intel/sgxsdk/version
    else
        echo "  Unknown"
    fi
    echo ""
} | tee "$RESULT_FILE"

# Build application
print_info "Building application..."
cd "$(dirname "$0")/.."

if make clean > /dev/null 2>&1 && make > /dev/null 2>&1; then
    print_success "Build successful"
else
    print_error "Build failed"
    exit 1
fi

# Start mock CAS server if not running
print_info "Checking CAS server..."

if ! pgrep -f "mock_cas_server_https.py" > /dev/null; then
    print_info "Starting mock CAS server..."
    python3 tests/mock_cas_server_https.py 8081 > /dev/null 2>&1 &
    CAS_PID=$!
    sleep 2
    print_success "Mock CAS server started (PID: $CAS_PID)"
    STOP_CAS=1
else
    print_info "Mock CAS server already running"
    STOP_CAS=0
fi

# Configure environment for CAS tests
export SCONE_CAS_ADDR="localhost:8081"
export SCONE_SESSION_ID="perf-test-session"
export SCONE_PROCESS_GROUP="perf-test"
export KDK_CACHE_TTL_SECONDS=3600
export CURL_CA_BUNDLE="$(pwd)/tests/cas_server.crt"

print_info "Environment configured:"
echo "  SCONE_CAS_ADDR=$SCONE_CAS_ADDR"
echo "  SCONE_SESSION_ID=$SCONE_SESSION_ID"
echo "  SCONE_PROCESS_GROUP=$SCONE_PROCESS_GROUP"
echo ""

# Run performance tests
print_header "Running Performance Tests"

{
    echo ""
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║           Performance Test Results                              ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo ""
} | tee -a "$RESULT_FILE"

# Capture full output
./app 2>&1 | tee -a "$RESULT_FILE"

# Stop CAS server if we started it
if [ "$STOP_CAS" -eq 1 ]; then
    print_info "Stopping mock CAS server..."
    kill $CAS_PID 2>/dev/null || true
    print_success "Mock CAS server stopped"
fi

# Extract key metrics and create CSV
print_info "Generating CSV report..."

{
    echo "Test Name,Block Size,Iterations,Total Time (ms),Throughput (MB/s),Min Latency (µs),Avg Latency (µs),Median Latency (µs),P95 Latency (µs),P99 Latency (µs),Max Latency (µs)"
    
    # Parse encryption throughput results
    grep -A 15 "Performance Results: Encryption" "$RESULT_FILE" | \
        awk '/Block Size:/ { block_size=$NF; gsub(/[()]/, "", block_size) }
             /Operations:/ { ops=$2 }
             /Total Time:/ { time=$3 }
             /Throughput:/ { throughput=$2 }
             /Min:/ { min=$2 }
             /Average:/ { avg=$2 }
             /Median/ { median=$3 }
             /P95:/ { p95=$2 }
             /P99:/ { p99=$2 }
             /Max:/ { max=$2 }
             /===/ && block_size { 
                 printf "Encryption,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n", 
                 block_size, ops, time, throughput, min, avg, median, p95, p99, max
                 block_size=""
             }'
    
    # Parse pipe latency results
    grep -A 15 "Performance Results: Protected Pipe" "$RESULT_FILE" | \
        awk '/Operations:/ { ops=$2 }
             /Total Time:/ { time=$3 }
             /Throughput:/ { throughput=$2 }
             /Min:/ { min=$2 }
             /Average:/ { avg=$2 }
             /Median/ { median=$3 }
             /P95:/ { p95=$2 }
             /P99:/ { p99=$2 }
             /Max:/ { max=$2 }
             /===/ && ops { 
                 printf "Protected Pipe,256,%s,%s,%s,%s,%s,%s,%s,%s,%s\n", 
                 ops, time, throughput, min, avg, median, p95, p99, max
                 ops=""
             }'
    
    # Parse CAS request results if available
    if grep -q "Performance Results: CAS KDK Request" "$RESULT_FILE"; then
        grep -A 15 "Performance Results: CAS KDK Request" "$RESULT_FILE" | \
            awk '/Operations:/ { ops=$2 }
                 /Total Time:/ { time=$3 }
                 /Min:/ { min=$2 }
                 /Average:/ { avg=$2 }
                 /Median/ { median=$3 }
                 /P95:/ { p95=$2 }
                 /P99:/ { p99=$2 }
                 /Max:/ { max=$2 }
                 /===/ && ops { 
                     printf "CAS Request,32,%s,%s,N/A,%s,%s,%s,%s,%s,%s\n", 
                     ops, time, min, avg, median, p95, p99, max
                     ops=""
                 }'
    fi
    
} > "$CSV_FILE"

print_success "CSV report saved: $CSV_FILE"

# Generate summary
print_header "Performance Summary"

{
    echo ""
    echo "Key Performance Indicators:"
    echo ""
    
    # Encryption throughput (1KB blocks)
    THROUGHPUT_1KB=$(grep "Encryption (Block Size: 1024" "$RESULT_FILE" | grep "Throughput:" | awk '{print $2}')
    if [ -n "$THROUGHPUT_1KB" ]; then
        echo "  Encryption Throughput (1KB):     $THROUGHPUT_1KB MB/s"
    fi
    
    # Encryption latency (1KB blocks)
    AVG_LATENCY_1KB=$(grep -A 8 "Encryption (Block Size: 1024" "$RESULT_FILE" | grep "Average:" | awk '{print $2}')
    if [ -n "$AVG_LATENCY_1KB" ]; then
        echo "  Encryption Latency (1KB avg):    $AVG_LATENCY_1KB µs"
    fi
    
    # Pipe write+read latency
    PIPE_LATENCY=$(grep -A 8 "Protected Pipe Write+Read" "$RESULT_FILE" | grep "Average:" | awk '{print $2}')
    if [ -n "$PIPE_LATENCY" ]; then
        echo "  Pipe Write+Read Latency (avg):   $PIPE_LATENCY µs"
    fi
    
    # CAS request latency
    CAS_LATENCY=$(grep -A 8 "Performance Results: CAS" "$RESULT_FILE" | grep "Average:" | awk '{print $2}')
    if [ -n "$CAS_LATENCY" ]; then
        echo "  CAS Request Latency (avg):       $CAS_LATENCY µs"
    fi
    
    # Cache speedup
    if grep -q "Speedup:" "$RESULT_FILE"; then
        SPEEDUP=$(grep "Speedup:" "$RESULT_FILE" | awk '{print $2}')
        echo "  Cache Hit Speedup:               $SPEEDUP"
    fi
    
    echo ""
} | tee -a "$RESULT_FILE"

print_success "Performance results saved to:"
echo "  Text: $RESULT_FILE"
echo "  CSV:  $CSV_FILE"
echo ""

print_info "To analyze results:"
echo "  View full report:  cat $RESULT_FILE"
echo "  Import CSV:        libreoffice $CSV_FILE"
echo "  Plot graphs:       python3 scripts/plot_performance.py $CSV_FILE"
echo ""

print_success "Performance evaluation complete!"
