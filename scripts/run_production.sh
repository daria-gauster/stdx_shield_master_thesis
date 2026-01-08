#!/bin/bash
#
# StdX Shield - Production Deployment Script
# Quick setup for running in production with SCONE CAS
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo "=================================================================="
echo "         StdX Shield - Production Deployment                   "
echo "=================================================================="
echo ""

# Check if running in production or test mode
MODE="${1:-test}"

if [ "$MODE" = "production" ]; then
    echo -e "${YELLOW}[WARNING]${NC} Running in PRODUCTION mode"
    echo "This requires a real SCONE CAS server to be available."
    echo ""
    
    # Prompt for production settings
    read -p "SCONE CAS Address (host:port): " CAS_ADDR
    read -p "Session ID: " SESSION_ID
    read -p "CA Certificate path: " CA_CERT
    
    if [ -z "$CAS_ADDR" ] || [ -z "$SESSION_ID" ] || [ -z "$CA_CERT" ]; then
        echo -e "${RED}[ERROR]${NC} All fields are required for production mode"
        exit 1
    fi
    
    export SCONE_CAS_ADDR="$CAS_ADDR"
    export SCONE_SESSION_ID="$SESSION_ID"
    export CURL_CA_BUNDLE="$CA_CERT"
    
    # Optional mTLS
    read -p "Client certificate path (optional, press Enter to skip): " CLIENT_CERT
    if [ -n "$CLIENT_CERT" ]; then
        read -p "Client key path: " CLIENT_KEY
        export SCONE_CAS_CLIENT_CERT="$CLIENT_CERT"
        export SCONE_CAS_CLIENT_KEY="$CLIENT_KEY"
    fi
    
    BUILD_MODE="production"
    SGX_MODE="HW"
    
elif [ "$MODE" = "test" ]; then
    echo -e "${GREEN}[INFO]${NC} Running in TEST mode with mock CAS server"
    echo ""
    
    # Start mock CAS server
    echo "Starting mock SCONE CAS server on port 8081..."
    cd "$PROJECT_DIR"
    python3 tests/mock_cas_server_https.py 8081 > /tmp/stdx_cas.log 2>&1 &
    CAS_PID=$!
    echo "Mock CAS server started (PID: $CAS_PID)"
    
    # Wait for server to start
    sleep 2
    
    # Test CAS connectivity
    if ! curl -k --cacert "$PROJECT_DIR/tests/cas_server.crt" \
         -X POST https://127.0.0.1:8081/kdk \
         -H "Content-Type: application/json" \
         -d '{"type":"kdk_request","process_group":"test","session_id":"test"}' \
         -s -o /dev/null -w "%{http_code}" 2>/dev/null | grep -q 200; then
        echo -e "${RED}[ERROR]${NC} Mock CAS server not responding"
        kill $CAS_PID 2>/dev/null || true
        exit 1
    fi
    
    echo -e "${GREEN}[OK]${NC} Mock CAS server is responsive"
    echo ""
    
    # Set test environment
    export SCONE_CAS_ADDR="127.0.0.1:8081"
    export SCONE_SESSION_ID="test-session-$(date +%s)"
    export CURL_CA_BUNDLE="$PROJECT_DIR/tests/cas_server.crt"
    
    BUILD_MODE="production"  # Still use production mode, just with mock CAS
    SGX_MODE="SIM"
    
    # Cleanup function
    cleanup() {
        echo ""
        echo "Stopping mock CAS server..."
        kill $CAS_PID 2>/dev/null || true
    }
    trap cleanup EXIT
    
else
    echo -e "${RED}[ERROR]${NC} Invalid mode: $MODE"
    echo "Usage: $0 [test|production]"
    echo ""
    echo "  test       - Run with mock CAS server (default)"
    echo "  production - Run with real SCONE CAS"
    exit 1
fi

# Build the application
echo "Building StdX Shield for $BUILD_MODE mode..."
cd "$PROJECT_DIR"

make clean > /dev/null 2>&1

if [ "$BUILD_MODE" = "production" ]; then
    make SGX_MODE=$SGX_MODE \
         SGX_DEBUG=0 \
         STDX_DEBUG=0 \
         STDX_PRODUCTION_MODE=1 \
         HAVE_LIBCURL=1
else
    make SGX_MODE=$SGX_MODE \
         SGX_DEBUG=0 \
         STDX_DEBUG=1 \
         STDX_PRODUCTION_MODE=0 \
         HAVE_LIBCURL=1
fi

if [ $? -ne 0 ]; then
    echo -e "${RED}[ERROR]${NC} Build failed"
    exit 1
fi

echo -e "${GREEN}[OK]${NC} Build successful"
echo ""

# Setup SGX environment
source /opt/intel/sgxsdk/environment 2>/dev/null || true
export LD_LIBRARY_PATH=/opt/intel/sgxsdk/lib64:$LD_LIBRARY_PATH

# Display configuration
echo "=================================================================="
echo "                    Configuration                               "
echo "=================================================================="
echo "  Mode:             $MODE"
echo "  SGX Mode:         $SGX_MODE"
echo "  CAS Address:      $SCONE_CAS_ADDR"
echo "  Session ID:       $SCONE_SESSION_ID"
echo "  CA Bundle:        $CURL_CA_BUNDLE"
if [ -n "$SCONE_CAS_CLIENT_CERT" ]; then
    echo "  Client Cert:      $SCONE_CAS_CLIENT_CERT"
fi
echo "=================================================================="
echo ""

# Run the application
echo -e "${GREEN}[STARTING]${NC} Running StdX Shield application..."
echo ""

./app

echo ""
echo -e "${GREEN}[COMPLETE]${NC} Application finished"
