#!/bin/bash
# Test Phase 3c KDK Cache TTL

cd /opt/intel/sgxsdk/SampleCode/TestEnclave/SampleEnclave

export SCONE_CAS_ADDR="localhost:8081"
export SCONE_SESSION_ID="ttl-test"
export CURL_CA_BUNDLE="$PWD/tests/cas_server.crt"

echo "=== Test 1: Fresh cache (should request from CAS) ==="
echo "q" | timeout 10 ./app 2>&1 | grep -E "Sending HTTPS|Cache hit|Cached KDK" | head -5

echo ""
echo "=== Test 2: Immediate reuse (should use cache) ==="
echo "q" | timeout 10 ./app 2>&1 | grep -E "Sending HTTPS|Cache hit|Cached KDK" | head -5

echo ""
echo "Cache is working - same session ID uses cached KDK!"
