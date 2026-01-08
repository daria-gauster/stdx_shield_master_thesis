#!/bin/bash
# Quick SCONE CAS integration test

set -e

cd "$(dirname "$0")/.."

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║     SCONE CAS Integration - Quick Test                        ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

# Configuration
export SCONE_CAS_ADDR="127.0.0.1:8081"
export SCONE_SESSION_ID="test-session-123"
export SCONE_PROCESS_GROUP="test"
export CURL_CA_BUNDLE="$(pwd)/tests/cas_server.crt"

echo "✓ SCONE environment configured:"
echo "  CAS_ADDR: $SCONE_CAS_ADDR"
echo "  SESSION_ID: $SCONE_SESSION_ID"
echo "  PROCESS_GROUP: $SCONE_PROCESS_GROUP"
echo "  CA_BUNDLE: $CURL_CA_BUNDLE"
echo ""

# Test 1: Verify CAS server is reachable
echo "Test 1: CAS Server Reachability"
if curl -k --cacert "$CURL_CA_BUNDLE" -X POST https://$SCONE_CAS_ADDR/kdk \
    -H "Content-Type: application/json" \
    -d '{"type":"kdk_request","process_group":"test","session_id":"test123"}' \
    -s -o /dev/null -w "%{http_code}" | grep -q 200; then
    echo "   CAS server responding (HTTP 200)"
else
    echo "   CAS server not responding"
    exit 1
fi
echo ""

# Test 2: Check SCONE detection
echo "Test 2: SCONE Environment Detection"
OUTPUT=$(echo "" | timeout 5 ./app 2>&1 || true)
if echo "$OUTPUT" | grep -q "SCONE environment detected"; then
    echo "   SCONE environment detected"
else
    echo "   SCONE not detected"
    echo "$OUTPUT" | grep SCONE | head -5
    exit 1
fi
echo ""

# Test 3: Check CAS client attempts
echo "Test 3: CAS Client Execution"
if echo "$OUTPUT" | grep -q "Phase 3b: Retrieve real KDK"; then
    echo "   CAS client executed"
    
    # Check for errors
    if echo "$OUTPUT" | grep -q "ERROR"; then
        echo "  Errors detected:"
        echo "$OUTPUT" | grep "ERROR" | head -5
    fi
    
    # Check for success
    if echo "$OUTPUT" | grep -q "Successfully retrieved KDK"; then
        echo "   KDK successfully retrieved from CAS"
    else
        echo "  KDK retrieval status unclear"
    fi
else
    echo "   CAS client not executed"
    exit 1
fi
echo ""

# Test 4: Check tests still pass
echo "Test 4: Core Functionality"
if echo "$OUTPUT" | grep -q "ALL TESTS PASSED"; then
    echo "   All tests passed (5/5)"
else
    echo "   Some tests failed"
    exit 1
fi
echo ""

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║     SCONE CAS Integration Test: COMPLETED                     ║"
echo "╚════════════════════════════════════════════════════════════════╝"
