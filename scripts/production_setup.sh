#!/bin/bash

################################################################################
# Production Setup Script for SCONE CAS Integration
################################################################################
#
# This script configures the environment for production deployment of the
# SGX-based protected pipe encryption system with SCONE CAS integration.
#
# Usage:
#   ./scripts/production_setup.sh [OPTIONS]
#
# Options:
#   --cas-address <addr:port>   Set SCONE CAS address (required)
#   --session-id <id>           Set SCONE session ID (required)
#   --process-group <group>     Set process group (default: production)
#   --ca-cert <path>            Set CA certificate path (optional)
#   --cache-ttl <seconds>       Set KDK cache TTL (default: 3600)
#   --help                      Show this help message
#
# Example:
#   ./scripts/production_setup.sh \
#       --cas-address cas.example.com:8081 \
#       --session-id my-session-123 \
#       --process-group production \
#       --ca-cert /etc/ssl/scone/ca-cert.pem
#
################################################################################

set -e

# Default values
PROCESS_GROUP="production"
CACHE_TTL=3600
CAS_ADDRESS=""
SESSION_ID=""
CA_CERT=""

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Print functions
print_header() {
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}"
}

print_success() {
    echo -e "${GREEN}[OK]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_info() {
    echo -e "${BLUE}ℹ${NC} $1"
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --cas-address)
            CAS_ADDRESS="$2"
            shift 2
            ;;
        --session-id)
            SESSION_ID="$2"
            shift 2
            ;;
        --process-group)
            PROCESS_GROUP="$2"
            shift 2
            ;;
        --ca-cert)
            CA_CERT="$2"
            shift 2
            ;;
        --cache-ttl)
            CACHE_TTL="$2"
            shift 2
            ;;
        --help)
            grep '^#' "$0" | grep -v '#!/bin/bash' | sed 's/^# //'
            exit 0
            ;;
        *)
            print_error "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

# Validate required arguments
if [ -z "$CAS_ADDRESS" ]; then
    print_error "CAS address is required"
    echo "Usage: $0 --cas-address <addr:port> --session-id <id> [OPTIONS]"
    exit 1
fi

if [ -z "$SESSION_ID" ]; then
    print_error "Session ID is required"
    echo "Usage: $0 --cas-address <addr:port> --session-id <id> [OPTIONS]"
    exit 1
fi

print_header "SCONE CAS Production Configuration"

# Display configuration
print_info "Configuration:"
echo "  CAS Address:     $CAS_ADDRESS"
echo "  Session ID:      $SESSION_ID"
echo "  Process Group:   $PROCESS_GROUP"
echo "  Cache TTL:       $CACHE_TTL seconds"
if [ -n "$CA_CERT" ]; then
    echo "  CA Certificate:  $CA_CERT"
else
    echo "  CA Certificate:  System default"
fi
echo ""

# Check if CA certificate exists
if [ -n "$CA_CERT" ] && [ ! -f "$CA_CERT" ]; then
    print_error "CA certificate not found: $CA_CERT"
    exit 1
fi

# Create environment file
ENV_FILE="/etc/scone/production.env"
ENV_FILE_LOCAL="./production.env"

print_info "Creating environment configuration..."

cat > "$ENV_FILE_LOCAL" << EOF
# SCONE CAS Production Configuration
# Generated on $(date)

# SCONE CAS endpoint (required)
export SCONE_CAS_ADDR="$CAS_ADDRESS"

# SCONE session identifier (required)
export SCONE_SESSION_ID="$SESSION_ID"

# Application process group (required)
export SCONE_PROCESS_GROUP="$PROCESS_GROUP"

# KDK cache TTL in seconds (optional, default: 3600)
export KDK_CACHE_TTL_SECONDS=$CACHE_TTL

EOF

# Add CA certificate if specified
if [ -n "$CA_CERT" ]; then
    echo "# SCONE CAS CA certificate path" >> "$ENV_FILE_LOCAL"
    echo "export SCONE_CAS_CA_CERT=\"$CA_CERT\"" >> "$ENV_FILE_LOCAL"
    echo "" >> "$ENV_FILE_LOCAL"
fi

# Add libcurl CA bundle (same as SCONE_CAS_CA_CERT)
if [ -n "$CA_CERT" ]; then
    echo "# libcurl CA bundle (same as SCONE_CAS_CA_CERT)" >> "$ENV_FILE_LOCAL"
    echo "export CURL_CA_BUNDLE=\"$CA_CERT\"" >> "$ENV_FILE_LOCAL"
    echo "" >> "$ENV_FILE_LOCAL"
fi

print_success "Environment file created: $ENV_FILE_LOCAL"

# Check if we can write to /etc/scone
if [ -w "/etc" ] && mkdir -p /etc/scone 2>/dev/null; then
    cp "$ENV_FILE_LOCAL" "$ENV_FILE"
    print_success "Environment file installed: $ENV_FILE"
else
    print_warning "Cannot write to /etc/scone (no permissions)"
    print_info "You can manually copy: sudo cp $ENV_FILE_LOCAL $ENV_FILE"
fi

# Test CAS connectivity
print_header "Testing CAS Connectivity"

print_info "Testing HTTPS connection to $CAS_ADDRESS..."

if command -v curl &> /dev/null; then
    CURL_OPTS="-s -o /dev/null -w %{http_code} -X POST"
    CURL_OPTS="$CURL_OPTS -H 'Content-Type: application/json'"
    CURL_OPTS="$CURL_OPTS -d '{\"type\":\"kdk_request\",\"process_group\":\"$PROCESS_GROUP\",\"session_id\":\"$SESSION_ID\"}'"
    
    if [ -n "$CA_CERT" ]; then
        CURL_OPTS="$CURL_OPTS --cacert $CA_CERT"
    fi
    
    HTTP_CODE=$(eval "curl $CURL_OPTS https://$CAS_ADDRESS/kdk 2>/dev/null || echo 000")
    
    if [ "$HTTP_CODE" == "200" ]; then
        print_success "CAS is reachable (HTTP $HTTP_CODE)"
    elif [ "$HTTP_CODE" == "000" ]; then
        print_error "Cannot connect to CAS (connection failed)"
    else
        print_warning "CAS returned HTTP $HTTP_CODE (check credentials)"
    fi
else
    print_warning "curl not found - skipping connectivity test"
fi

# Summary
print_header "Setup Complete"

echo ""
print_success "Production environment configured successfully!"
echo ""
print_info "Next steps:"
echo ""
echo "1. Source the environment file:"
echo "   $ source $ENV_FILE_LOCAL"
echo ""
echo "2. Build in release mode:"
echo "   $ make clean"
echo "   $ make SGX_DEBUG=0 SGX_PRERELEASE=0"
echo ""
echo "3. Test the application:"
echo "   $ ./app"
echo ""
echo "4. Monitor CAS requests:"
echo "   $ journalctl -f | grep CAS_CLIENT"
echo ""

if [ -n "$CA_CERT" ]; then
    print_warning "Make sure CA certificate is accessible: $CA_CERT"
    echo ""
fi

print_info "For troubleshooting, check logs with:"
echo "   $ ./app 2>&1 | grep -E '(CAS_CLIENT|SCONE)'"
echo ""
