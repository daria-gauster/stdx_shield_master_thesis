#!/usr/bin/env python3
"""
Mock SCONE CAS Server with HTTPS Support

Simulates SCONE CAS /kdk endpoint with SSL/TLS for testing
"""

import json
import base64
import os
import ssl
from http.server import HTTPServer, BaseHTTPRequestHandler

# Test KDK (32 bytes) - consistent across requests
TEST_KDK = bytes.fromhex('7f20f1db4cd90a78890042859462915d47c3380c41d16b9ea8afa19d9ab83e65')

class CASHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        """Handle POST /kdk request"""
        if self.path != '/kdk':
            self.send_error(404, "Not Found")
            return
        
        # Read request body
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)
        
        try:
            request = json.loads(body)
            print(f"[MOCK_CAS_HTTPS] Received request: {request}")
            
            # Validate request
            if request.get('type') != 'kdk_request':
                self.send_error(400, "Invalid request type")
                return
            
            process_group = request.get('process_group', 'unknown')
            session_id = request.get('session_id', 'unknown')
            
            print(f"[MOCK_CAS_HTTPS] Process Group: {process_group}")
            print(f"[MOCK_CAS_HTTPS] Session ID: {session_id}")
            
            # Generate response with base64-encoded KDK
            kdk_b64 = base64.b64encode(TEST_KDK).decode('ascii')
            response = {
                "type": "kdk_response",
                "kdk": kdk_b64,
                "status": "success",
                "process_group": process_group,
                "session_id": session_id
            }
            
            print(f"[MOCK_CAS_HTTPS] Sending KDK ({len(TEST_KDK)} bytes, {len(kdk_b64)} chars base64)")
            
            # Send response
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
            
        except Exception as e:
            print(f"[MOCK_CAS_HTTPS] Error: {e}")
            self.send_error(500, str(e))
    
    def log_message(self, format, *args):
        """Custom logging"""
        print(f"[MOCK_CAS_HTTPS] {format % args}")

def run_server(port=8081):
    """Run mock CAS server with HTTPS"""
    server_address = ('', port)
    httpd = HTTPServer(server_address, CASHandler)
    
    # Setup SSL
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert_file = os.path.join(os.path.dirname(__file__), 'cas_server.crt')
    key_file = os.path.join(os.path.dirname(__file__), 'cas_server.key')
    
    try:
        context.load_cert_chain(cert_file, key_file)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        
        print(f"[MOCK_CAS_HTTPS] Starting mock CAS server on https://localhost:{port}")
        print(f"[MOCK_CAS_HTTPS] Certificate: {cert_file}")
        print(f"[MOCK_CAS_HTTPS] Test KDK: {TEST_KDK.hex()}")
        print(f"[MOCK_CAS_HTTPS] Test KDK (base64): {base64.b64encode(TEST_KDK).decode('ascii')}")
        print(f"[MOCK_CAS_HTTPS] Ready to serve /kdk requests")
        
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[MOCK_CAS_HTTPS] Shutting down...")
            httpd.shutdown()
    except Exception as e:
        print(f"[MOCK_CAS_HTTPS] Failed to start HTTPS server: {e}")
        print(f"[MOCK_CAS_HTTPS] Make sure cas_server.crt and cas_server.key exist")
        return 1
    
    return 0

if __name__ == '__main__':
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    sys.exit(run_server(port))
