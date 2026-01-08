#!/usr/bin/env python3
"""Mock SCONE CAS Server - simulates /kdk endpoint for testing"""

import json
import base64
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
import ssl

# Test KDK (32 bytes)
TEST_KDK = os.urandom(32)

class CASHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        """Handle POST /kdk"""
        if self.path != '/kdk':
            self.send_error(404, "Not Found")
            return
        
        # Read request body
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)
        
        try:
            request = json.loads(body)
            print(f"[MOCK_CAS] Received request: {request}")
            
            # Validate request
            if request.get('type') != 'kdk_request':
                self.send_error(400, "Invalid request type")
                return
            
            process_group = request.get('process_group', 'unknown')
            session_id = request.get('session_id', 'unknown')
            
            print(f"[MOCK_CAS] Process Group: {process_group}")
            print(f"[MOCK_CAS] Session ID: {session_id}")
            
            # Generate response with base64-encoded KDK
            kdk_b64 = base64.b64encode(TEST_KDK).decode('ascii')
            response = {
                "type": "kdk_response",
                "kdk": kdk_b64,
                "status": "success",
                "process_group": process_group,
                "session_id": session_id
            }
            
            print(f"[MOCK_CAS] Sending KDK ({len(TEST_KDK)} bytes, {len(kdk_b64)} chars base64)")
            
            # Send response
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(response).encode('utf-8'))
            
        except Exception as e:
            print(f"[MOCK_CAS] Error: {e}")
            self.send_error(500, str(e))
    
    def log_message(self, format, *args):
        """Custom logging"""
        print(f"[MOCK_CAS] {format % args}")

def run_server(port=8081, use_https=False):
    """Run mock CAS server"""
    server_address = ('', port)
    httpd = HTTPServer(server_address, CASHandler)
    
    if use_https:
        # For testing, we'd need SSL cert/key
        # For now, run HTTP only
        print("[MOCK_CAS] HTTPS not yet implemented, using HTTP")
    
    print(f"[MOCK_CAS] Starting mock CAS server on port {port}")
    print(f"[MOCK_CAS] Test KDK: {TEST_KDK.hex()}")
    print(f"[MOCK_CAS] Test KDK (base64): {base64.b64encode(TEST_KDK).decode('ascii')}")
    print(f"[MOCK_CAS] Ready to serve /kdk requests")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[MOCK_CAS] Shutting down...")
        httpd.shutdown()

if __name__ == '__main__':
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    run_server(port)
