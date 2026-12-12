"""Synthetic local HTTP service, no real credentials or user data."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = {'/health': 200, '/training-event': 401}.get(self.path, 404)
        body = json.dumps({'status': status, 'synthetic': True}).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(json.dumps({'utc':datetime.now(timezone.utc).isoformat(), 'src':self.client_address[0], 'path':self.path, 'status':status}), flush=True)
    def log_message(self, *args):
        pass

if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
