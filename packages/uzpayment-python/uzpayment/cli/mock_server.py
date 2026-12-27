import http.server
import socketserver
from typing import Dict

_SENSITIVE_HEADERS = {"authorization", "cookie", "x-signature", "x-uzum-signature", "signature"}


def _redact_headers(headers) -> Dict[str, str]:
    sanitized: Dict[str, str] = {}
    for k, v in dict(headers).items():
        if k.lower() in _SENSITIVE_HEADERS:
            sanitized[k] = "<REDACTED>"
        else:
            sanitized[k] = v
    return sanitized


def run_mock_payment_server(port=8080, service_id="12345", secret_key="test_secret"):
    class MockHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                content_length = max(0, int(self.headers.get("Content-Length", 0)))
            except ValueError:
                content_length = 0
            body = self.rfile.read(content_length).decode("utf-8", errors="replace")

            print(f"\n[MOCK SERVER] Incoming {self.path}:")
            print(f"Headers: {_redact_headers(self.headers)}")
            print(f"Body: {body}")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "MOCK_OK", "received": true}')

    print(f"UzPayment Mock Server running on http://localhost:{port}")
    with socketserver.TCPServer(("", port), MockHandler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped mock server.")
