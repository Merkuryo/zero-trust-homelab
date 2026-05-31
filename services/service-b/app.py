#!/usr/bin/env python3
"""
Service B - Example zero-trust service that enforces mTLS at the application layer.
Validates caller identity from headers injected by the nginx mTLS proxy.
"""

import os
import json
import time
import logging
from http.server import HTTPServer, BaseHTTPRequestHandler

SERVICE_NAME = os.environ.get("SERVICE_NAME", "service-b")
SERVICE_PORT = int(os.environ.get("SERVICE_PORT", "8002"))
CA_CERT_PATH = os.environ.get("CA_CERT_PATH", "/certs/ca.crt")
SERVER_CERT_PATH = os.environ.get("SERVER_CERT_PATH", f"/certs/{SERVICE_NAME}.crt")
SERVER_KEY_PATH = os.environ.get("SERVER_KEY_PATH", f"/certs/{SERVICE_NAME}.key")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(SERVICE_NAME)

ALLOWED_CLIENT_CNS = os.environ.get("ALLOWED_CLIENT_CNS", "service-a,nginx-proxy").split(",")

request_log: list[dict] = []


class ServiceHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Use custom structured logging

    def send_json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Service-Name", SERVICE_NAME)
        self.end_headers()
        self.wfile.write(body)

    def verify_caller(self) -> tuple[bool, str]:
        """Verify the caller's identity from headers injected by the mTLS proxy."""
        client_dn = self.headers.get("X-Client-Cert-DN", "")
        client_verified = self.headers.get("X-Client-Cert-Verified", "NONE")

        if client_verified != "SUCCESS":
            return False, f"Certificate not verified: {client_verified}"

        # Extract CN from DN (e.g. "CN=service-a,O=Homelab,C=US")
        cn = ""
        for part in client_dn.split(","):
            if part.strip().startswith("CN="):
                cn = part.strip()[3:]
                break

        if ALLOWED_CLIENT_CNS and cn not in ALLOWED_CLIENT_CNS:
            return False, f"CN '{cn}' not in allowed list: {ALLOWED_CLIENT_CNS}"

        return True, cn

    def do_GET(self):
        client_dn = self.headers.get("X-Client-Cert-DN", "anonymous")
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        log_entry = {
            "timestamp": timestamp,
            "method": "GET",
            "path": self.path,
            "client_dn": client_dn,
            "remote_addr": self.client_address[0],
        }
        request_log.append(log_entry)
        logger.info(f"GET {self.path} from {client_dn}")

        if self.path == "/health":
            self.send_json(200, {"status": "healthy", "service": SERVICE_NAME})
            return

        authorized, identity = self.verify_caller()

        if self.path == "/":
            if not authorized:
                logger.warning(f"Unauthorized access attempt: {identity}")
                self.send_json(403, {
                    "error": "Forbidden",
                    "reason": identity,
                    "service": SERVICE_NAME,
                })
                return

            self.send_json(200, {
                "service": SERVICE_NAME,
                "message": "Zero-trust service - identity verified",
                "caller_identity": identity,
                "caller_dn": client_dn,
            })

        elif self.path == "/data":
            if not authorized:
                self.send_json(403, {"error": "Forbidden", "reason": identity})
                return

            self.send_json(200, {
                "service": SERVICE_NAME,
                "caller": identity,
                "data": {
                    "records": [
                        {"id": "001", "value": "sensitive-data-1"},
                        {"id": "002", "value": "sensitive-data-2"},
                    ],
                    "accessed_at": timestamp,
                },
            })

        elif self.path == "/audit-log":
            self.send_json(200, {
                "service": SERVICE_NAME,
                "log_entries": request_log[-50:],
                "total": len(request_log),
            })

        else:
            self.send_json(404, {"error": "Not found", "path": self.path})


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", SERVICE_PORT), ServiceHandler)
    logger.info(f"{SERVICE_NAME} listening on port {SERVICE_PORT}")
    logger.info(f"Allowed client CNs: {ALLOWED_CLIENT_CNS}")
    logger.info(f"Server cert: {SERVER_CERT_PATH}")
    server.serve_forever()
