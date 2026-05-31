#!/usr/bin/env python3
"""
Service A - Example zero-trust service with mTLS client capabilities
Presents its own certificate when calling Service B
"""

import os
import ssl
import json
import time
import logging
import subprocess
import urllib.request
import urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler

SERVICE_NAME = os.environ.get("SERVICE_NAME", "service-a")
SERVICE_PORT = int(os.environ.get("SERVICE_PORT", "8001"))
SERVICE_B_URL = os.environ.get("SERVICE_B_URL", "https://service-b:8002")
CA_CERT_PATH = os.environ.get("CA_CERT_PATH", "/certs/ca.crt")
CLIENT_CERT_PATH = os.environ.get("CLIENT_CERT_PATH", f"/certs/{SERVICE_NAME}.crt")
CLIENT_KEY_PATH = os.environ.get("CLIENT_KEY_PATH", f"/certs/{SERVICE_NAME}.key")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(SERVICE_NAME)


def create_mtls_context() -> ssl.SSLContext:
    """Create an SSL context with mTLS client certificate."""
    ctx = ssl.create_default_context()
    try:
        if os.path.exists(CA_CERT_PATH):
            ctx.load_verify_locations(CA_CERT_PATH)
        if os.path.exists(CLIENT_CERT_PATH) and os.path.exists(CLIENT_KEY_PATH):
            ctx.load_cert_chain(CLIENT_CERT_PATH, CLIENT_KEY_PATH)
        logger.info("mTLS context created successfully")
    except Exception as e:
        logger.warning(f"Could not load mTLS certs: {e}. Using insecure mode.")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def call_service_b(path: str = "/") -> dict:
    """Call Service B using mTLS."""
    ctx = create_mtls_context()
    url = f"{SERVICE_B_URL}{path}"

    try:
        start = time.monotonic()
        req = urllib.request.Request(url, headers={"X-Source-Service": SERVICE_NAME})
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            duration_ms = (time.monotonic() - start) * 1000
            data = json.loads(resp.read())
            logger.info(f"Called service-b{path} via mTLS: {resp.status} in {duration_ms:.1f}ms")
            return {"success": True, "status": resp.status, "data": data, "duration_ms": duration_ms}
    except urllib.error.URLError as e:
        logger.warning(f"Failed to call service-b: {e.reason}")
        return {"success": False, "error": str(e.reason)}
    except Exception as e:
        logger.warning(f"Unexpected error calling service-b: {e}")
        return {"success": False, "error": str(e)}


class ServiceHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        client_dn = self.headers.get("X-Client-Cert-DN", "anonymous")
        logger.info(f"{self.command} {self.path} from {self.client_address[0]} (DN: {client_dn})")

    def send_json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Service-Name", SERVICE_NAME)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        client_dn = self.headers.get("X-Client-Cert-DN", "")
        client_verified = self.headers.get("X-Client-Cert-Verified", "NONE")

        if self.path == "/health":
            self.send_json(200, {
                "status": "healthy",
                "service": SERVICE_NAME,
                "mtls_certs_loaded": os.path.exists(CLIENT_CERT_PATH),
            })

        elif self.path == "/":
            self.send_json(200, {
                "service": SERVICE_NAME,
                "message": "Zero-trust service with mTLS",
                "client_identity": {
                    "dn": client_dn,
                    "verified": client_verified == "SUCCESS",
                },
                "endpoints": ["/health", "/", "/call-service-b", "/identity"],
            })

        elif self.path == "/call-service-b":
            result = call_service_b("/")
            self.send_json(200 if result["success"] else 502, {
                "service": SERVICE_NAME,
                "service_b_call": result,
            })

        elif self.path == "/identity":
            cert_info = {}
            if os.path.exists(CLIENT_CERT_PATH):
                try:
                    out = subprocess.check_output(
                        ["openssl", "x509", "-in", CLIENT_CERT_PATH, "-noout",
                         "-subject", "-issuer", "-dates"],
                        stderr=subprocess.DEVNULL,
                        text=True,
                    )
                    cert_info = {"raw": out.strip()}
                except Exception:
                    cert_info = {"error": "Could not read certificate"}

            self.send_json(200, {
                "service": SERVICE_NAME,
                "cert_path": CLIENT_CERT_PATH,
                "cert_exists": os.path.exists(CLIENT_CERT_PATH),
                "cert_info": cert_info,
                "caller_dn": client_dn,
            })

        else:
            self.send_json(404, {"error": "Not found", "path": self.path})


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", SERVICE_PORT), ServiceHandler)
    logger.info(f"{SERVICE_NAME} listening on port {SERVICE_PORT}")
    logger.info(f"CA cert: {CA_CERT_PATH}")
    logger.info(f"Client cert: {CLIENT_CERT_PATH}")
    server.serve_forever()
