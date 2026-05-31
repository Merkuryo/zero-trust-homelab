#!/usr/bin/env bash
# Generate mTLS certificates for all services using step-ca
# Requires: step CLI (brew install step / apt-get install step-cli)
set -euo pipefail

STEP_CA_URL="${STEP_CA_URL:-https://localhost:9000}"
CA_FINGERPRINT="${CA_FINGERPRINT:-}"  # Set after step-ca starts
CERTS_DIR="${CERTS_DIR:-./certs}"
SERVICES=("service-a" "service-b" "nginx-proxy")
CERT_DURATION="${CERT_DURATION:-2160h}"  # 90 days

log() { echo "[$(date -u '+%H:%M:%S')] [CERTS] $*"; }

mkdir -p "$CERTS_DIR"

# Bootstrap step CA connection
log "Bootstrapping step CA connection..."
if [[ -z "$CA_FINGERPRINT" ]]; then
    log "Getting CA fingerprint..."
    CA_FINGERPRINT=$(step certificate fingerprint \
        <(curl -sk "${STEP_CA_URL}/1.0/root") 2>/dev/null || echo "")
fi

if [[ -n "$CA_FINGERPRINT" ]]; then
    step ca bootstrap \
        --ca-url "$STEP_CA_URL" \
        --fingerprint "$CA_FINGERPRINT" \
        --install \
        2>/dev/null || log "CA already bootstrapped"
fi

# Generate CA certificate bundle
log "Fetching CA root certificate..."
curl -sk "${STEP_CA_URL}/1.0/root" | \
    python3 -c "import sys,json; print(json.load(sys.stdin)['ca'])" \
    > "${CERTS_DIR}/ca.crt" 2>/dev/null || \
    log "Warning: Could not fetch CA cert (step-ca may not be running)"

# Generate certificates for each service
for service in "${SERVICES[@]}"; do
    log "Generating certificate for ${service}..."

    if [[ -f "${CERTS_DIR}/${service}.crt" ]] && \
       openssl x509 -checkend 86400 -noout -in "${CERTS_DIR}/${service}.crt" &>/dev/null; then
        log "Certificate for ${service} is still valid, skipping"
        continue
    fi

    if command -v step &>/dev/null && [[ -n "$CA_FINGERPRINT" ]]; then
        step ca certificate "${service}" \
            "${CERTS_DIR}/${service}.crt" \
            "${CERTS_DIR}/${service}.key" \
            --ca-url "$STEP_CA_URL" \
            --not-after "$CERT_DURATION" \
            --san "${service}" \
            --san "${service}.homelab.local" \
            --san "localhost" \
            --provisioner "admin" \
            --no-password \
            --insecure
    else
        log "Generating self-signed certificate for ${service} (step-ca not available)..."
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${CERTS_DIR}/${service}.key" \
            -out "${CERTS_DIR}/${service}.crt" \
            -days 90 \
            -subj "/CN=${service}/O=Homelab/C=US" \
            -addext "subjectAltName=DNS:${service},DNS:${service}.homelab.local,DNS:localhost" \
            2>/dev/null
    fi

    chmod 600 "${CERTS_DIR}/${service}.key"
    chmod 644 "${CERTS_DIR}/${service}.crt"
    log "Certificate generated: ${CERTS_DIR}/${service}.crt"
done

# Generate CA cert using openssl if step-ca not available
if [[ ! -f "${CERTS_DIR}/ca.crt" ]]; then
    log "Generating self-signed CA for demo..."
    openssl req -x509 -newkey rsa:4096 -nodes \
        -keyout "${CERTS_DIR}/ca.key" \
        -out "${CERTS_DIR}/ca.crt" \
        -days 3650 \
        -subj "/CN=Homelab CA/O=Homelab/C=US" \
        2>/dev/null
    chmod 600 "${CERTS_DIR}/ca.key"
    chmod 644 "${CERTS_DIR}/ca.crt"
fi

log "Certificate generation complete. Files in: ${CERTS_DIR}/"
ls -la "${CERTS_DIR}/"
