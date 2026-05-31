#!/usr/bin/env bash
set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://localhost:8200}"
VAULT_TOKEN="${VAULT_TOKEN:-root-dev-token}"

export VAULT_ADDR VAULT_TOKEN

log() { echo "[$(date -u '+%H:%M:%S')] [VAULT] $*"; }

# Wait for Vault to be ready
log "Waiting for Vault to be ready..."
for i in $(seq 1 30); do
    if vault status &>/dev/null 2>&1; then
        log "Vault is ready"
        break
    fi
    if [[ $i -eq 30 ]]; then
        log "ERROR: Vault not ready after 5 minutes"
        exit 1
    fi
    sleep 2
done

# ─── PKI Secrets Engine ──────────────────────────────────────────────────────
log "Enabling PKI secrets engine..."
vault secrets enable pki 2>/dev/null || log "PKI already enabled"
vault secrets tune -max-lease-ttl=87600h pki

log "Generating root CA..."
vault write -format=json pki/root/generate/internal \
    common_name="Homelab Root CA" \
    ttl=87600h \
    key_type=rsa \
    key_bits=4096 \
    | jq -r '.data.certificate' > /tmp/root-ca.crt

vault write pki/config/urls \
    issuing_certificates="${VAULT_ADDR}/v1/pki/ca" \
    crl_distribution_points="${VAULT_ADDR}/v1/pki/crl"

# ─── Intermediate CA ──────────────────────────────────────────────────────────
log "Enabling PKI intermediate..."
vault secrets enable -path=pki_int pki 2>/dev/null || log "PKI_INT already enabled"
vault secrets tune -max-lease-ttl=43800h pki_int

log "Generating intermediate CSR..."
vault write -format=json pki_int/intermediate/generate/internal \
    common_name="Homelab Intermediate CA" \
    | jq -r '.data.csr' > /tmp/int-ca.csr

log "Signing intermediate with root CA..."
vault write -format=json pki/root/sign-intermediate \
    csr=@/tmp/int-ca.csr \
    format=pem_bundle \
    ttl=43800h \
    | jq -r '.data.certificate' > /tmp/int-ca.pem

vault write pki_int/intermediate/set-signed certificate=@/tmp/int-ca.pem

vault write pki_int/config/urls \
    issuing_certificates="${VAULT_ADDR}/v1/pki_int/ca" \
    crl_distribution_points="${VAULT_ADDR}/v1/pki_int/crl"

# ─── Certificate Roles ────────────────────────────────────────────────────────
log "Creating certificate roles..."

for service in service-a service-b nginx-proxy; do
    vault write pki_int/roles/${service} \
        allowed_domains="${service},${service}.homelab.local,localhost" \
        allow_subdomains=true \
        allow_localhost=true \
        max_ttl=720h \
        key_type=rsa \
        key_bits=2048 \
        require_cn=true
    log "Created role for ${service}"
done

# ─── AppRole Auth ─────────────────────────────────────────────────────────────
log "Enabling AppRole auth..."
vault auth enable approle 2>/dev/null || log "AppRole already enabled"

for service in service-a service-b; do
    log "Creating AppRole for ${service}..."

    # Apply policy
    vault policy write ${service} /vault/policies/${service}-policy.hcl 2>/dev/null || \
        vault policy write ${service} - <<EOF
path "pki_int/issue/${service}" {
  capabilities = ["create", "update"]
}
path "pki_int/cert/ca" {
  capabilities = ["read"]
}
path "secret/data/${service}/*" {
  capabilities = ["read"]
}
path "secret/data/shared/*" {
  capabilities = ["read"]
}
EOF

    # Create AppRole
    vault write auth/approle/role/${service} \
        secret_id_ttl=24h \
        token_num_uses=0 \
        token_ttl=1h \
        token_max_ttl=4h \
        policies="${service}"

    # Get role ID and secret ID
    ROLE_ID=$(vault read -field=role_id auth/approle/role/${service}/role-id)
    SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/${service}/secret-id)

    log "${service} AppRole credentials:"
    log "  ROLE_ID:   ${ROLE_ID}"
    log "  SECRET_ID: ${SECRET_ID}"
done

# ─── KV Secrets Engine ────────────────────────────────────────────────────────
log "Enabling KV v2 secrets engine..."
vault secrets enable -version=2 secret 2>/dev/null || log "KV already enabled"

log "Writing example secrets..."
vault kv put secret/service-a/config \
    db_password="$(openssl rand -base64 32)" \
    api_key="$(openssl rand -hex 32)"

vault kv put secret/service-b/config \
    db_password="$(openssl rand -base64 32)" \
    service_token="$(openssl rand -hex 32)"

vault kv put secret/shared/config \
    jwt_secret="$(openssl rand -base64 64)"

log "Vault initialization complete!"
log "Root CA saved to /tmp/root-ca.crt"
log "Vault UI: ${VAULT_ADDR}/ui (token: ${VAULT_TOKEN})"
