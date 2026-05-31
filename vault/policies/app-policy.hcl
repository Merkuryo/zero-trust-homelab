# Application policy for generic services
# Allows reading own secrets and issuing certificates

# Issue certificates from PKI for this service
path "pki_int/issue/{{identity.entity.aliases.auth_approle.metadata.service_name}}" {
  capabilities = ["create", "update"]
}

# Read CA certificate
path "pki_int/cert/ca" {
  capabilities = ["read"]
}
path "pki/cert/ca" {
  capabilities = ["read"]
}

# Read own service secrets
path "secret/data/{{identity.entity.aliases.auth_approle.metadata.service_name}}/*" {
  capabilities = ["read", "list"]
}

# Read shared secrets
path "secret/data/shared/*" {
  capabilities = ["read"]
}

# Allow renewing own token
path "auth/token/renew-self" {
  capabilities = ["update"]
}

# Allow looking up own token
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
