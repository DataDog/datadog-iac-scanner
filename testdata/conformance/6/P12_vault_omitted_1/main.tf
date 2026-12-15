# Omitted attributes that facts.json covers: the policy of the default ACME
# directory, which the provider reads from the mount, so vault 5 plans it
# unknown.

resource "vault_pki_secret_backend_config_acme" "a" {
  backend = "pki"
  enabled = true
}
