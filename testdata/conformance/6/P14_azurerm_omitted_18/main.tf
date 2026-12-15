resource "azurerm_key_vault_key" "k" {
  name         = "conf"
  key_vault_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.KeyVault/vaults/conf-kv"
  key_type     = "RSA"
  key_size     = 2048
  key_opts     = ["sign", "verify"]
}

resource "azurerm_key_vault_secret" "s" {
  name         = "conf"
  key_vault_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.KeyVault/vaults/conf-kv"
  value        = "conformance"
}
