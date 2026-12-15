# One enabled_log omits category_group, the other category, which azurerm 4
# plans empty.

resource "azurerm_monitor_diagnostic_setting" "d" {
  name               = "conf"
  target_resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.KeyVault/vaults/conf"
  storage_account_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Storage/storageAccounts/confsa"
  enabled_log {
    category = "AuditEvent"
  }
  enabled_log {
    category_group = "allLogs"
  }
}
