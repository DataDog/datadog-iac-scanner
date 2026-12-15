# The network_rules block and the network rules resource omit bypass, and the
# block ip_rules too, which azurerm 4 plans unknown.

resource "azurerm_storage_account" "sa" {
  name                     = "confsa"
  location                 = "westeurope"
  resource_group_name      = "conf"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  network_rules {
    default_action = "Deny"
  }
}

resource "azurerm_storage_account_network_rules" "r" {
  storage_account_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Storage/storageAccounts/confsa"
  default_action     = "Deny"
}

resource "azurerm_storage_container" "c" {
  name               = "conf"
  storage_account_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Storage/storageAccounts/confsa"
}
