# The storage account writes no network_rules block, which azurerm 4 plans
# unknown.

resource "azurerm_storage_account" "sa" {
  name                     = "confsa"
  location                 = "westeurope"
  resource_group_name      = "conf"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}
