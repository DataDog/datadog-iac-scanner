# azurerm 4 plans unknown the id of the share, and the one of storage_share_id
# and storage_share_url that a file omits.

resource "azurerm_storage_share" "s" {
  name               = "conf"
  storage_account_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Storage/storageAccounts/confsa"
  quota              = 50
}

resource "azurerm_storage_share_file" "by_id" {
  name             = "a.txt"
  storage_share_id = "https://confsa.file.core.windows.net/conf"
}

resource "azurerm_storage_share_file" "by_url" {
  name              = "b.txt"
  storage_share_url = "https://confsa.file.core.windows.net/conf"
}
