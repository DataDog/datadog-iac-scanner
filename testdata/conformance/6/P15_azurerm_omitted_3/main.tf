# The cluster writes no network_profile block, which azurerm 4 plans
# unknown.

resource "azurerm_kubernetes_cluster" "k" {
  name                = "conf"
  location            = "westeurope"
  resource_group_name = "conf"
  dns_prefix          = "conf"
  default_node_pool {
    name       = "default"
    vm_size    = "Standard_D2s_v3"
    node_count = 1
  }
  identity {
    type = "SystemAssigned"
  }
}
