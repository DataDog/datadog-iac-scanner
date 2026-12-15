# The network_profile omits network_policy, which azurerm 4 plans unknown.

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
  network_profile {
    network_plugin = "azure"
  }
}

resource "azurerm_container_registry" "r" {
  name                = "confacr"
  location            = "westeurope"
  resource_group_name = "conf"
  sku                 = "Basic"
}
