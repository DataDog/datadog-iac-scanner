resource "azurerm_kubernetes_cluster" "cilium" {
  name                = "aks-cilium"
  location            = "westeurope"
  resource_group_name = "rg"
  dns_prefix          = "akscilium"
  default_node_pool {
    name       = "default"
    node_count = 1
    vm_size    = "Standard_D2_v2"
  }
  identity {
    type = "SystemAssigned"
  }
  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_data_plane  = "cilium"
  }
}

resource "azurerm_kubernetes_cluster" "cilium_written" {
  name                = "aks-cilium-written"
  location            = "westeurope"
  resource_group_name = "rg"
  dns_prefix          = "aksciliumwritten"
  default_node_pool {
    name       = "default"
    node_count = 1
    vm_size    = "Standard_D2_v2"
  }
  identity {
    type = "SystemAssigned"
  }
  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_data_plane  = "cilium"
    network_policy      = "cilium"
  }
}

resource "azurerm_kubernetes_cluster" "azure" {
  name                = "aks-azure"
  location            = "westeurope"
  resource_group_name = "rg"
  dns_prefix          = "aksazure"
  default_node_pool {
    name       = "default"
    node_count = 1
    vm_size    = "Standard_D2_v2"
  }
  identity {
    type = "SystemAssigned"
  }
  network_profile {
    network_plugin     = "azure"
    network_data_plane = "azure"
  }
}

resource "azurerm_kubernetes_cluster" "plane_omitted" {
  name                = "aks-plane-omitted"
  location            = "westeurope"
  resource_group_name = "rg"
  dns_prefix          = "aksplaneomitted"
  default_node_pool {
    name       = "default"
    node_count = 1
    vm_size    = "Standard_D2_v2"
  }
  identity {
    type = "SystemAssigned"
  }
  network_profile {
    network_plugin = "azure"
  }
}
