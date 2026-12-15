# azurerm 4 plans unknown the security_rule and the subnet a configuration omits.

resource "azurerm_network_security_group" "none" {
  name                = "conf-none"
  location            = "westeurope"
  resource_group_name = "conf"
}

resource "azurerm_virtual_network" "none" {
  name                = "conf-none"
  location            = "westeurope"
  resource_group_name = "conf"
  address_space       = ["10.0.0.0/16"]
}
