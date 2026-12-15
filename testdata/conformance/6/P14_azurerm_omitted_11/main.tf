# The subnet block omits security_group, which azurerm 4 plans "".

resource "azurerm_network_interface" "n" {
  name                = "conf"
  location            = "westeurope"
  resource_group_name = "conf"
  ip_configuration {
    name                          = "internal"
    subnet_id                     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Network/virtualNetworks/conf/subnets/a"
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_virtual_network" "subnet" {
  name                = "conf-subnet"
  location            = "westeurope"
  resource_group_name = "conf"
  address_space       = ["10.0.0.0/16"]
  subnet {
    name             = "a"
    address_prefixes = ["10.0.1.0/24"]
  }
}
