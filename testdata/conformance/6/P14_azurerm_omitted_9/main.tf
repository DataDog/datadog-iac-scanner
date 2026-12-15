# The security_rule block omits source_address_prefix, which azurerm 4 plans "".

resource "azurerm_network_security_group" "rule" {
  name                = "conf-rule"
  location            = "westeurope"
  resource_group_name = "conf"
  security_rule {
    name                       = "udp"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Udp"
    source_port_range          = "*"
    destination_port_range     = "53"
    source_address_prefixes    = ["10.0.0.0/8"]
    destination_address_prefix = "*"
  }
}
