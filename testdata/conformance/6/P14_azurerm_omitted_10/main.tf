resource "azurerm_network_security_rule" "ranges" {
  name                        = "ranges"
  resource_group_name         = "conf"
  network_security_group_name = "conf"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_ranges     = ["22", "3389"]
  source_address_prefixes     = ["10.0.0.0/8"]
  destination_address_prefix  = "*"
}

resource "azurerm_network_security_rule" "range" {
  name                        = "range"
  resource_group_name         = "conf"
  network_security_group_name = "conf"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}
