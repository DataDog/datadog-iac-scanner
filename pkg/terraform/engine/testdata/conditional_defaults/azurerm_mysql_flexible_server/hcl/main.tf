resource "azurerm_mysql_flexible_server" "public" {
  name                   = "mysql-public"
  resource_group_name    = "rg"
  location               = "westeurope"
  administrator_login    = "mysqladminun"
  administrator_password = "H@Sh1CoR3!"
  sku_name               = "B_Standard_B1s"
}

resource "azurerm_mysql_flexible_server" "written" {
  name                   = "mysql-written"
  resource_group_name    = "rg"
  location               = "westeurope"
  administrator_login    = "mysqladminun"
  administrator_password = "H@Sh1CoR3!"
  sku_name               = "B_Standard_B1s"
  public_network_access  = "Disabled"
}

resource "azurerm_mysql_flexible_server" "vnet" {
  name                   = "mysql-vnet"
  resource_group_name    = "rg"
  location               = "westeurope"
  administrator_login    = "mysqladminun"
  administrator_password = "H@Sh1CoR3!"
  sku_name               = "B_Standard_B1s"
  delegated_subnet_id    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vn/subnets/sn"
  private_dns_zone_id    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/privateDnsZones/example.mysql.database.azure.com"
}

resource "azurerm_subnet" "sn" {
  name                 = "sn"
  resource_group_name  = "rg"
  virtual_network_name = "vn"
  address_prefixes     = ["10.0.1.0/24"]
}

resource "azurerm_mysql_flexible_server" "vnet_reference" {
  name                   = "mysql-vnet-reference"
  resource_group_name    = "rg"
  location               = "westeurope"
  administrator_login    = "mysqladminun"
  administrator_password = "H@Sh1CoR3!"
  sku_name               = "B_Standard_B1s"
  delegated_subnet_id    = azurerm_subnet.sn.id
  private_dns_zone_id    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/privateDnsZones/example.mysql.database.azure.com"
}
