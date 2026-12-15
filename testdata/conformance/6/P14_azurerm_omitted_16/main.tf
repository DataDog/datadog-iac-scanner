# azurerm 4 plans unknown the public_network_access a MySQL server omits.

resource "azurerm_mysql_flexible_server" "m" {
  name                = "conf-mysql"
  location            = "westeurope"
  resource_group_name = "conf"
}

resource "azurerm_postgresql_server" "p" {
  name                    = "conf-pg"
  location                = "westeurope"
  resource_group_name     = "conf"
  sku_name                = "GP_Gen5_2"
  version                 = "11"
  ssl_enforcement_enabled = true
}

resource "azurerm_redis_cache" "r" {
  name                = "conf-redis"
  location            = "westeurope"
  resource_group_name = "conf"
  capacity            = 1
  family              = "C"
  sku_name            = "Standard"
}
