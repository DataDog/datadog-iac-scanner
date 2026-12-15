resource "azurerm_mssql_server" "s" {
  name                         = "conf-sql"
  location                     = "westeurope"
  resource_group_name          = "conf"
  version                      = "12.0"
  administrator_login          = "conf"
  administrator_login_password = "Conformance-1"
}

resource "azurerm_mssql_server_extended_auditing_policy" "s" {
  server_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Sql/servers/conf-sql"
}

resource "azurerm_mssql_database_extended_auditing_policy" "d" {
  database_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Sql/servers/conf-sql/databases/conf"
}

resource "azurerm_mssql_server_security_alert_policy" "a" {
  resource_group_name = "conf"
  server_name         = "conf-sql"
  state               = "Enabled"
}
