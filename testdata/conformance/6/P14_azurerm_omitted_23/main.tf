# Omitted attributes that facts_exceptions.json covers: the administrator
# login of a server that only Entra ID authenticates, which azurerm 4 plans
# unknown.

resource "azurerm_mssql_server" "s" {
  name                = "conf-sql-entra"
  location            = "westeurope"
  resource_group_name = "conf"
  version             = "12.0"
  azuread_administrator {
    login_username              = "conf-admins"
    object_id                   = "00000000-0000-0000-0000-000000000000"
    azuread_authentication_only = true
  }
}
