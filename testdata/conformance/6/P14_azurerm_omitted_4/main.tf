# Both site_config blocks omit ftps_state and min_tls_version, which azurerm 4
# plans unknown.

resource "azurerm_function_app" "f" {
  name                       = "conf-func"
  location                   = "westeurope"
  resource_group_name        = "conf"
  app_service_plan_id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/serverFarms/conf"
  storage_account_name       = "confsa"
  storage_account_access_key = "a2V5"
  site_config {}
}

resource "azurerm_function_app_slot" "s" {
  name                       = "staging"
  function_app_name          = "conf-func"
  location                   = "westeurope"
  resource_group_name        = "conf"
  app_service_plan_id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/serverFarms/conf"
  storage_account_name       = "confsa"
  storage_account_access_key = "a2V5"
  site_config {}
}
