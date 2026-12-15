# azurerm 4 still plans a new azurerm_app_service. Its site_config omits
# ftps_state and min_tls_version, which the provider plans unknown.

resource "azurerm_app_service" "a" {
  name                = "conf-app"
  location            = "westeurope"
  resource_group_name = "conf"
  app_service_plan_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/serverFarms/conf"
  site_config {}
}
