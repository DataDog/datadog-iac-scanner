resource "azurerm_windows_function_app" "f" {
  name                = "conf-func"
  location            = "westeurope"
  resource_group_name = "conf"
  service_plan_id     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/serverFarms/conf"
  storage_account_name       = "confsa"
  storage_account_access_key = "a2V5"
  site_config {}
  auth_settings_v2 {
    login {}
    github_v2 {
      client_id                  = "conf"
      client_secret_setting_name = "GITHUB_SECRET"
    }
  }
}

resource "azurerm_windows_function_app_slot" "s" {
  name            = "staging"
  function_app_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/sites/conf-func"
  storage_account_name       = "confsa"
  storage_account_access_key = "a2V5"
  site_config {}
}
