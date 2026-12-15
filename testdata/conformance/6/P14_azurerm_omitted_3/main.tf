# The application_stack omits php_version, which azurerm 4 plans unknown.

resource "azurerm_windows_web_app" "w" {
  name                = "conf-web"
  location            = "westeurope"
  resource_group_name = "conf"
  service_plan_id     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/serverFarms/conf"
  site_config {
    application_stack {
      current_stack  = "dotnet"
      dotnet_version = "v8.0"
    }
  }
  auth_settings_v2 {
    login {}
    github_v2 {
      client_id                  = "conf"
      client_secret_setting_name = "GITHUB_SECRET"
    }
  }
}

resource "azurerm_windows_web_app_slot" "s" {
  name           = "staging"
  app_service_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Web/sites/conf-web"
  site_config {}
}
