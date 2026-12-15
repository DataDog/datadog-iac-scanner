resource "azurerm_cdn_frontdoor_firewall_policy" "w" {
  name                = "conf"
  resource_group_name = "conf"
  sku_name            = "Premium_AzureFrontDoor"
  mode                = "Prevention"
}
