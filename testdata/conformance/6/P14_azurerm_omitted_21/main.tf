resource "azurerm_role_definition" "r" {
  name  = "conf"
  scope = "/subscriptions/00000000-0000-0000-0000-000000000000"
  permissions {}
}
