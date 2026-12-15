resource "azapi_resource" "r" {
  type      = "Microsoft.Network/frontDoorWebApplicationFirewallPolicies@2024-02-01"
  name      = "conf"
  parent_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf"
}

resource "azapi_update_resource" "u" {
  type        = "Microsoft.Cdn/profiles/customDomains@2024-02-01"
  resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/conf/providers/Microsoft.Cdn/profiles/conf/customDomains/conf"
}
