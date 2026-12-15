resource "azurerm_cosmosdb_account" "c" {
  name                = "conf-cosmos"
  location            = "westeurope"
  resource_group_name = "conf"
  offer_type          = "Standard"
  consistency_policy {
    consistency_level = "Session"
  }
  geo_location {
    location          = "westeurope"
    failover_priority = 0
  }
}

resource "azurerm_search_service" "s" {
  name                = "conf-search"
  location            = "westeurope"
  resource_group_name = "conf"
  sku                 = "standard"
}
