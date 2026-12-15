terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "4.81.0" }
  }
}

# generate.sh plans this case against azstub, which answers for the zero
# tenant, client and subscription: no Azure login is read or needed.
provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}
