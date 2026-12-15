terraform {
  required_providers {
    azapi = { source = "azure/azapi", version = "2.14.0" }
  }
}

# generate.sh plans this case against azstub, which answers for the zero
# tenant, client and subscription: no Azure login is read or needed.
provider "azapi" {}
