# The providers providers.json.gz is generated from, and the Terraform version
# that writes it: `terraform providers schema -json` depends on it too. Regenerate
# with `make provider-schemas` after any change here.
#
# schema_majors names the other majors whose
# schemas providers.json.gz holds too, each at its last release: a root module
# that selects one (facts.Select) is decoded with its schema. The majors are
# those released within about three years, and the newest.
locals {
  schema_majors = {
    "hashicorp/aws"        = ["5.100.0"]
    "hashicorp/google"     = ["4.85.0", "5.45.2", "7.46.2", "8.12.0"]
    "hashicorp/azurerm"    = ["3.117.1", "5.16.0"]
    "hashicorp/kubernetes" = ["2.38.0"]
  }
}

terraform {
  required_version = "1.15.8"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
    google = {
      source  = "hashicorp/google"
      version = "6.50.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "3.6.0"
    }
    alicloud = {
      source  = "aliyun/alicloud"
      version = "2.5.0"
    }
    azapi = {
      source  = "azure/azapi"
      version = "2.14.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "3.10.0"
    }
    databricks = {
      source  = "databricks/databricks"
      version = "1.147.1"
    }
    github = {
      source  = "integrations/github"
      version = "6.13.0"
    }
    tencentcloud = {
      source  = "tencentcloudstack/tencentcloud"
      version = "1.83.49"
    }
    vault = {
      source  = "hashicorp/vault"
      version = "5.14.0"
    }
  }
}
