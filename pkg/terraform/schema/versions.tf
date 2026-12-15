# The providers providers.json.gz is generated from, and the Terraform version
# that writes it: `terraform providers schema -json` depends on it too. Regenerate
# with `make provider-schemas` after any change here.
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
