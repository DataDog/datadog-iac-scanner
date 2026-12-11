# The provider versions provider_schemas.json.gz is generated from.
# Regenerate with `make provider-schemas` after changing them.
terraform {
  # `terraform providers schema -json` output depends on the Terraform version
  # too: keep this equal to terraform_version in .github/workflows/go-ci.yml.
  required_version = "1.15.2"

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
  }
}
