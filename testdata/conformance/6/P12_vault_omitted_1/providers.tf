terraform {
  required_providers {
    vault = { source = "hashicorp/vault", version = "5.14.0" }
  }
}

provider "vault" {
  address                = "http://127.0.0.1:9"
  token                  = "fake"
  skip_child_token       = true
  skip_get_vault_version = true
}
