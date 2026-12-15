terraform {
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "3.6.0" }
  }
}

provider "kubernetes" {
  host  = "https://127.0.0.1:1"
  token = "test"
}
