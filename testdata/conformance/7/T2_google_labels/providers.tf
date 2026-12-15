terraform {
  required_providers {
    google = { source = "hashicorp/google", version = "6.50.0" }
  }
}

provider "google" {
  project        = "conf-project"
  region         = "us-central1"
  access_token   = "fake"
  default_labels = { team = "conf", env = "dev" }
}

provider "google" {
  alias                           = "unattributed"
  project                         = "conf-project"
  region                          = "us-central1"
  access_token                    = "fake"
  add_terraform_attribution_label = false
}
