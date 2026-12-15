terraform {
  required_providers {
    google = { source = "hashicorp/google", version = "6.50.0" }
  }
}

provider "google" {
  project      = "conf-project"
  region       = "us-central1"
  zone         = "us-central1-a"
  access_token = "fake"
}
