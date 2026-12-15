# Labels merge over the provider's default_labels, with its attribution label.
resource "google_storage_bucket" "labeled" {
  name     = "conf-labeled"
  location = "US"
  labels   = { env = "prod" }
}

resource "google_storage_bucket" "unattributed" {
  provider = google.unattributed
  name     = "conf-unattributed"
  location = "US"
}
