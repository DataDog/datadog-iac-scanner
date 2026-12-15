# Each resource omits Optional attributes whose planned value facts.json gives.

resource "google_container_cluster" "c" {
  name               = "conf"
  location           = "us-central1"
  initial_node_count = 1
}

resource "google_kms_crypto_key" "k" {
  name     = "conf"
  key_ring = "projects/conf-project/locations/global/keyRings/conf"
}

resource "google_project" "p" {
  name       = "conf"
  project_id = "conf-project-2"
}
