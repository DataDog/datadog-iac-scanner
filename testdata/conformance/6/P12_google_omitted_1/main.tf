# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_bigquery_dataset" "d" {
  dataset_id = "conf"
  access {
    role          = "READER"
    user_by_email = "conf@example.com"
  }
}

resource "google_compute_disk" "d" {
  name = "conf"
  disk_encryption_key {}
}
