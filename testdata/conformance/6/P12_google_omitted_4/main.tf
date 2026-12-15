# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_container_cluster" "c" {
  name               = "conf-private"
  location           = "us-central1"
  initial_node_count = 1
  node_config {}
  private_cluster_config {
    master_ipv4_cidr_block = "172.16.0.0/28"
  }
}

resource "google_container_node_pool" "p" {
  name     = "conf"
  cluster  = "conf"
  location = "us-central1"
  management {}
  node_config {}
}

resource "google_dataproc_cluster" "c" {
  name   = "conf"
  region = "us-central1"
  cluster_config {
    gce_cluster_config {
      zone = "us-central1-a"
    }
  }
}
