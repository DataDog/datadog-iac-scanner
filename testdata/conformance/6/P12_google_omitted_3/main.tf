# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_compute_instance" "vtpm" {
  name         = "conf-vtpm"
  machine_type = "e2-micro"
  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }
  network_interface {
    network = "default"
  }
  shielded_instance_config {
    enable_vtpm = true
  }
}

resource "google_compute_subnetwork" "s" {
  name          = "conf"
  network       = "default"
  ip_cidr_range = "10.0.0.0/24"
}
