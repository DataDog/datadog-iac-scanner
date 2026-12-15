# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "google_compute_instance" "i" {
  name         = "conf-shielded"
  machine_type = "e2-micro"
  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }
  network_interface {
    network = "default"
  }
  service_account {
    scopes = ["cloud-platform"]
  }
  shielded_instance_config {
    enable_secure_boot = true
  }
}
