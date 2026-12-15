# Each resource omits Optional attributes whose planned value facts.json gives.

resource "google_compute_firewall" "f" {
  name        = "conf"
  network     = "default"
  source_tags = ["conf"]
  allow {
    protocol = "tcp"
  }
}

resource "google_compute_instance" "i" {
  name         = "conf"
  machine_type = "e2-micro"
  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }
  network_interface {
    network = "default"
  }
}

resource "google_compute_ssl_policy" "p" {
  name = "conf"
}
