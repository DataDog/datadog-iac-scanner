resource "kubernetes_service_account" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_service_account_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_service_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    port { port = 80 }
  }
}

resource "kubernetes_storage_class" "m" {
  metadata {
    generate_name = "conf-"
  }
  storage_provisioner = "example.com/p"
}
