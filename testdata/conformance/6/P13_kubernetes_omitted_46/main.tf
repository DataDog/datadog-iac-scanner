resource "kubernetes_persistent_volume_claim" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    access_modes = ["ReadWriteOnce"]
    resources {
      requests = { storage = "1Gi" }
    }
  }
}

resource "kubernetes_persistent_volume_claim_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    access_modes = ["ReadWriteOnce"]
    resources {
      requests = { storage = "1Gi" }
    }
  }
}
