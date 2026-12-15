resource "kubernetes_persistent_volume_v1" "m" {
  metadata {}
  spec {
    capacity     = { storage = "1Gi" }
    access_modes = ["ReadWriteOnce"]
    persistent_volume_source {
      host_path {}
    }
  }
}

resource "kubernetes_pod_disruption_budget" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    selector {}
  }
}

resource "kubernetes_pod_disruption_budget_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    selector {}
  }
}
