resource "kubernetes_network_policy" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_persistent_volume" "m" {
  metadata {}
  spec {
    capacity     = { storage = "1Gi" }
    access_modes = ["ReadWriteOnce"]
    persistent_volume_source {
      host_path {}
    }
  }
}
