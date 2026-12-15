resource "kubernetes_horizontal_pod_autoscaler_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    max_replicas = 2
    scale_target_ref {
      kind = "Deployment"
      name = "d"
    }
  }
}

resource "kubernetes_horizontal_pod_autoscaler_v2" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    max_replicas = 2
    scale_target_ref {
      kind = "Deployment"
      name = "d"
    }
  }
}
