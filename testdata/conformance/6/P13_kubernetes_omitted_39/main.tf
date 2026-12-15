resource "kubernetes_endpoints" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_endpoints_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_horizontal_pod_autoscaler" "m" {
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
