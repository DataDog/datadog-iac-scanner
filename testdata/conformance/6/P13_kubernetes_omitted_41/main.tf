resource "kubernetes_horizontal_pod_autoscaler_v2beta2" "m" {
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

resource "kubernetes_ingress" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {}
}

resource "kubernetes_ingress_class" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec { controller = "example.com/c" }
}
