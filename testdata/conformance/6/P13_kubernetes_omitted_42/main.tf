resource "kubernetes_ingress_class_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec { controller = "example.com/c" }
}

resource "kubernetes_ingress_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {}
}

resource "kubernetes_limit_range" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    limit { type = "Container" }
  }
}
