resource "kubernetes_runtime_class_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  handler = "h"
}

resource "kubernetes_secret" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_secret_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_service" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    port { port = 80 }
  }
}
