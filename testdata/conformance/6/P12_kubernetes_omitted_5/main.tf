# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "kubernetes_ingress" "i" {
  metadata {
    name = "conf"
  }
  spec {
    rule {
      http {
        path {
          path = "/"
          backend {}
        }
      }
    }
  }
}
