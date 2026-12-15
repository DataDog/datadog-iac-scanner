# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "kubernetes_stateful_set" "s" {
  metadata {
    name = "conf"
  }
  spec {
    service_name = "conf"
    selector {}
    template {
      metadata {}
      spec {
        container {
          name  = "conf"
          image = "conf"
        }
      }
    }
    volume_claim_template {
      metadata {
        name = "conf"
      }
      spec {
        access_modes = ["ReadWriteOnce"]
        resources {}
      }
    }
  }
}
