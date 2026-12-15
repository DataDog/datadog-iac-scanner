resource "kubernetes_stateful_set_v1" "b" {
  metadata {
    name = "conf"
  }
  spec {
    selector {}
    service_name = "s"
    template {
      metadata {}
      spec {
        init_container {
          name = "i"
          env { name = "E" }
          resources {}
          security_context {
            capabilities {}
          }
          volume_mount {
            name       = "v"
            mount_path = "/v"
          }
        }
        container { name = "c" }
        volume {
          host_path {}
        }
      }
    }
  }
}
