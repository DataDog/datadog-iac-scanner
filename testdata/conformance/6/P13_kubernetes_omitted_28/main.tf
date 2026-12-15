resource "kubernetes_replication_controller_v1" "b" {
  metadata {
    name = "conf"
  }
  spec {
    selector = { a = "b" }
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
