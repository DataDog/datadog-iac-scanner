resource "kubernetes_deployment" "affinity" {
  metadata {
    name = "conf"
  }
  spec {
    selector {}
    template {
      metadata {}
      spec {
        container { name = "c" }
        affinity {
          pod_anti_affinity {
            required_during_scheduling_ignored_during_execution {
              topology_key = "zone"
              label_selector {}
            }
            preferred_during_scheduling_ignored_during_execution {
              weight = 1
              pod_affinity_term {
                topology_key = "zone"
                label_selector {}
              }
            }
          }
        }
      }
    }
  }
}
