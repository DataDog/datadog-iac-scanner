resource "kubernetes_cron_job_v1" "d" {
  metadata {
    name = "conf"
  }
  spec {
    schedule = "* * * * *"
    job_template {
      metadata {}
      spec {
        template {
          metadata {}
          spec {
            init_container {
              name = "i"
              volume_mount {
                name       = "v"
                mount_path = "/v"
              }
            }
            container { name = "c" }
          }
        }
      }
    }
  }
}
