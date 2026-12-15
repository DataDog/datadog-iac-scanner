resource "kubernetes_cron_job" "c" {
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
            container {
              name = "c"
              volume_mount {
                name       = "v"
                mount_path = "/v"
              }
            }
          }
        }
      }
    }
  }
}
