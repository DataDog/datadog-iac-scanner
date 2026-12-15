resource "kubernetes_cron_job" "b" {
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
              env { name = "E" }
              resources {}
              security_context {
                capabilities {}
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
  }
}
