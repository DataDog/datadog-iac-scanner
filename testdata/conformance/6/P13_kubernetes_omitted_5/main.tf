resource "kubernetes_cron_job_v1" "a" {
  metadata {
    generate_name = "conf-"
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
              env { name = "E" }
              port { container_port = 80 }
              resources {}
              security_context {
                capabilities {}
              }
            }
            security_context {
              seccomp_profile {}
            }
          }
        }
      }
    }
  }
}
