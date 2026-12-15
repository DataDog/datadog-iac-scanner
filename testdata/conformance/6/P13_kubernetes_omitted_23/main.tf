resource "kubernetes_pod_v1" "a" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    container {
      name = "c"
      env { name = "E" }
      port { container_port = 80 }
      resources {}
      security_context {
        capabilities {}
      }
      volume_mount {
        name       = "v"
        mount_path = "/v"
      }
    }
    security_context {
      seccomp_profile {}
    }
  }
}
