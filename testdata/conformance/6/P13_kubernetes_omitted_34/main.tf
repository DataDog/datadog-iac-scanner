resource "kubernetes_api_service" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    group                  = "g.example.com"
    group_priority_minimum = 1
    version                = "v1"
    version_priority       = 1
  }
}

resource "kubernetes_api_service_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    group                  = "g.example.com"
    group_priority_minimum = 1
    version                = "v1"
    version_priority       = 1
  }
}
