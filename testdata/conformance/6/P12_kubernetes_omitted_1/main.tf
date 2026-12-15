# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "kubernetes_cluster_role" "r" {
  metadata {
    name = "conf"
  }
  rule {
    verbs             = ["get"]
    non_resource_urls = ["/healthz"]
  }
}

resource "kubernetes_config_map" "m" {
  metadata {
    name = "conf"
  }
}
