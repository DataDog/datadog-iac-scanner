resource "kubernetes_limit_range_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    limit { type = "Container" }
  }
}

resource "kubernetes_mutating_webhook_configuration" "m" {
  metadata {
    generate_name = "conf-"
  }
  webhook {
    name                      = "w.example.com"
    admission_review_versions = ["v1"]
    side_effects              = "None"
    client_config { url = "https://example.invalid" }
  }
}
