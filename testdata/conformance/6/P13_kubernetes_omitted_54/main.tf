resource "kubernetes_validating_webhook_configuration_v1" "m" {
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
