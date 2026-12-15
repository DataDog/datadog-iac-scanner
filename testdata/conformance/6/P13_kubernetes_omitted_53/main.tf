resource "kubernetes_storage_class_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  storage_provisioner = "example.com/p"
}

resource "kubernetes_token_request_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {}
}

resource "kubernetes_validating_webhook_configuration" "m" {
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
