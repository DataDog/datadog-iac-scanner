resource "kubernetes_certificate_signing_request" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    request = "x"
  }
}

resource "kubernetes_certificate_signing_request_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    request     = "x"
    signer_name = "example.com/s"
  }
}

resource "kubernetes_cluster_role" "m" {
  metadata {
    generate_name = "conf-"
  }
}
