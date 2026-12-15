resource "kubernetes_csi_driver_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    attach_required = true
  }
}

resource "kubernetes_default_service_account" "m" {
  metadata {}
}

resource "kubernetes_default_service_account_v1" "m" {
  metadata {}
}

resource "kubernetes_endpoint_slice_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  address_type = "IPv4"
  endpoint { addresses = ["10.0.0.1"] }
  port {
    port         = "80"
    app_protocol = "http"
  }
}
