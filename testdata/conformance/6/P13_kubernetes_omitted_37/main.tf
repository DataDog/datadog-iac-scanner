resource "kubernetes_cluster_role_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_config_map" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_config_map_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_csi_driver" "m" {
  metadata {
    generate_name = "conf-"
  }
  spec {
    attach_required = true
  }
}
