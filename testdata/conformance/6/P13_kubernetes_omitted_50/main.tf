resource "kubernetes_role_binding_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "r"
  }
  subject {
    kind = "User"
    name = "u"
  }
}

resource "kubernetes_role_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get"]
  }
}
