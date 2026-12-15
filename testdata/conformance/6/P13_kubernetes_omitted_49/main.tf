resource "kubernetes_role" "m" {
  metadata {
    generate_name = "conf-"
  }
  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get"]
  }
}

resource "kubernetes_role_binding" "m" {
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
