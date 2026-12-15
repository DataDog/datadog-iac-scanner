resource "kubernetes_priority_class" "m" {
  metadata {
    generate_name = "conf-"
  }
  value = 1
}

resource "kubernetes_priority_class_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
  value = 1
}

resource "kubernetes_resource_quota" "m" {
  metadata {
    generate_name = "conf-"
  }
}

resource "kubernetes_resource_quota_v1" "m" {
  metadata {
    generate_name = "conf-"
  }
}
