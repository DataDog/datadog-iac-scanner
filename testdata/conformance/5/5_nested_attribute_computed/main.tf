terraform {
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "3.6.0" }
  }
}

provider "kubernetes" {
  host  = "https://127.0.0.1:1"
  token = "test"
}

resource "kubernetes_validating_admission_policy_v1" "x" {
  metadata = {
    generate_name = "conformance-"
  }
  spec = {
    audit_annotations = []
    failure_policy    = "Fail"
    match_constraints = {}
    validations       = [{ expression = "true", message = "m" }]
  }
}
