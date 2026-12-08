terraform {
  required_providers {
    local = {
      source = "hashicorp/local"
    }
  }
}

resource "local_file" "config" {
  filename        = "${path.module}/out/config.txt"
  content         = "alpha-v2"
  file_permission = "0777"
}

resource "local_file" "replicas" {
  count           = 3
  filename        = "${path.module}/out/replica-${count.index}.txt"
  content         = "replica"
  file_permission = "0777"
}

resource "terraform_data" "settings" {
  input = "insecure-v2"
}

module "bundle" {
  source = "../../modules/bundle"
  mode   = "0777"
}
