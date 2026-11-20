terraform {
  required_providers {
    local = {
      source = "hashicorp/local"
    }
  }
}

resource "local_file" "config" {
  filename        = "${path.module}/out/config.txt"
  content         = "beta"
  file_permission = "0777"
}

module "bundle" {
  source = "../../modules/bundle"
  mode   = "0600"
}
