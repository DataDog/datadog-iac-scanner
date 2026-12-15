# Terraform binds path.root to "." and path.module to the module's directory
# relative to the root, whatever directory the scanner reads the root from. A
# local that reads a path is evaluated before the resource that reads it.
locals {
  files = "${path.module}/files"
}

resource "terraform_data" "r" {
  input = {
    direct = "${path.module}|${path.root}|${terraform.workspace}"
    local  = local.files
  }
}

module "m" {
  source = "./mod"
}
