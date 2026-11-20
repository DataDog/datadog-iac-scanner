variable "mode" {
  type = string
}

variable "inner_mode" {
  type    = string
  default = "0777"
}

resource "local_file" "inner" {
  filename        = "${path.root}/out/inner.txt"
  content         = "inner"
  file_permission = var.mode
}

resource "local_file" "fixed" {
  filename        = "${path.root}/out/fixed.txt"
  content         = "fixed"
  file_permission = "0777"
}

resource "local_file" "defaulted" {
  filename        = "${path.root}/out/defaulted.txt"
  content         = "defaulted"
  file_permission = var.inner_mode
}

module "nested" {
  source = "./nested"
  mode   = var.mode
}
