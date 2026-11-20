variable "mode" {
  type = string
}

resource "local_file" "deep" {
  filename        = "${path.root}/out/deep.txt"
  content         = "deep"
  file_permission = var.mode
}
