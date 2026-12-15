variable "secret" {
  type = string
}

resource "terraform_data" "c" {
  input = var.secret
}
