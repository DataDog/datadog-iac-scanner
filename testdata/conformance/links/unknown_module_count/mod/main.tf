variable "target" {
  type = string
}

resource "terraform_data" "t" {
  input = var.target
}
