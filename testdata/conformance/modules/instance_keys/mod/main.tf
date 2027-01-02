variable "value" {}

resource "terraform_data" "r" {
  input = var.value
}
