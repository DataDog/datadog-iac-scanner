# A conditional between two ids, on a known condition.
variable "first" {
  type    = bool
  default = true
}

resource "terraform_data" "a" {
  input = "a"
}

resource "terraform_data" "b" {
  input = "b"
}

resource "terraform_data" "x" {
  input = var.first ? terraform_data.a.id : terraform_data.b.id
}

resource "terraform_data" "y" {
  input = terraform_data.a.id == "x" ? terraform_data.a.id : terraform_data.b.id
}
