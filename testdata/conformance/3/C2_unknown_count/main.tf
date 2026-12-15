variable "n" {
  type = number
}

resource "terraform_data" "c" {
  count = var.n
  input = { index = count.index, fixed = "x" }
}
