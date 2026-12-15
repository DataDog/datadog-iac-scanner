resource "terraform_data" "c" {
  count = 3
  input = count.index
}

resource "terraform_data" "zero" {
  count = 0
}
