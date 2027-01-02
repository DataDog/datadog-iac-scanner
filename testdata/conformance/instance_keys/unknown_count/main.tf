resource "terraform_data" "src" {}

resource "terraform_data" "c" {
  count = terraform_data.src.id == "" ? 1 : 2
}
