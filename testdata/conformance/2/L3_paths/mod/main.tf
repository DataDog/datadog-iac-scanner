resource "terraform_data" "c" {
  input = "${path.module}|${path.root}"
}
