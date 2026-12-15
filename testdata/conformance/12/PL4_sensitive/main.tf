resource "terraform_data" "s" {
  input = sensitive({ user = "admin", password = "hunter2" })
}
