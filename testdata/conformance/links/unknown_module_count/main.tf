# A module call whose count is unknown refers to a root instance.
variable "n" {
  type = number
}

resource "terraform_data" "root" {}

module "m" {
  source = "./mod"
  count  = var.n
  target = terraform_data.root.id
}
