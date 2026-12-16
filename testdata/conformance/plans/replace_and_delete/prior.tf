resource "terraform_data" "r" {
  triggers_replace = "a"
}

resource "terraform_data" "gone" {}
