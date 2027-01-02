# References through a splat, a for expression, an object constructor and a
# template.
resource "terraform_data" "t" {
  count = 2
  input = "t${count.index}"
}

resource "terraform_data" "splat" {
  input = terraform_data.t[*].id
}

resource "terraform_data" "for" {
  input = [for t in terraform_data.t : t.id]
}

resource "terraform_data" "object" {
  input = { first = terraform_data.t[0].id }
}

resource "terraform_data" "template" {
  input = "prefix-${terraform_data.t[1].id}"
}

resource "terraform_data" "copy" {
  input = terraform_data.t[0].input
}
