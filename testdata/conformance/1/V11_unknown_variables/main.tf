# Variables with no value are unknown to the scanner, and what is derived
# from them is unknown, but what does not depend on them stays known.
variable "name" {
  type = string
}

variable "tags" {
  type = map(string)
}

variable "obj" {
  type = object({ a = string, b = optional(number, 7) })
}

variable "size" {
  type = number
}

resource "terraform_data" "v" {
  input = {
    name  = var.name
    upper = upper(var.name)
    tags  = var.tags
    a     = var.obj.a
    b     = var.obj.b
    size  = tostring(var.size)
    fixed = "fixed"
  }
}
