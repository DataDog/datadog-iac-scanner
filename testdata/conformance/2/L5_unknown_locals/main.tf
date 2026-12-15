# Locals derived from variables the scanner does not know: what depends on
# them is unknown, and what does not, such as a key of a merge, stays known.
variable "env" {
  type = string
}

variable "names" {
  type = list(string)
}

locals {
  prefix  = "app-${var.env}"
  is_prod = var.env == "prod"
  size    = local.is_prod ? "large" : "small"
  count   = length(var.names)
  upper   = [for n in var.names : upper(n)]
  merged  = merge({ fixed = "f" }, { env = var.env })
  known   = "k"
}

resource "terraform_data" "l" {
  input = {
    prefix = local.prefix
    size   = local.size
    count  = local.count
    upper  = local.upper
    merged = local.merged
    known  = local.known
  }
}
