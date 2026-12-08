variable "env" {
  default = "a"
}

module "collector" {
  source = "../../mods/collector"
  name   = "otel-${var.env}"
  acl    = "public-read"
}
