# otel-ingest root, padded so its lines differ from otel-a

variable "env" {
  default = "ingest"
}

module "collector" {
  source = "../../mods/collector"
  name   = "otel-${var.env}"
  acl    = "public-read"
}
