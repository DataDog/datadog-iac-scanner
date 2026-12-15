# Declarations are terraform.variable, terraform.output and terraform.module
# instances, in the root and in the module it calls.
variable "region" {
  description = "Where"
  type        = object({ name = string, zone = optional(string, "a") })
  default     = { name = "eu" }
}
variable "untyped" {}
variable "token" {
  type      = string
  default   = "t0ken"
  sensitive = true
}
resource "terraform_data" "r" { input = "i" }
output "known" {
  description = "Known"
  value       = var.region.zone
}
output "unknown" { value = terraform_data.r.id }
output "secret" {
  value     = var.token
  sensitive = true
}
module "m" {
  source = "./mod"
  count  = 1
  name   = var.untyped
}
