variable "monitoring" {}

module "web" {
  source     = "./modules/web"
  monitoring = true
}
