# A sensitive variable stays sensitive through a local and a module input, and
# a schema-sensitive argument is sensitive whatever its value.
variable "pw" {
  type      = string
  sensitive = true
  default   = "v8-variable-secret"
}

locals {
  conn = "admin:${var.pw}"
}

resource "terraform_data" "t" {
  input = { direct = var.pw, local = local.conn, plain = "p" }
}

resource "aws_db_instance" "db" {
  identifier        = "conf-v8"
  instance_class    = "db.t3.micro"
  engine            = "mysql"
  allocated_storage = 20
  username          = "admin"
  password          = "v8-literal-secret"
}

module "m" {
  source = "./mod"
  secret = var.pw
}
