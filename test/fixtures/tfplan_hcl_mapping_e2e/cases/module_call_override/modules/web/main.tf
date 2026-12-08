variable "monitoring" {}

resource "aws_instance" "this" {
  ami        = "ami-1"
  monitoring = var.monitoring
}
