# dd-iac-scan disable=review-s3_public_acl,review-s3_custom_text
variable "acl" {}
resource "aws_s3_bucket" "counted" {
  count  = 2
  bucket = "counted-${count.index}"
  acl    = var.acl
}
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]
}
resource "aws_instance" "web" {
  ami = data.aws_ami.ubuntu.id
}
