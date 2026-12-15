# A sensitive element of a set makes the whole set sensitive, in an attribute
# and in a set of blocks nested in a block.
variable "sg" {
  type      = string
  sensitive = true
  default   = "sg-1"
}

variable "days" {
  type      = number
  sensitive = true
  default   = 30
}

resource "aws_instance" "i" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = ["sg-0", var.sg]
}

resource "aws_s3_bucket" "b" {
  bucket = "conf-v8-sets"
  lifecycle_rule {
    enabled = true
    transition {
      days          = var.days
      storage_class = "GLACIER"
    }
  }
}
