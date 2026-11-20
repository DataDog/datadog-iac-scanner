resource "aws_instance" "created" {
  ami = "ami-1"
}

resource "aws_instance" "updated" {
  ami = "ami-1"
}

resource "aws_instance" "replaced" {
  ami = "ami-1"
}

resource "aws_instance" "replaced_first" {
  ami = "ami-1"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_instance" "unchanged" {
  ami = "ami-1"
}

resource "aws_instance" "counted" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "counted_reversed" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "counted_replaced" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "replaced_forgotten" {
  ami = "ami-1"
}

resource "aws_instance" "imported" {
  ami = "ami-1"
}

resource "aws_instance" "counted_imported" {
  count = 2
  ami   = "ami-1"
}

resource "aws_instance" "not_imported" {
  ami = "ami-1"
}

data "aws_ami" "refreshed" {
  most_recent = true
}

data "aws_ami" "deferred" {
  most_recent = true
}

removed {
  from = aws_s3_bucket.forgotten
  lifecycle {
    destroy = false
  }
}

resource "aws_s3_bucket" "this" {
  acl = "private"
}
