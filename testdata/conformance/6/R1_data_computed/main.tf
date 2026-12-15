# Data sources Terraform reads at apply, as what they configure is unknown at
# plan: each Computed attribute they do not configure is unknown in the plan,
# to the resources that read it too.
resource "aws_s3_bucket" "b" {
  bucket = "conf-r1-data"
}

data "aws_vpc" "v" {
  id = aws_s3_bucket.b.id
}

data "aws_ami" "a" {
  most_recent = true
  owners      = [aws_s3_bucket.b.id]
}

resource "aws_s3_bucket" "unique" {
  bucket = "conf-r1-${data.aws_vpc.v.owner_id}"
}

resource "aws_security_group" "sg" {
  name        = "conf-r1-sg"
  description = data.aws_vpc.v.cidr_block
}

resource "aws_launch_template" "t" {
  name     = "conf-r1-lt"
  region   = "us-east-1"
  image_id = data.aws_ami.a.id
}
