resource "aws_route" "r" {
  route_table_id         = "rtb-12345678"
  destination_cidr_block = "10.0.0.0/16"
  gateway_id             = "igw-12345678"
}

resource "aws_route_table" "t" {
  vpc_id = "vpc-12345678"
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = "igw-12345678"
  }
}

resource "aws_s3_bucket" "b" {
  bucket = "conf-bucket"
  cors_rule {
    allowed_methods = ["GET"]
    allowed_origins = ["*"]
  }
  website {
    redirect_all_requests_to = "example.com"
  }
}
