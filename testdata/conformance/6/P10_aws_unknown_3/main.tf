# Each resource omits Optional and Computed attributes its provider plans unknown.

resource "aws_instance" "i" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_network_acl" "a" {
  vpc_id = "vpc-12345678"
}

resource "aws_route_table" "t" {
  vpc_id = "vpc-12345678"
}
