resource "aws_elasticsearch_domain" "es" {
  domain_name = "conf"
  advanced_security_options {
    enabled = true
    master_user_options {}
  }
}

resource "aws_opensearch_domain" "os" {
  domain_name = "conf"
  advanced_security_options {
    enabled = true
    master_user_options {}
  }
}

resource "aws_instance" "i" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_launch_configuration" "l" {
  image_id      = "ami-12345678"
  instance_type = "t3.micro"
  ebs_block_device {
    device_name = "/dev/sdb"
  }
}
