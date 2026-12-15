# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_kinesis_firehose_delivery_stream" "s" {
  name        = "conf"
  destination = "extended_s3"
  extended_s3_configuration {
    role_arn   = "arn:aws:iam::123456789012:role/conf"
    bucket_arn = "arn:aws:s3:::conf"
  }
  server_side_encryption {}
}

resource "aws_launch_configuration" "c" {
  image_id      = "ami-12345678"
  instance_type = "t3.micro"
  ebs_block_device {
    device_name = "/dev/sdb"
  }
  metadata_options {}
  root_block_device {}
}

resource "aws_launch_template" "t" {
  metadata_options {}
}
