terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.75.0" }
  }
}

provider "aws" {
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = "true"
  skip_region_validation      = true
}

resource "aws_ebs_volume" "omitted" {
  availability_zone = "us-east-1a"
  size              = 8
}

resource "aws_ebs_volume" "sealed" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = true
}
