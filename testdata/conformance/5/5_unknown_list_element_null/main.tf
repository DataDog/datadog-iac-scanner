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

resource "aws_s3_bucket" "other" {
  bucket = "conformance-5-other"
}

resource "terraform_data" "x" {
  input = ["a", aws_s3_bucket.other.arn]
}
