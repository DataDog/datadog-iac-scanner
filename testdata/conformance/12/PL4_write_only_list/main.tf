resource "aws_fsx_windows_file_system" "f" {
  subnet_ids          = ["subnet-12345678"]
  throughput_capacity = 8
  storage_capacity    = 32

  self_managed_active_directory {
    domain_name         = "corp.example.com"
    dns_ips             = ["10.0.0.1"]
    username            = "admin"
    password_wo         = "list-wo-secret"
    password_wo_version = 1
  }
}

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
