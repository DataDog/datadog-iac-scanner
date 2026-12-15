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

# The type of each load balancer, which its defaults depend on, is unknown.
variable "type" {
  type = string
}

resource "aws_lb" "lb" {
  load_balancer_type = var.type
  subnets            = ["subnet-1", "subnet-2"]
}
