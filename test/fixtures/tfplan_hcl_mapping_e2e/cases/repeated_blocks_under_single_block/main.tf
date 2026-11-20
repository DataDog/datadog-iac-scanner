resource "aws_cloudfront_distribution" "d" {
  enabled = true
  default_cache_behavior {
    lambda_function_association {
      # dd-iac-scan ignore-line
      event_type   = "viewer-request"
      lambda_arn   = "arn:aws:lambda:us-east-1:123456789012:function:a:1"
      include_body = false
    }
    lambda_function_association {
      event_type   = "origin-request"
      lambda_arn   = "arn:aws:lambda:us-east-1:123456789012:function:b:1"
      include_body = true
    }
  }
}
