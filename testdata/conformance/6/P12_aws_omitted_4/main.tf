# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_cloudfront_distribution" "d" {
  enabled = true
  origin {
    domain_name = "conf.example.com"
    origin_id   = "conf"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "conf"
    viewer_protocol_policy = "https-only"
    cache_policy_id        = "conf"
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    acm_certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/conf"
  }
}
