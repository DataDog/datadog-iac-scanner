# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_s3_bucket_acl" "a" {
  bucket = "conf"
  access_control_policy {
    owner {
      id = "conf"
    }
    grant {
      permission = "READ"
      grantee {
        type = "CanonicalUser"
        id   = "conf"
      }
    }
  }
}

resource "aws_s3_bucket_versioning" "v" {
  bucket = "conf"
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_security_group" "s" {}
