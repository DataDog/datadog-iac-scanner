# dd-iac-scan disable=review-instance_monitoring_disabled
resource "aws_instance" "web" {
  ami        = "ami-1"
  monitoring = true
}
