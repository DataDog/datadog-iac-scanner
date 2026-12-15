# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_sagemaker_endpoint_configuration" "c" {
  production_variants {
    model_name = "conf"
  }
}

resource "aws_sagemaker_notebook_instance" "i" {
  name          = "conf"
  instance_type = "ml.t3.medium"
  role_arn      = "arn:aws:iam::123456789012:role/conf"
}

resource "aws_secretsmanager_secret" "s" {}

resource "aws_security_group_rule" "r" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  security_group_id = "sg-12345678"
  self              = true
}

resource "aws_ssoadmin_permission_set" "p" {
  instance_arn = "arn:aws:sso:::instance/ssoins-conf"
  name         = "conf"
}
