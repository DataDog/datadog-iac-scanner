resource "aws_security_group_rule" "r" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = "sg-12345678"
}

resource "aws_sns_topic" "t" {
  name = "conf"
}

resource "aws_sqs_queue" "q" {
  name = "conf"
}

resource "aws_ssm_document" "d" {
  name          = "conf"
  document_type = "Session"
  content       = "{}"
}
