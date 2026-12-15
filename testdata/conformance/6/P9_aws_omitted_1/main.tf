# Each resource omits Optional attributes whose planned value facts.json gives.

resource "aws_ami_launch_permission" "p" {
  image_id = "ami-12345678"
  group    = "all"
}

resource "aws_api_gateway_stage" "s" {
  deployment_id = "conf"
  rest_api_id   = "conf"
  stage_name    = "conf"
}

resource "aws_batch_job_definition" "j" {
  name = "conf"
  type = "container"
}

resource "aws_cloudformation_stack" "body" {
  name          = "conf-body"
  template_body = "{}"
}

resource "aws_cloudformation_stack_set_instance" "i" {
  stack_set_name = "conf"
}
