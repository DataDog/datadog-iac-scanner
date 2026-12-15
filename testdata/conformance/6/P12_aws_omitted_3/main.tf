# Omitted attributes that facts.json or facts_exceptions.json covers.

resource "aws_api_gateway_method_settings" "s" {
  rest_api_id = "conf"
  stage_name  = "conf"
  method_path = "*/*"
  settings {}
}

resource "aws_apigatewayv2_stage" "s" {
  api_id = "conf"
  name   = "conf"
  default_route_settings {}
}
