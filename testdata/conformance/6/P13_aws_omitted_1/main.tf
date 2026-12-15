resource "aws_api_gateway_method_settings" "s" {
  rest_api_id = "abc123"
  stage_name  = "s"
  method_path = "*/*"
  settings {
    metrics_enabled = true
  }
}

resource "aws_athena_workgroup" "w" {
  name = "conf"
  configuration {
    managed_query_results_configuration {}
  }
}

resource "aws_codebuild_project" "p" {
  name         = "conf"
  service_role = "arn:aws:iam::123456789012:role/r"
  artifacts { type = "NO_ARTIFACTS" }
  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/standard:7.0"
    type         = "LINUX_CONTAINER"
  }
  source {
    type      = "NO_SOURCE"
    buildspec = "version: 0.2"
  }
}
