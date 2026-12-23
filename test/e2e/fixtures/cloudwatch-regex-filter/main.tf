# A metric filter with a regular expression between percent signs. The parser
# reads it into a _dd_filter_expr tree, so the legacy rules that read the tree
# report it like any other pattern.
resource "aws_cloudwatch_log_metric_filter" "vpc_changes" {
  name           = "vpc-changes"
  pattern        = "{ $.eventName = %Delete.*Vpc% }"
  log_group_name = "cloudtrail"

  metric_transformation {
    name      = "vpc-changes"
    namespace = "cis"
    value     = "1"
  }
}
