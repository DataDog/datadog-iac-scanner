# The metric of a metric query omits namespace, unit and dimensions, which
# aws 6 plans "", "" and null.

resource "aws_cloudwatch_metric_alarm" "q" {
  alarm_name          = "conf-query-alarm"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  threshold           = 1
  metric_query {
    id          = "m"
    return_data = true
    metric {
      metric_name = "RootUse"
      period      = 300
      stat        = "Sum"
    }
  }
}
