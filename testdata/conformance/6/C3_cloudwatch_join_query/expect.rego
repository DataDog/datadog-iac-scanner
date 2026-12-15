# A metric query whose return_data is false, which no expression of the alarm
# reads, is not what the alarm watches: the alarm watches the expression.
package conformance

import data.datadog.scoped

pass if {
	f := input.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]
	scoped.links(f, "in", "aws_cloudwatch_metric_alarm", ["metric_query"]) == {"linked": set(), "candidates": set()}
}
