# An alarm watches the metrics of its own region: one that sets another
# region, or whose provider configuration does, watches none of the filter's.
package conformance

import data.datadog.scoped

pass if {
	f := input.resources.aws_cloudwatch_log_metric_filter["aws_cloudwatch_log_metric_filter.f"]
	scoped.links(f, "in", "aws_cloudwatch_metric_alarm", ["metric_name"]) == {"linked": set(), "candidates": set()}
}
