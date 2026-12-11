package datadog

import data.datadog.output as dd_output

results contains result if {
	some r in input.resources.aws_cloudfront_distribution
	some k, behavior in r.attrs.default_cache_behavior
	some j, association in behavior.lambda_function_association
	association.include_body == true
	result := dd_output.format(r, ["default_cache_behavior", k, "lambda_function_association", j, "event_type"], null)
}
