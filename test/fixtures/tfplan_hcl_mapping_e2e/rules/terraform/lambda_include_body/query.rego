package datadog

import rego.v1

# Written for the plan document, which lists a single block as a one-element list: the HCL
# document's object for it is not read.
DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_cloudfront_distribution[name]
	some k, behavior in resource.default_cache_behavior
	some j, association in behavior.lambda_function_association
	association.include_body == true

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_cloudfront_distribution",
		"resourceName": name,
		"searchKey": sprintf("aws_cloudfront_distribution[%s].default_cache_behavior[%d].lambda_function_association[%d].event_type", [name, k, j]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "include_body is false",
		"keyActualValue": "include_body is true",
	}
}
