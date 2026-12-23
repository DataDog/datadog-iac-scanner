package datadog

import rego.v1

# A log metric filter whose pattern the parser read into a _dd_filter_expr tree
# and that compares $.eventName with no CreateVpc, on the documents of the
# legacy contract. Like the CloudWatch rules of the default ruleset, it reads
# only a pattern that parses: one that does not stays a string and is skipped.
DatadogPolicy contains result if {
	filter := input.document[i].resource.aws_cloudwatch_log_metric_filter[name]
	json.is_valid(filter.pattern)
	tree := json.unmarshal(filter.pattern)._dd_filter_expr
	not matches_create_vpc(tree)

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_cloudwatch_log_metric_filter",
		"resourceName": name,
		"searchKey": sprintf("aws_cloudwatch_log_metric_filter[%s].pattern", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "pattern matches $.eventName = CreateVpc",
		"keyActualValue": "pattern does not match $.eventName = CreateVpc",
	}
}

matches_create_vpc(tree) if {
	walk(tree, [_, node])
	node._selector == "$.eventName"
	node._op == "="
	node._value == "CreateVpc"
}
