package datadog

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_instance[name]
	resource.monitoring == false
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_instance",
		"resourceName": name,
		"searchKey": sprintf("aws_instance[%s].monitoring", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "monitoring true",
		"keyActualValue": "monitoring false",
	}
}
