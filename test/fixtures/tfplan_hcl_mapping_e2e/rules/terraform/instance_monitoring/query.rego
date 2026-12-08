package datadog

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_instance[name]
	not resource.monitoring == true
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_instance",
		"resourceName": name,
		"searchKey": sprintf("aws_instance[%s]", [name]),
		"issueType": "MissingAttribute",
		"keyExpectedValue": "monitoring true",
		"keyActualValue": "monitoring missing",
	}
}
