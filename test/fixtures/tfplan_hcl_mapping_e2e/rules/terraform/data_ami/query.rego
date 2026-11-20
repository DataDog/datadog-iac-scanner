package datadog

DatadogPolicy contains result if {
	d := input.document[i].data.aws_ami[name]
	d.most_recent == true
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_ami",
		"resourceName": name,
		"searchKey": sprintf("data.aws_ami[%s].most_recent", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "pinned",
		"keyActualValue": "most_recent",
	}
}
