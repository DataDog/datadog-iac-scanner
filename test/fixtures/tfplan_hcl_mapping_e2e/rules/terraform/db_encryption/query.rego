package datadog

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_db_instance[name]
	not resource.storage_encrypted == true
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_db_instance",
		"resourceName": name,
		"searchKey": sprintf("aws_db_instance[%s].storage_encrypted", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "storage_encrypted true",
		"keyActualValue": "storage_encrypted false",
	}
}
