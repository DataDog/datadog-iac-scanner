package datadog

# A deposed object is named by its deposed key, the field that sets it apart from the live object
# at its address.
DatadogPolicy contains result if {
	change := input.document[i].resource_changes[_]
	change.type == "aws_s3_bucket"
	change.deposed
	change.change.before.acl == "public-read-write"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": change.name,
		"searchKey": sprintf("deposed={{%s}}.change.before.acl", [change.deposed]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl was not public-read-write",
		"keyActualValue": "acl was public-read-write",
	}
}
