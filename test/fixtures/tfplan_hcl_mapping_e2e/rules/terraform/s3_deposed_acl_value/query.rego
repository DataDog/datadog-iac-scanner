package datadog

# A rule naming the bucket and the prior value only its deposed object holds, not the object: the
# finding is on that object, the value's only holder.
DatadogPolicy contains result if {
	change := input.document[i].resource_changes[_]
	change.address == "aws_s3_bucket.b"
	change.change.before.acl == "public-read-write"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": "b",
		"searchKey": "acl={{public-read-write}}",
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl was not public-read-write",
		"keyActualValue": "acl was public-read-write",
	}
}
