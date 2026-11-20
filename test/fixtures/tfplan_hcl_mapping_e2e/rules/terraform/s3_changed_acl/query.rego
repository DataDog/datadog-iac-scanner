package datadog

# A deposed object shares its resource's address, and a resource the plan deletes is in no other
# section: the finding names its change by position.
DatadogPolicy contains result if {
	change := input.document[i].resource_changes[j]
	change.type == "aws_s3_bucket"
	by_position(change)
	change.change.before.acl == "public-read-write"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": change.name,
		"searchKey": sprintf("resource_changes[%d].change.before.acl", [j]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl was not public-read-write",
		"keyActualValue": "acl was public-read-write",
	}
}

# Any other current object is named by its address, the only one a resource the plan forgets has.
DatadogPolicy contains result if {
	change := input.document[i].resource_changes[_]
	change.type == "aws_s3_bucket"
	not by_position(change)
	change.change.before.acl == "public-read-write"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": change.name,
		"searchKey": sprintf("address={{%s}}.change.before.acl", [change.address]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl was not public-read-write",
		"keyActualValue": "acl was public-read-write",
	}
}

by_position(change) if change.deposed

by_position(change) if change.change.actions == ["delete"]
