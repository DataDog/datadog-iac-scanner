package datadog

import rego.v1

# A bucket ACL that lets anyone read, on the documents of the legacy contract.
DatadogPolicy contains result if {
	acl := input.document[i].resource.aws_s3_bucket_acl[name]
	acl.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket_acl",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket_acl[%s].acl", [name]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl is private",
		"keyActualValue": "acl is public-read",
	}
}
