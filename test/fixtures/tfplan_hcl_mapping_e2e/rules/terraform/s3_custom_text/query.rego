package datadog

import data.generic.common as common_lib

DatadogPolicy contains result if {
	resource := input.document[i].resource.aws_s3_bucket[name]
	resource.acl == "public-read"
	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("bucket[%s]", [resource.bucket]),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "acl private",
		"keyActualValue": "acl public-read",
	}
}
