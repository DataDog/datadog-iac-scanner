package datadog

import data.generic.common as common_lib

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_s3_bucket_acl
	not common_lib.valid_key(r, "acl")
	not common_lib.valid_key(r, "access_control_policy")
	result := {
		"documentId": doc.id,
		"resourceType": "aws_s3_bucket_acl",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket_acl[%s]", [name]),
		"remediation": "acl = \"private\"",
		"remediationType": "addition",
	}
}
