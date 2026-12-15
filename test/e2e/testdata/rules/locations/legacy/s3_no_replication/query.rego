package datadog

import data.generic.common as common_lib

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_s3_bucket
	not common_lib.valid_key(r, "replication_configuration")
	result := {
		"documentId": doc.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s]", [name]),
		"remediation": "replication_configuration {}",
		"remediationType": "addition",
	}
}
