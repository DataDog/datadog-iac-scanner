package datadog

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_s3_bucket
	r.replication_configuration.rules.destination.storage_class == "REDUCED_REDUNDANCY"
	result := {
		"documentId": doc.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s].replication_configuration.rules.destination.storage_class", [name]),
		"remediation": json.marshal({"before": "REDUCED_REDUNDANCY", "after": "STANDARD"}),
		"remediationType": "replacement",
	}
}
