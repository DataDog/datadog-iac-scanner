package datadog

DatadogPolicy contains result if {
	some doc in input.document
	some name, r in doc.resource.aws_ebs_volume
	r.encrypted == false
	result := {
		"documentId": doc.id,
		"resourceType": "aws_ebs_volume",
		"resourceName": name,
		"searchKey": sprintf("aws_ebs_volume[%s].encrypted", [name]),
		"remediation": json.marshal({"before": "false", "after": "true"}),
		"remediationType": "replacement",
	}
}
