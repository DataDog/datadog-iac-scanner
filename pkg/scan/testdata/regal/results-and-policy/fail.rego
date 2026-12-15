package datadog

results contains r.id if { # want: datadog/results-and-policy
	some r in input.resources.aws_s3_bucket
}

DatadogPolicy contains result if {
	some doc in input.document
	result := {
		"documentId": doc.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": "n",
		"searchKey": "s",
	}
}
