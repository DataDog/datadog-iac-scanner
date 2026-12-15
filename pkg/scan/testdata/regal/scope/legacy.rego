package datadog

# A DatadogPolicy rule does not declare the scoped contract, so none of the
# results rules apply to it.
DatadogPolicy contains result if {
	some doc in input.document
	some resource in doc.resource.aws_s3_bucket
	not resource.versioning
	resource.acl != "private"
	count(resource.grant) == 0
	object.get(resource, "_meta", null) == null
	startswith(doc.id, "x")
	result := {
		"documentId": doc.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": "n",
		"searchKey": "s",
	}
}
