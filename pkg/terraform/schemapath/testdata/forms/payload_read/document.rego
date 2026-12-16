package datadog

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some doc in input.document # want: payload_read
	doc.id == r.id
}
