package datadog

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	r.id == p.id
	startswith(r.attrs.bucket, "logs-") # want: payload_read
}
