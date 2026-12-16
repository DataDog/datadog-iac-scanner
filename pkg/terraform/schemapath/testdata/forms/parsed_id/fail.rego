package datadog

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	startswith(r.id, "aws_s3_bucket.logs") # want: parsed_id
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	parts := split(r.id, ".") # want: parsed_id
	parts[1] == "logs"
}
