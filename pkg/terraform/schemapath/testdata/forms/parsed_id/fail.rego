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

# An id bound to a variable, the address a resource is keyed by, and a string
# built from an id are ids too.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	id := r.id
	startswith(id, "aws_s3_bucket.logs") # want: parsed_id
}

results contains addr if {
	some addr, _ in input.resources.aws_s3_bucket
	regex.match(`\[0\]$`, addr) # want: parsed_id
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	contains(sprintf("%s.x", [r.id]), "logs") # want: parsed_id
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	r.id == p.id
	startswith(r.attrs.bucket, "logs-") # want: payload_read
}
