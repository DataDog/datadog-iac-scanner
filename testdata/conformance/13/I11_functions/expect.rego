# A function of an id, try of it, or a condition on it, may give another value
# at apply than the id, though the second evaluation of the tracer could leave
# its sentinel as it is: each is a candidate of the bucket it reads, not of the
# other bucket, and none is certain.
package conformance

import data.datadog.scoped

lowered := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.lower"]

d := input.resources.terraform_data

b := {"linked": set(), "candidates": {"aws_s3_bucket.b"}}

pass if {
	scoped.links(lowered, "out", "aws_s3_bucket", ["bucket"]) == b
	every name in ["replace", "condition", "try"] {
		scoped.links(d[sprintf("terraform_data.%s", [name])], "out", "aws_s3_bucket", ["input"]) == b
	}
}
