# depends_on orders the read of the data source and sets none of its values:
# a value read from it refers to it, and not to the bucket it depends on, in
# the configuration and in the plan.
package conformance

import data.datadog.scoped

pass if {
	v := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.v"]
	scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": set(), "candidates": set()}
	"data.aws_s3_bucket.d" in scoped.links(v, "out", "data.aws_s3_bucket", ["bucket"]).candidates
	b := input.resources.aws_s3_bucket["aws_s3_bucket.b"]
	scoped.links(b, "in", "aws_s3_bucket_versioning", ["bucket"]) == {"linked": set(), "candidates": set()}
}
