# A literal that many instances have is a candidate of each of them, whatever
# their number: the links are closed, and resolved when read, so that they
# grow with the instances, not with their square. A reference to one of them
# is certain to it still.
package conformance

import data.datadog.scoped

buckets := {sprintf("aws_s3_bucket.b[%d]", [i]) | some i in numbers.range(0, 8)}

pass if {
	v := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.v"]
	scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": set(), "candidates": buckets}
	r := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.r"]
	scoped.links(r, "out", "aws_s3_bucket", ["bucket"]).linked == {"aws_s3_bucket.b[0]"}
	b1 := input.resources.aws_s3_bucket["aws_s3_bucket.b[1]"]
	scoped.links(b1, "in", "aws_s3_bucket_versioning", ["bucket"]).linked == set()
	"aws_s3_bucket_versioning.v" in scoped.links(b1, "in", "aws_s3_bucket_versioning", ["bucket"]).candidates
}
