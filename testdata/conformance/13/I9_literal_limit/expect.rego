# A literal that more instances have than unit.MaxLiteralTargets gives no
# candidate, so that the edges of a unit grow with its instances, not with
# their square: its path is open, and the link unknown, never absent. A
# reference to one of them is certain to it still.
package conformance

import data.datadog.scoped

v := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.v"]

pass if {
	scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": set()}
	r := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.r"]
	scoped.links(r, "out", "aws_s3_bucket", ["bucket"]) == {"linked": {"aws_s3_bucket.b[0]"}}
	scoped.links(input.resources.aws_s3_bucket["aws_s3_bucket.b[1]"], "in", "aws_s3_bucket_versioning", ["bucket"]) == {"linked": set()}
}
