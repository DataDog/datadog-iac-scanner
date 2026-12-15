# A value read from an unknown variable is open: it may refer to any bucket,
# also when it derives from the id of a bucket too, so the links of its path
# have no candidates, and the bucket's in-links are unknown. A value read from
# the id of a bucket is certain to it.
package conformance

import data.datadog.scoped

b := input.resources.aws_s3_bucket["aws_s3_bucket.b"]

from_variable := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.from_variable"]

either := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.either"]

from_id := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.from_id"]

pass if {
	every v in [from_variable, either] {
		scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": set()}
	}
	scoped.links(from_id, "out", "aws_s3_bucket", ["bucket"]) == {"linked": {"aws_s3_bucket.b"}, "candidates": {"aws_s3_bucket.b"}}
	scoped.links(b, "in", "aws_s3_bucket_versioning", ["bucket"]) == {"linked": {"aws_s3_bucket_versioning.from_id"}}
	count(scoped.links(b, "in", "aws_s3_bucket_versioning", ["expected_bucket_owner"]).candidates) == 0
}
