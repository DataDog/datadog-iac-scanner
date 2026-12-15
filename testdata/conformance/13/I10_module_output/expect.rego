# A module output carries the references of its value, and so does a foreign
# key: the bucket of the versioning is the id of the bucket the logging
# configuration names, whatever that id is at apply. The logging configuration
# itself is a candidate: its bucket is configured, so only the bucket's id has
# a sentinel to prove the value flows from it.
package conformance

import data.datadog.scoped

l := input.resources.aws_s3_bucket_logging["aws_s3_bucket_logging.l"]

v := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.v"]

pass if {
	scoped.links(l, "out", "aws_s3_bucket", ["target_bucket"]).linked == {"module.m.aws_s3_bucket.logs"}
	scoped.links(l, "out", "aws_s3_bucket", ["bucket"]).linked == {"aws_s3_bucket.b"}
	scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": {"aws_s3_bucket.b"}, "candidates": {"aws_s3_bucket.b"}}
	scoped.links(v, "out", "aws_s3_bucket_logging", ["bucket"]) == {"linked": set(), "candidates": {"aws_s3_bucket_logging.l"}}
}
