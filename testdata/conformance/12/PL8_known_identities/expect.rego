# A reference whose value the plan knows is certain to the one instance it
# references that has the value, by any of the attributes that identify it,
# whatever the referrer's own id is.
package conformance

import data.datadog.scoped

direct := input.resources.aws_iam_role_policy_attachment["aws_iam_role_policy_attachment.direct"]

v := input.resources.aws_s3_bucket_versioning["aws_s3_bucket_versioning.v"]

pass if {
	scoped.links(direct, "out", "aws_iam_role", ["role"]) == {"linked": {"aws_iam_role.r"}, "candidates": {"aws_iam_role.r"}}
	scoped.links(v, "out", "aws_s3_bucket", ["bucket"]) == {"linked": {"aws_s3_bucket.b"}, "candidates": {"aws_s3_bucket.b"}}
}
