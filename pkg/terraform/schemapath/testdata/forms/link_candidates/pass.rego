package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	not p.id in l.candidates
	some q in l.linked
	q == p.id
}
