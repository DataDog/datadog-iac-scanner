package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	not p.id in l.possible
	some q in l.certain
	q == p.id
}

# A path whose steps are constants, through a loop, a parameter or a join of
# constants, names the attributes it reads.
results contains r.id if {
	some r in input.resources.aws_instance
	some attr in {"security_groups", "vpc_security_group_ids"}
	count(dd.links(r, "out", "aws_security_group", [attr]).certain) > 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_linked(r, "buck")
}

_linked(r, stem) if count(dd.links(r, "in", "aws_s3_bucket_policy", [concat("", [stem, "et"])]).certain) > 0
