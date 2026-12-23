package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible # want: link_possible
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	some i, p in l.possible # want: link_possible
	[i, p]
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	p := l.possible[_] # want: link_possible
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	ps := {p | some p in l.possible} # want: link_possible
	ps
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every p in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).certain { # want: link_possible unknown_value
		p
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
	some p in cands # want: link_possible
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
	targets = cands
	p := targets[_] # want: link_possible
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	linked := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).certain
	every p in linked { # want: link_possible unknown_value
		p
	}
}

# A path built from a value may name any attribute.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(dd.links(r, "in", "aws_s3_bucket_policy", [sprintf("%s", ["bucket"])]).possible) == 0 # want: link_possible
}
