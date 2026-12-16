package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).candidates # want: link_candidates
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	some i, p in l.candidates # want: link_candidates
	[i, p]
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	p := l.candidates[_] # want: link_candidates
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	l := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"])
	ps := {p | some p in l.candidates} # want: link_candidates
	ps
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every p in dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).linked { # want: link_candidates unknown_value
		p
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).candidates
	some p in cands # want: link_candidates
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).candidates
	targets = cands
	p := targets[_] # want: link_candidates
	p
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	linked := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).linked
	every p in linked { # want: link_candidates unknown_value
		p
	}
}
