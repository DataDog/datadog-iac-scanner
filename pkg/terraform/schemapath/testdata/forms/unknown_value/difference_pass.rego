package datadog

import data.datadog.scoped as dd

# A set difference against a set that misses no member: a constant, the
# possible links of closed links, or a known value.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	count({acl} - {"private", "log-delivery-write"}) > 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := dd.value(r, "attrs", ["acl"])
	count({acl} - _private_acls) > 0
}

_private_acls := {"private", "log-delivery-write"}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := lower(dd.value(r, "attrs", ["acl"]))
	private := {"private"}
	some _ in ({acl} - private)
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	cands := dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible
	count({p.id} - cands) > 0
}

# Undefined when the links are open: OPA evaluates the operands of a call
# before the call.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some p in input.resources.aws_s3_bucket_policy
	count({p.id} - dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible) > 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(_required_tags - dd.keys(r, "attrs", ["tags"])) > 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	grants := dd.value(r, "attrs", ["grantees"])
	count({"owner"} - grants) > 0
}

_required_tags := {"owner"} | {"team"}

# A difference of numbers.
results contains r.id if {
	some r in input.resources.aws_security_group_rule
	dd.value(r, "attrs", ["to_port"]) - dd.value(r, "attrs", ["from_port"]) > 255
}

# A set written out has every member it is written with, or is undefined when
# one of them is.
results contains a.id if {
	some a in input.resources.aws_s3_bucket
	some b in input.resources.aws_s3_bucket
	count({dd.value(a, "attrs", ["acl"])} - {lower(dd.value(b, "attrs", ["acl"]))}) > 0
}
