package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some o in input.resources.aws_s3_bucket
	r.id != o.id
	r.type != "aws_s3_bucket_acl"
	name := sprintf("%s", [r.id])
	name != "aws_s3_bucket.logs"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(r.attrs.grant) > 0 # want: payload_read
	0 < count(dd.value(r, "attrs", ["cors_rule"]))
	dd.value(r, "attrs", ["acl"]) == "public-read"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	limits := {"max": 3}
	object.get(limits, "max", 0) != 2
	count(limits) == 1
}

results contains r.id if {
	some r in input.resources.aws_instance
	_other(r)
	l := dd.links(r, "out", "aws_subnet", ["subnet_id"])
	every c in l.possible {
		c != r.id
	}
}

_other(res) if res.type != "aws_eip"

_no_grants := []

_no_tags := {}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["grant"]) == []
	{} == dd.value(r, "attrs", ["tags"])
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["grant"]) == _no_grants
	_no_tags == dd.value(r, "attrs", ["tags"])
}

# The count of a value, or of keys, is exact: each is undefined unless all of
# it is known.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(dd.value(r, "attrs", ["grant"])) >= 1
	count(dd.value(r, "attrs", ["tags"])) < 2
	count(dd.keys(r, "attrs", ["tags"])) == 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["acl"]) != "private"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	acl := lower(dd.value(r, "attrs", ["acl"]))
	acl != "private"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	tags := dd.value(r, "attrs", ["tags"])
	tags == set()
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	grants := dd.value(r, "attrs", ["grant"])
	grants == []
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["tags"]) == null
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.acl != "private" # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	read := r.attrs.acl # want: payload_read
	acl := read
	acl != "private" # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_acl(r) != "private" # want: payload_read unknown_value
}

_acl(r) := r.attrs.acl

# An element of a raw list that is a string is not the null of an unknown one.
results contains r.id if {
	some r in input.resources.aws_security_group
	some ing in r.attrs.ingress # want: payload_read
	some c in ing.cidr_blocks
	is_string(c)
	c != "10.0.0.0/8" # want: unknown_value
	type_name(c) == "string"
}
