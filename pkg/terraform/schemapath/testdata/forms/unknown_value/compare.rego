package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.grant == [] # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	{} == r.attrs.tags # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(r.attrs.grant) == 0 # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	2 < count(r.attrs.grant) # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	n := count(r.attrs.grant) # want: payload_read
	n == 1 # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	object.get(r.attrs, "acl", "private") == "public-read" # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	versioning := r.attrs.versioning[0] # want: payload_read
	object.get(versioning, "enabled", false) == false # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_instance
	n = count(r.attrs.ebs_block_device) # want: payload_read
	n == 0 # want: unknown_value
}

results contains r.id if {
	some r in input.resources.aws_instance
	device := r.attrs.root_block_device[0] # want: payload_read
	device.type != "gp2" # want: unknown_value
	device.id != "x" # want: unknown_value
}

_empty_list := []

_empty_object := {}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.grant == _empty_list # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_empty_object == r.attrs.tags # want: payload_read unknown_value
}

# An element of a list of strings may be the null of an unknown one.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.cors_rule[0].allowed_methods[0] != "GET" # want: payload_read unknown_value
}

# A null of a representative, which may stand for no instance, is not absent.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.attrs.policy == null # want: payload_read unknown_value
}

# A function checked for each class of its arguments: a raw collection equals
# a scalar soundly, not a collection.
_same(b, w) if b.attrs.tags == w # want: unknown_value

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	_same(r, lower(dd.value(r, "attrs", ["acl"]))) # want: payload_read
	_same(r, json.unmarshal(dd.value(r, "attrs", ["acl"])))
}

# A type test of an element of a raw list, which may be the null of an unknown
# one, unless it asserts a type a null has not.
results contains r.id if {
	some r in input.resources.aws_security_group
	some ing in r.attrs.ingress # want: payload_read
	some c in ing.cidr_blocks
	is_null(c)
	is_string(c) == false
	c != "10.0.0.0/8" # want: unknown_value
	type_name(c) == "null"
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(r.attrs.grant) > 0 # want: payload_read
	0 < count(dd.value(r, "attrs", ["cors_rule"]))
	dd.value(r, "attrs", ["acl"]) == "public-read"
}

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
