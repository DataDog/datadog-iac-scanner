package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r.type == "aws_s3_bucket"
	r.attrs.acl == "public-read" # want: payload_read
	_public(r)
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.absent(r, "attrs", ["logging"])
	some rule in r.attrs.server_side_encryption_configuration # want: payload_read
	rule.apply_server_side_encryption_by_default
}

_public(r) if dd.value(r, "attrs", ["acl"]) == "public-read-write"

results contains r.id if {
	some t in {"aws_instance"}
	some r in input.resources[t]
	some key, value in r.attrs.tags # want: payload_read
	startswith(r.attrs.tags[key], "x") # want: payload_read
	value
	some i, tag in object.keys(dd.value(r, "attrs", ["tags"]))
	[i, tag]
}

# input.resources iterated by type: each element is the resources of a type.
results contains r.id if {
	some rs in input.resources
	some r in rs
	some t, others in input.resources
	some id, _ in others
	id == r.id
	startswith(t, "aws_")
}
