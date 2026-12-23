package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	r._unknowns.attrs.acl # want: payload_read
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	input._incomplete.types.aws_s3_bucket # want: payload_read
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	edges := object.get(r, "_edges", {}) # want: payload_read unknown_value schema_path
	edges.out
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	open := object.get(r, ["_open", "acl"], false) # want: payload_read unknown_value schema_path
	open
}

results contains r.id if {
	some r in input.resources.aws_instance
	k := "_unknowns"
	x := r[k] # want: payload_read
	count(x) > 0
}

results contains r.id if {
	some r in input.resources.aws_instance
	k := "_incomplete"
	input[k] # want: payload_read
}

results contains r.id if {
	some r in input.resources.aws_instance
	_field(r, "_edges") # want: payload_read
}

_field(res, name) := res[name]

results contains r.id if {
	some r in input.resources.aws_instance
	some key, field in r # want: schema_path
	startswith(key, "_")
	field
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	datadog_scoped_value(r, "attrs", ["acl"], {}) == "public-read" # want: payload_read unknown_value
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["acl"]) == "public-read" with dd.incomplete_types as {} # want: payload_read
}

# A function under data the gate does not follow, by its path or an import.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	data.datadog.helper.f(r) # want: payload_read
}
