package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# input bound to a variable, then read at a key that is not a literal.
results contains result if {
	inp := input # want: payload_read
	some b in inp.resources.aws_s3_bucket
	k := concat("", ["at", "trs"])
	b[k].acl == "public-read"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	rs := input.resources # want: payload_read
	some b in rs.aws_s3_bucket
	result := dd_output.format(b, ["acl"], null)
}

# walk over input or a resource reaches the internal fields.
results contains result if {
	some b in input.resources.aws_s3_bucket
	walk(input, [["_incomplete"], v]) # want: payload_read
	v == true
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	walk(b, [p, _]) # want: schema_path
	p[0] == "_unknowns"
	result := dd_output.format(b, ["acl"], null)
}

# A resource passed to a builtin, which reads all of its fields.
results contains result if {
	some b in input.resources.aws_s3_bucket
	contains(json.marshal(b), "_unknowns") # want: schema_path unknown_value
	"_open" in object.keys(b) # want: schema_path unknown_value
	result := dd_output.format(b, ["acl"], null)
}
