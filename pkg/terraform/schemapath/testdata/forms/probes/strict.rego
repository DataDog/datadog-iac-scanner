package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# Raw attrs that hold a collection compared with a collection, a certain one
# included: the raw one may lack its unknown members.
results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.tags == dd.value(b, "attrs", ["tags_all"]) # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

_want := json.unmarshal(`{"env": "prod"}`)

results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.tags == _want # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	w := object.union({}, {"env": "prod"})
	b.attrs.tags == w # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# Raw attrs passed to a builtin whose parameter is not a scalar.
results contains result if {
	some b in input.resources.aws_s3_bucket
	acl := dd.value(b, "attrs", ["acl"])
	strings.replace_n(b.attrs.tags, acl) == acl # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# A resource a function returns, iterated by its keys.
_pick(x) := x

results contains result if {
	some b in input.resources.aws_s3_bucket
	q := _pick(b)
	some k, v in q # want: schema_path
	k == "_unknowns"
	v.attrs # want: payload_read
	result := dd_output.format(b, [], null)
}

# An else whose value is not a constant stands for an unknown too.
_name(r) := n if {
	n := dd.value(r, "attrs", ["bucket"])
} else := r.id

results contains result if {
	some b in input.resources.aws_s3_bucket
	_name(b) == "logs" # want: unknown_value
	result := dd_output.format(b, [], null)
}
