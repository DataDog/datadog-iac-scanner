package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# The controls of the review: a raw value compared with a scalar or a strict
# term, a comparison compared to false where it is made, a fallback compared
# to another constant, a not x in written out, which OPA leaves undefined
# when a member is, and counts of value(…) and keys(…), which are exact.
_acl(r) := v if {
	v := dd.value(r, "attrs", ["acl"])
} else := "unset"

results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.acl == "private"
	b.attrs.acl == dd.value(b, "attrs", ["acl"])
	b.attrs.acl in {"private", "public-read"}
	listed := "prod" in dd.value(b, "attrs", ["tags"])
	listed == false
	v := _acl(b)
	v == "private"
	_acl(b) in {"private", "public-read"}
	not "private" in {b.attrs.acl}
	not "private" in {dd.value(b, "attrs", ["acl"])}
	count(dd.value(b, "attrs", ["tags"])) < 2
	count(dd.keys(b, "attrs", ["tags"])) == 0
	dd.value(b, "attrs", ["to_port"]) - dd.value(b, "attrs", ["from_port"]) > 255
	result := dd_output.format(b, ["acl"], null)
}

# A destructured element, ids written out, and a difference of numbers.
_pairs(r) := {[k, v] | some k, v in dd.value(r, "attrs", ["tags"])}

_ids contains [r.id, r.type] if some r in input.resources.aws_s3_bucket

results contains result if {
	some b in input.resources.aws_s3_bucket
	some [k, v] in _pairs(b)
	lower(k) == "env"
	upper(v) == "PROD"
	[b.id, b.type] in _ids
	abs(b.attrs.to_port - b.attrs.from_port) > 255 # want: unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# known_but lacks only the unknown members at a key it ignores: a read of
# another key, and its members, are exact.
results contains result if {
	some b in input.resources.aws_s3_bucket
	tags := dd.known_but(b, "attrs", ["tags"], {"env"})
	tags.owner == "me"
	object.get(tags, "owner", "none") != "you"
	some k, v in tags
	k != "team"
	v == "prod"
	result := dd_output.format(b, ["tags"], null)
}

# A member of known_but asserted an array lacks no element.
results contains result if {
	some b in input.resources.aws_s3_bucket
	tags := dd.known_but(b, "attrs", ["tags"], {"env"})
	some _, values in tags
	is_array(values)
	every v in values {
		v != "x"
	}
	result := dd_output.format(b, ["tags"], null)
}
