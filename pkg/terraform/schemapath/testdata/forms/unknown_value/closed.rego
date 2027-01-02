package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# A raw value compared with a collection: tags that lack an unknown key may
# equal the literal.
results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.tags == {"env": "prod"} # want: payload_read unknown_value
	object.union(b.attrs.tags, {}) == {"env": "prod"} # want: payload_read unknown_value
	b.attrs.tags in {{"env": "prod"}} # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# A membership as a value, copied before it is compared to false, or the value
# of a function of the module.
results contains result if {
	some b in input.resources.aws_s3_bucket
	m := "prod" in b.attrs.tags # want: payload_read
	c := m
	c == false # want: unknown_value
	result := dd_output.format(b, ["tags"], null)
}

_has_prod(r) := "prod" in r.attrs.tags

results contains result if {
	some b in input.resources.aws_s3_bucket
	_has_prod(b) == false # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# A fallback copied, wrapped or carried through two variables, and an else
# whose body reads resources.
_acl(r) := v if {
	v := dd.value(r, "attrs", ["acl"])
} else := "unset"

_wrapped(r) := _acl(r)

_carried(r) := w if {
	u := _acl(r)
	w := u
}

_guarded(r) := v if {
	v := dd.value(r, "attrs", ["acl"])
} else := "unset" if {
	r.attrs
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	v := _acl(b)
	v == "unset" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	v := _acl(b)
	v in {"unset"} # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	_wrapped(b) == "unset" # want: unknown_value
	_carried(b) == "unset" # want: unknown_value
	_guarded(b) == "unset" # want: payload_read unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# A fallback as a member of a collection or of a comprehension, which holds it
# when what the rule reads is unknown.
results contains result if {
	some b in input.resources.aws_s3_bucket
	"unset" in [_acl(b)] # want: unknown_value
	[_acl(b)] == ["unset"] # want: unknown_value
	"unset" in {n | n := _acl(b)} # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# A fallback of a function passed an object whose fields may be left out.
_acl_of(o) := v if {
	v := o.acl
} else := "unset"

results contains result if {
	some b in input.resources.aws_s3_bucket
	o := {f: v | some f in ["acl"]; v := dd.value(b, "attrs", [f])}
	_acl_of(o) == "unset" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# A count carried through two variables.
_n_prod(r) := n if {
	m := count({v | some v in r.attrs.tags; v == "prod"})
	n := m
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	_n_prod(b) == 0 # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# A difference of parameters, which may be sets.
_diff(a, s) := a - s # want: unknown_value

_seen(r) := {v | some v in r.attrs.tags}

results contains result if {
	some b in input.resources.aws_s3_bucket
	count(_diff({"prod"}, _seen(b))) > 0 # want: payload_read
	result := dd_output.format(b, ["tags"], null)
}

# Builtins that take a collection of strings.
results contains result if {
	some b in input.resources.aws_s3_bucket
	strings.any_prefix_match(b.attrs.tags, "prod") # want: payload_read unknown_value
	count(net.cidr_contains_matches(b.attrs.tags, "10.0.0.1")) > 0 # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}

# The controls of the review: a raw value compared with a scalar or a strict
# term, a comparison compared to false where it is made, a fallback compared
# to another constant, a not x in written out, which OPA leaves undefined
# when a member is, and counts of value(…) and keys(…), which are exact.
results contains result if {
	some b in input.resources.aws_s3_bucket
	b.attrs.acl == "private" # want: payload_read
	b.attrs.acl == dd.value(b, "attrs", ["acl"]) # want: payload_read unknown_value
	b.attrs.acl in {"private", "public-read"} # want: payload_read
	listed := "prod" in dd.value(b, "attrs", ["tags"])
	listed == false
	v := _acl(b)
	v == "private"
	_acl(b) in {"private", "public-read"}
	not "private" in {b.attrs.acl} # want: payload_read unknown_value
	not "private" in {dd.value(b, "attrs", ["acl"])}
	count(dd.value(b, "attrs", ["tags"])) < 2
	count(dd.keys(b, "attrs", ["tags"])) == 0
	dd.value(b, "attrs", ["to_port"]) - dd.value(b, "attrs", ["from_port"]) > 255 # want: schema_path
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
	abs(b.attrs.to_port - b.attrs.from_port) > 255 # want: payload_read unknown_value
	result := dd_output.format(b, ["tags"], null)
}
