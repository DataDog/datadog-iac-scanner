package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# A function whose else or default gives a value other than false, compared
# to that value: f(b) == "unset" is true when the acl is unknown.
f(r) := v if {
	v := dd.value(r, "attrs", ["acl"])
} else := "unset"

results contains result if {
	some b in input.resources.aws_s3_bucket
	f(b) == "unset" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

default g(_) := "unset"

g(r) := v if {
	v := dd.value(r, "attrs", ["acl"])
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	g(b) == "unset" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

h(r) := 1 if {
	dd.value(r, "attrs", ["acl"]) == "private"
} else := 0

results contains result if {
	some b in input.resources.aws_s3_bucket
	h(b) == 0 # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# Compared to another constant, a fallback asks what the value is.
results contains result if {
	some b in input.resources.aws_s3_bucket
	f(b) == "public-read"
	g(b) in {"public-read", "public-read-write"}
	h(b) == 1
	result := dd_output.format(b, ["acl"], null)
}

# An aggregate over a comprehension that reads resources: empty when the acl
# is unknown.
results contains result if {
	some b in input.resources.aws_s3_bucket
	sum([1 | dd.value(b, "attrs", ["acl"]) == "private"]) == 0 # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	concat("", ["x" | dd.value(b, "attrs", ["acl"]) == "private"]) == "" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	max(array.concat([0], [1 | dd.value(b, "attrs", ["acl"]) == "private"])) == 0 # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	json.marshal([1 | dd.value(b, "attrs", ["acl"]) == "private"]) == "[]" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	o := {"k": 1 | dd.value(b, "attrs", ["acl"]) == "private"}
	object.keys(o) == set() # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	sprintf("%v", [[1 | dd.value(b, "attrs", ["acl"]) == "private"]]) == "[]" # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	product([0 | dd.value(b, "attrs", ["acl"]) == "private"]) == 1 # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	vs := [v | v := dd.value(b, "attrs", ["acl"])]
	vs == ["x"] # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# A count held by a function compared other than > 0.
_acl_count(r) := count([1 | dd.value(r, "attrs", ["acl"]) == "private"])

results contains result if {
	some b in input.resources.aws_s3_bucket
	_acl_count(b) == 0 # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}

# A comparison used as a key or an element: false when its operand is
# unknown.
results contains result if {
	some b in input.resources.aws_s3_bucket
	r := {true: "set", false: "unset"}[dd.value(b, "attrs", ["acl"]) == "private"] # want: unknown_value
	r == "unset"
	result := dd_output.format(b, ["acl"], null)
}

results contains result if {
	some b in input.resources.aws_s3_bucket
	m := [dd.value(b, "attrs", ["acl"]) == "private"] # want: unknown_value
	m == [false]
	result := dd_output.format(b, ["acl"], null)
}

# Each kind where it may be used.
results contains result if {
	some b in input.resources.aws_s3_bucket
	acls := [a | some a in b.attrs.grant] # want: payload_read
	some a in acls
	a.permission == "READ"
	count(acls) > 0
	"x" in acls
	n := count(acls)
	n > 0
	name := concat("-", [dd.value(b, "attrs", ["bucket"]), "logs"])
	name == "x-logs"
	every k in dd.keys(b, "attrs", ["tags"]) {
		dd.value(b, "attrs", array.concat(["tags"], [k])) == "x"
	}
	some k, _ in b.attrs.tags # want: payload_read
	sprintf("%s", [k]) == "owner"
	startswith(b.attrs.bucket, "logs-") # want: payload_read
	ok := dd.value(b, "attrs", ["acl"]) == "private"
	ok == true
	result := dd_output.format(b, ["acl"], null)
}

# The members of a constant that pass a test, compared to all of them; a
# complete comprehension; concat over strings written out; the elements of a
# comprehension over certain targets, which are ids.
_fields := ["acl", "bucket"]

_all_fields := {f | some f in _fields}

results contains result if {
	some b in input.resources.aws_s3_bucket
	{f | some f in _fields; dd.absent(b, "attrs", [f])} == _all_fields # want: unknown_value
	{m | some m in dd.value(b, "attrs", ["methods"]); m in {"GET", "PUT"}} == {"GET", "PUT"} # want: unknown_value
	concat("-", [b.attrs.bucket, "logs"]) == "x-logs" # want: payload_read unknown_value
	ids := {id | some id in dd.links(b, "in", "aws_s3_bucket_policy", ["bucket"]).certain}
	some id in ids
	sprintf("id:%s", [id]) == "id:x"
	parts := [to_number(p) | some p in split(dd.value(b, "attrs", ["version"]), ".")]
	parts[count(parts) - 1] > 2 # want: unknown_value
	result := dd_output.format(b, [_where(b)], null)
}

# A builtin over a string of raw attrs, and the length of a string.
results contains result if {
	some c in input.resources.aws_acm_certificate
	body := c.attrs.certificate_body # want: payload_read
	is_string(body)
	some cert in crypto.x509.parse_certificates(body)
	n_bits := count(format_int(cert.PublicKey.N, 2))
	ceil(n_bits / 8) < 256
	result := dd_output.format(c, ["certificate_body"], null)
}

_where(r) := "acl" if {
	dd.value(r, "attrs", ["acl"]) == "private"
} else := "bucket"

# The members that pass a test compared to a set that is not all of them.
results contains result if {
	some b in input.resources.aws_s3_bucket
	{f | some f in _fields; dd.absent(b, "attrs", [f])} == {"acl"} # want: unknown_value
	result := dd_output.format(b, [], null)
}

# An output argument compares the answer out of the gate's sight; a builtin
# over a count may turn one that grows into one that does not; a part of a
# finding holds what it is given.
results contains result if {
	some b in input.resources.aws_s3_bucket
	count([1 | dd.value(b, "attrs", ["acl"]) == "private"], 0) # want: unknown_value
	true = count([1 | dd.value(b, "attrs", ["acl"]) == "private"]) == 0 # want: unknown_value
	floor(count([1 | dd.value(b, "attrs", ["acl"]) == "private"])) == 0 # want: unknown_value
	dd_output.set([1 | dd.value(b, "attrs", ["acl"]) == "private"]) == dd_output.set([]) # want: unknown_value
	result := dd_output.format(b, ["acl"], null)
}
