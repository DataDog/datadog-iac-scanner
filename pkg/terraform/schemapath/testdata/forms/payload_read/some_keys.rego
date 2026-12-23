package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

# attrs and computed are private to data.datadog.scoped, as the internal
# fields are: a rule reads them through its functions.
results contains dd_output.format(r, [], null) if {
	some r in input.resources.aws_security_group
	r.attrs.name == "x" # want: payload_read
	r.computed.effective_tags.env == "prod" # want: payload_read
	input.resources.aws_s3_bucket.b.attrs.acl == "private" # want: payload_read
	some i, _ in r.attrs.ingress # want: payload_read
	i == 0
}

results contains dd_output.format(r, [], null) if {
	some r in dd.instances("aws_security_group")
	x := r.attrs # want: payload_read
	x.name == "x"
}

# some_keys is only the domain of some k in or some k, _ in, and each value is
# read with the functions of the library.
results contains dd_output.format(r, ["ingress", i], null) if {
	some r in input.resources.aws_security_group
	some i in dd.some_keys(r, "attrs", ["ingress"])
	dd.value(r, "attrs", ["ingress", i, "from_port"]) == 22
	some j, _ in dd.some_keys(r, "attrs", ["ingress", i, "cidr_blocks"])
	dd.value(r, "attrs", ["ingress", i, "cidr_blocks", j]) == "0.0.0.0/0"
}

results contains dd_output.format(r, [], null) if {
	some r in input.resources.aws_security_group
	ks := dd.some_keys(r, "attrs", ["ingress"]) # want: payload_read
	count(ks) > 0
	count(dd.some_keys(r, "attrs", ["ingress"])) == 0 # want: payload_read unknown_value
	every i in dd.some_keys(r, "attrs", ["ingress"]) { # want: payload_read unknown_value
		dd.value(r, "attrs", ["ingress", i, "from_port"]) == 22
	}
	not dd.some_keys(r, "attrs", ["ingress"]) # want: payload_read unknown_value
	0 in dd.some_keys(r, "attrs", ["ingress"]) # want: payload_read
	some _, i in dd.some_keys(r, "attrs", ["ingress"]) # want: payload_read
	some k, v in dd.some_keys(r, "attrs", ["tags"]) # want: payload_read
	v == k
	n := [k | some k in dd.some_keys(r, "attrs", ["tags"])]
	m := {k | k := dd.some_keys(r, "attrs", ["tags"])[_]} # want: payload_read
	_count(dd.some_keys(r, "attrs", ["ingress"])) > i # want: payload_read unknown_value
	count(n) + count(m) > 0 # want: unknown_value
	dd.some_keys(r, "attrs", ["tags"], out) # want: payload_read unknown_value
	count(out) > 0
}

_count(s) := count(s)
