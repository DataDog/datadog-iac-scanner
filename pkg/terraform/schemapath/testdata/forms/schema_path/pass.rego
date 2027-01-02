package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["versioning", 0, "enabled"])
	dd.absent(r, "attrs", ["logging"])
	dd.keys(r, "attrs", ["tags"])
	dd.value(r, "attrs", ["tags", "Name"])
	some i in dd.some_keys(r, "attrs", ["versioning"])
	dd.value(r, "attrs", ["versioning", i, "enabled"])
	some key, _ in dd.some_keys(r, "attrs", ["tags"])
	dd.value(r, "attrs", ["tags", key])
	dd.value(r, "computed", ["policy_doc", "Statement"])
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(dd.links(r, "out", "aws_kms_key", ["server_side_encryption_configuration", "rule", "apply_server_side_encryption_by_default", "kms_master_key_id"]).certain) > 0
	count(dd.links(r, "in", "aws_s3_bucket_policy", ["bucket"]).possible) == 0
	count(dd.links(r, "in", "*", ["bucket"]).possible) == 0
}

# Pseudo types with a dynamic value are not checked under it.
results contains v.id if {
	some v in input.resources["terraform.variable"]
	dd.value(v, "attrs", ["default", "nested", "key"])
}

results contains "x" if {
	buckets := [r.id | some r in input.resources.aws_s3_bucket; dd.value(r, "attrs", ["bucket"])]
	amis := [r.id | some r in input.resources.aws_instance; dd.value(r, "attrs", ["ami"])]
	ids := {r.id | some r in input.resources.aws_instance; dd.value(r, "attrs", ["ami"])}
	every r in input.resources.aws_s3_bucket { # want: unknown_value
		dd.value(r, "attrs", ["bucket"])
	}
	(count(buckets) + count(amis)) + count(ids) > 0 # want: unknown_value
}

# A function no rule calls has no read to check: its parameter is bound at
# each call site.
_uncalled(x) if dd.value(x, "attrs", ["anything"])

# A helper of values reads fields of several shapes: a field the value it is
# passed lacks is absent, not a typo, when another value passed there has it.
results contains r.id if {
	some r in input.resources.aws_security_group
	some ing in dd.value(r, "attrs", ["ingress"])
	_allows(ing)
}

results contains n.id if {
	some n in input.resources.aws_network_acl
	some ing in dd.value(n, "attrs", ["ingress"])
	_allows(ing)
}

_allows(rule) if not rule.action # want: unknown_value
