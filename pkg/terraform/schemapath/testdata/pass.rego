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

# Types without a schema, pseudo types with a dynamic value and resources a
# rule does not bind to a type are not checked.
results contains n.id if {
	some n in input.resources.nifcloud_instance
	dd.value(n, "attrs", ["anything"])
	some v in input.resources["terraform.variable"]
	dd.value(v, "attrs", ["default", "nested", "key"])
	_reads(n)
}

_reads(r) if dd.value(r, "attrs", ["whatever"])

results contains r.id if {
	some r in input.resources.azapi_resource
	dd.value(r, "attrs", ["retry", "interval_seconds"])
	dd.value(r, "attrs", ["retry", "error_message_regex", 0])
}

results contains r.id if {
	some r in input.resources.aws_instance
	dd.value(r, "attrs", ["timeouts", 0, "create"])
}

results contains "x" if {
	buckets := [r.id | some r in input.resources.aws_s3_bucket; dd.value(r, "attrs", ["bucket"])]
	amis := [r.id | some r in input.resources.aws_instance; dd.value(r, "attrs", ["ami"])]
	ids := {r.id | some r in input.resources.aws_instance; dd.value(r, "attrs", ["ami"])}
	every r in input.resources.aws_s3_bucket {
		dd.value(r, "attrs", ["bucket"])
	}
	(count(buckets) + count(amis)) + count(ids) > 0
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", array.concat(["versioning", 0], ["enabled"]))
	p := ["acl"]
	dd.value(r, "attrs", p)
	dd.value(r, "attrs", _acl)
	_reads_logging(r)
}

_acl := ["acl"]

_reads_logging(b) if dd.value(b, "attrs", ["logging"])

# A function no rule calls has no read to check: its parameter is bound at
# each call site.
_uncalled(x) if dd.value(x, "attrs", ["anything"])

# A key and its value are read together: each type with its own field.
results contains r.id if {
	some rtype, field in _fields
	some r in input.resources[rtype]
	dd.value(r, "attrs", [field])
}

_fields := {"aws_s3_bucket": "acl", "aws_instance": "ami"}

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

_allows(rule) if not rule.action

# The instances of a type are its resources.
results contains r.id if {
	some r in dd.instances("aws_s3_bucket")
	dd.value(r, "attrs", ["acl"])
	every b in dd.instances("aws_s3_bucket") {
		dd.value(b, "attrs", ["bucket"])
	}
	buckets := dd.instances("aws_s3_bucket")
	some b in buckets
	dd.keys(b, "attrs", ["tags"])
}

results contains r.id if {
	some t in {"aws_lb", "aws_alb"}
	some r in dd.instances(t)
	dd.value(r, "attrs", ["name_prefix"])
}

# A key keys gives is any step.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every k in dd.keys(r, "attrs", ["tags"]) {
		dd.value(r, "attrs", ["tags", k])
	}
	every i in dd.keys(r, "attrs", ["grant"]) {
		dd.value(r, "attrs", ["grant", i, "permissions"])
	}
}

# The keys of a map, or the indexes of a block list, are not attributes.
results contains r.id if {
	some r in input.resources.aws_db_instance
	count(dd.keys(r, "attrs", ["tags"])) > 0
	count(dd.keys(r, "attrs", ["restore_to_point_in_time"])) > 0
}
