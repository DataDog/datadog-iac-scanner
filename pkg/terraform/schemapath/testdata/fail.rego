package datadog

import data.datadog.scoped as dd

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", ["versionin"]) # want: schema-path
	dd.value(r, "attrs", ["versioning", "enabled"]) # want: schema-path
	dd.absent(r, "attrs", ["bucket", 0]) # want: schema-path
	dd.starts_with(r, "attrs", ["buckets"], "logs-") # want: schema-path
	dd.value(r, "attrs", ["acll"]) # want: schema-path
	dd.value(r, "attrs", ["tags", 0]) # want: schema-path
	dd.value(r, "attrs", ["logging", "target_bucket"]) # want: schema-path
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	some rule in dd.value(r, "attrs", ["lifecycle_rule"])
	rule.enabledd # want: schema-path
	every g in dd.value(r, "attrs", ["grant"]) {
		g.permision # want: schema-path
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	count(dd.links(r, "out", "aws_kms_key", ["server_side_encryption_configuration", 0, "rule"]).certain) > 0 # want: schema-path
	count(dd.links(r, "in", "aws_s3_bucket_policy", ["buckett"]).possible) == 0 # want: schema-path
}

# A link path names attributes only: an index into a list is reported, and
# attrs itself has no elements.
results contains r.id if {
	some r in input.resources.aws_instance
	count(dd.links(r, "out", "aws_security_group", ["vpc_security_group_ids", 0]).certain) > 0 # want: schema-path
	dd.value(r, "attrs", [0]) # want: schema-path
}

results contains d.id if {
	some d in input.resources["data.aws_iam_policy_document"]
	dd.value(d, "attrs", ["statementt"]) # want: schema-path
}

results contains b.id if {
	buckets := input.resources.aws_s3_bucket
	some b in buckets
	dd.value(b, "attrs", ["policyy"]) # want: schema-path
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	versioning = dd.value(r, "attrs", ["versioning", 0])
	versioning.enabld # want: schema-path
}

# retry is a nested attribute: an object, with no index.
results contains r.id if {
	some r in input.resources.azapi_resource
	dd.value(r, "attrs", ["retry", "interval"]) # want: schema-path
	dd.value(r, "attrs", ["retry", 0]) # want: schema-path
}

# timeouts is a single block: an array of one in the payload, as every block.
results contains r.id if {
	some r in input.resources.aws_instance
	dd.value(r, "attrs", ["timeouts", "create"]) # want: schema-path
}

# Each comprehension binds its own r, so the ami of aws_instance is checked
# against aws_instance even though the next comprehension binds r again.
results contains "x" if {
	amis := [r.id | some r in input.resources.aws_instance; dd.value(r, "attrs", ["bucket"])] # want: schema-path
	buckets := [r.id | some r in input.resources.aws_s3_bucket; dd.value(r, "attrs", ["bucket"])]
	count(amis) + count(buckets) > 0
}

# A path array.concat joins, that a variable or a constant holds, and the
# reads of a function the rule calls with a resource, are checked as a
# literal path is; a read whose path the gate cannot follow is a problem.
results contains r.id if {
	some r in input.resources.aws_s3_bucket
	dd.value(r, "attrs", array.concat(["versioning", 0], ["enabld"])) # want: schema-path
	p := ["acll"]
	dd.value(r, "attrs", p) # want: schema-path
	dd.value(r, "attrs", _typo) # want: schema-path
	_reads_typo(r) # want: schema-path
	dd.value(r, "attrs", split("acl", ".")) # want: schema-path
}

_typo := ["policyy"]

_reads_typo(b) if dd.value(b, "attrs", ["loggin"])

# A constant object indexed by the type of a resource of any type is each of
# its values, read from the type its key names.
results contains r.id if {
	some resources in input.resources
	some r in resources
	dd.value(r, "attrs", _by_type[r.type]) # want: schema-path
}

_by_type := {"aws_s3_bucket": ["acl"], "aws_instance": ["amii"]}

# The elements of a partial set rule, destructured, hold what its rule binds.
_volumes contains [r, i] if {
	some r in input.resources.aws_instance
	some i in dd.some_keys(r, "attrs", ["ebs_block_device"])
}

results contains r.id if {
	some [r, i] in _volumes
	dd.value(r, "attrs", ["ebs_block_device", i, "snapshot_idd"]) # want: schema-path
}

# A read of a resource the scanner does not bind, or at a path it derives,
# cannot be followed.
results contains r.id if {
	some rs in input.resources
	some r in rs
	some c in dd.value(r, "computed", ["blocks"])
	dd.value(r, "attrs", c.path) # want: schema-path
}

# A field no value passed to a helper has is a typo.
results contains r.id if {
	some r in input.resources.aws_security_group
	some ing in dd.value(r, "attrs", ["ingress"])
	_allows_typo(ing) # want: schema-path
}

_allows_typo(rule) if not rule.actionn

# The instances of a type are its resources.
results contains r.id if {
	some r in dd.instances("aws_s3_bucket")
	dd.value(r, "attrs", ["acll"]) # want: schema-path
	dd.keys(r, "attrs", ["tag"]) # want: schema-path
	every b in dd.instances("aws_s3_bucket") {
		dd.value(b, "attrs", ["buckett"]) # want: schema-path
	}
}

results contains r.id if {
	some r in input.resources.aws_s3_bucket
	every i in dd.keys(r, "attrs", ["grant"]) {
		dd.value(r, "attrs", ["grant", i, "permision"]) # want: schema-path
	}
}

# A value of attrs that holds attributes, passed to a builtin, iterated by key
# or walked from the resource: the checker cannot tell which attribute is read.
results contains b.id if {
	some b in input.resources.aws_s3_bucket
	object.filter(dd.value(b, "attrs", []), ["acll"]).acll == "x" # want: schema-path
	json.patch(dd.value(b, "attrs", []), []).acll == "x" # want: schema-path
	a := object.union({}, dd.value(b, "attrs", [])) # want: schema-path
	a.acll == "x"
	object.get(b, ["attrs", "acll"], null) == "x" # want: schema-path
	json.marshal(dd.value(b, "attrs", ["versioning"])) == "[]" # want: schema-path
	walk(b, [["attrs", "acll"], v]) # want: schema-path
	v == "x"
	some k, w in dd.value(b, "attrs", []) # want: schema-path
	k == "acll"
	w == "x"
	some f in b # want: schema-path
	f == "x"
	some n in dd.value(b, "attrs", ["versioning", 0]) # want: schema-path
	n == "x"
}

# The keys of attrs or of a block say which attributes a configuration writes.
results contains r.id if {
	some r in input.resources.aws_db_instance
	not "deletion_protection" in dd.keys(r, "attrs", []) # want: schema-path
	ks := dd.keys(r, "attrs", ["restore_to_point_in_time", 0]) # want: schema-path
	count(ks) > 0
}

# A key of computed the scanner never derives for the type is never set.
results contains r.id if {
	some r in input.resources.aws_subnet
	dd.value(r, "computed", ["routes_to_internet_gateway"]) # want: schema-path
	dd.value(r, "computed", ["policy_doc"]) # want: schema-path
}

# A data source of tag blocks has no effective tags: derive gives them to the
# managed resource only.
results contains r.id if {
	some r in input.resources["data.aws_autoscaling_group"]
	dd.value(r, "computed", ["effective_tags"]) # want: schema-path
}
