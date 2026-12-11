package datadog.scoped_test

import rego.v1

import data.datadog.output as dd_output
import data.datadog.scoped as dd

test_dd_output_format if {
	res := {"id": "aws_s3_bucket.b"}
	got := dd_output.format(res, ["acl"], null)
	got == {"resource_id": "aws_s3_bucket.b", "path": ["acl"], "remediation": null}
}

test_blocks_normalizes_nested_paths if {
	res := {"attrs": {"settings": [{"backup_configuration": {"enabled": false}}]}}
	dd.blocks(res, ["settings", 0, "backup_configuration"]) == [{"enabled": false}]
	not dd.is_block_absent(res, ["settings", 0, "backup_configuration"])
}

test_is_absent_respects_unknowns if {
	dd.is_absent({"attrs": {}}, ["kms_key_id"])
	not dd.is_absent({"attrs": {}, "unknowns": {"kms_key_id": true}}, ["kms_key_id"])
	not dd.is_absent({"attrs": {}, "unknowns": {"_block": true}}, ["kms_key_id"])
}

# A unit the scanner could not read completely proves no absence.
test_absence_needs_a_complete_parse if {
	not dd.is_absent({"attrs": {}}, ["kms_key_id"]) with input as {"incomplete": {"parse": true}}
	not dd.is_block_absent({"attrs": {}}, ["logging"]) with input as {"incomplete": {"parse": true}}
	not dd.attr_or_default({"attrs": {}}, ["enabled"], false) with input as {"incomplete": {"parse": true}}
	dd.is_absent({"attrs": {}}, ["kms_key_id"]) with input as {"incomplete": {"parse": false}}
}

# A dynamic block with an unknown for_each is a block built from its content:
# it is present, and no block may be absent while it may exist.
test_is_block_absent_respects_unknown_ancestors if {
	dd.is_block_absent({"attrs": {}}, ["settings", 0, "backup_configuration"])

	# An empty block is present.
	not dd.is_block_absent({"attrs": {"metadata_options": [{}]}}, ["metadata_options"])
	not dd.is_block_absent({"attrs": {}, "unknowns": {"settings": true}}, ["settings", 0, "backup_configuration"])
	not dd.is_block_absent({"attrs": {"settings": [{}]}, "unknowns": {"settings": [{"backup_configuration": true}]}}, ["settings", 0, "backup_configuration"])
	count(dd.blocks({"attrs": {"rule": [{"port": 22}]}}, ["rule"])) == 1
}

test_unknown_namespaces_isolated if {
	res := {
		"attrs": {},
		"unknowns": {"tags": {"Env": true}},
		"computed_unknowns": {"effective_tags": {"Team": true}},
	}
	dd.has_unknown(res, "attrs", ["tags", "Env"])
	not dd.has_unknown(res, "attrs", ["tags", "Team"])
	dd.has_unknown(res, "computed", ["effective_tags", "Team"])
	not dd.has_unknown(res, "computed", ["effective_tags", "Env"])
	dd.has_unknown_under(res, "computed", ["effective_tags"])
}

test_has_unknown_flavours if {
	res := {"attrs": {"filter": [{"name": "owner-id"}, {}]}, "unknowns": {"filter": [{"values": true}]}}
	dd.has_unknown(res, "attrs", ["filter", 0, "values"])
	not dd.has_unknown(res, "attrs", ["filter", 0, "name"])
	not dd.has_unknown(res, "attrs", ["filter", 0])
	dd.has_unknown_under(res, "attrs", ["filter"])
	dd.has_unknown_under(res, "attrs", ["filter", 0])
	not dd.has_unknown_under(res, "attrs", ["filter", 1, "name"])
	not dd.has_unknown_under({"attrs": {}}, "attrs", ["filter"])
}

test_attr_or_default_respects_unknowns if {
	dd.attr_or_default({"attrs": {"ssl_mode": "require"}}, ["ssl_mode"], "none") == "require"
	dd.attr_or_default({"attrs": {}}, ["ssl_mode"], "none") == "none"

	# A null is an omitted argument in Terraform.
	dd.is_absent({"attrs": {"ebs_optimized": null}}, ["ebs_optimized"])
	dd.attr_or_default({"attrs": {"ebs_optimized": null}}, ["ebs_optimized"], "none") == "none"
	not dd.attr_or_default({"attrs": {}, "unknowns": {"ssl_mode": true}}, ["ssl_mode"], "none")
	not dd.attr_or_default({"attrs": {}, "unknowns": {"_block": true}}, ["ssl_mode"], "none")
	not dd.attr_or_default({"attrs": {"cidrs": [null, "0.0.0.0/0"]}, "unknowns": {"cidrs": [true, null]}}, ["cidrs", 0], "fallback")

	# A partly unknown value is not known.
	not dd.attr_or_default({"attrs": {"tags": {"Env": "prod"}}, "unknowns": {"tags": {"Team": true}}}, ["tags"], {})
	dd.attr_or_default({"attrs": {"tags": {"Env": "prod"}}, "unknowns": {"tags": {"Team": true}}}, ["tags", "Env"], "none") == "prod"
}

test_starts_with_and_ends_with_take_one_attribute if {
	res := {"attrs": {"name": "prod-bucket", "rule": [{"name": "x"}]}, "computed": {"string_templates": {"arn": {"prefix": "arn:", "suffix": "/*"}}}}
	dd.starts_with(res, ["name"], "prod")
	not dd.starts_with(res, ["name"], "dev")
	dd.ends_with(res, ["name"], "bucket")
	dd.starts_with(res, ["arn"], "arn:")
	dd.ends_with(res, ["arn"], "/*")
	not dd.starts_with(res, ["rule", 0, "name"], "x")
	not dd.ends_with(res, ["rule", 0, "name"], "x")
	not dd.starts_with(res, ["rule", "name"], "x")
}

test_walk_path_handles_object_form_singleton_blocks if {
	res := {"attrs": {"versioning": {"enabled": true}}}
	dd.attr_or_default(res, ["versioning", 0, "enabled"], false) == true
	not dd.is_absent(res, ["versioning", 0, "enabled"])
	dd.is_absent(res, ["versioning", 0, "mfa_delete"])
}

test_walk_path_preserves_array_indices_with_singleton_objects if {
	res := {
		"attrs": {"settings": [{"backup_configuration": {"enabled": true}}]},
		"unknowns": {"settings": [{"backup_configuration": {"point_in_time_recovery_enabled": true}}]},
	}
	dd.attr_or_default(res, ["settings", 0, "backup_configuration", 0, "enabled"], false) == true
	dd.has_unknown(res, "attrs", ["settings", 0, "backup_configuration", 0, "point_in_time_recovery_enabled"])
	not dd.is_absent(res, ["settings", 0, "backup_configuration", 0, "point_in_time_recovery_enabled"])
}

test_map_keys_counts_keys_with_unknown_values if {
	partial := {"attrs": {"tags": {"Env": "prod"}}, "unknowns": {"tags": {"Owner": true}}}
	dd.map_keys(partial, "attrs", ["tags"]) == {"Env", "Owner"}

	computed := {"computed": {"effective_tags": {"Env": "prod"}}, "computed_unknowns": {"effective_tags": {"Team": true}}}
	dd.map_keys(computed, "computed", ["effective_tags"]) == {"Env", "Team"}
	dd.map_keys(computed, "attrs", ["tags"]) == set()

	nested := {"attrs": {"spec": [{"selector": {"app": "web"}}]}}
	dd.map_keys(nested, "attrs", ["spec", 0, "selector"]) == {"app"}
}

test_map_keys_undefined_when_the_map_is_unknown if {
	not dd.map_keys({"attrs": {}, "unknowns": {"tags": true}}, "attrs", ["tags"])
	not dd.map_keys({"attrs": {}, "unknowns": {"_block": true}}, "attrs", ["tags"])
	not dd.map_keys({"attrs": {"spec": [{}]}, "unknowns": {"spec": true}}, "attrs", ["spec", 0, "selector"])
}

test_exists if {
	inp := {"resources": {"aws_s3_bucket": {"aws_s3_bucket.b": {"id": "aws_s3_bucket.b", "type": "aws_s3_bucket"}}}}
	dd.exists("aws_s3_bucket") == "present" with input as inp
	dd.exists("aws_kms_key") == "absent" with input as inp

	# A resource that exists counts, whatever else is incomplete.
	dd.exists("aws_s3_bucket") == "present" with input as object.union(inp, {"incomplete": {"types": {"aws_s3_bucket": true}}})

	# Otherwise, unknown when the unit may hold one it cannot see.
	dd.exists("aws_kms_key") == "unknown" with input as {"resources": {}, "incomplete": {"types": {"aws_kms_key": true}}}
	dd.exists("aws_kms_key") == "unknown" with input as {"resources": {}, "incomplete": {"parse": true}}
	dd.exists("aws_kms_key") == "absent" with input as {"resources": {}, "incomplete": {"types": {"aws_s3_bucket": true}}}

	# A module the scanner could not read may hold any type.
	dd.exists("aws_kms_key") == "unknown" with input as {"resources": {}, "incomplete": {"types": {"*": true}}}
}

test_linking_state_for_one_type if {
	inp := {"resources": {}}
	bucket := {"type": "aws_s3_bucket", "inferred_referenced_by": {"aws_s3_bucket_versioning": {"bucket": ["aws_s3_bucket_versioning.v"]}}}
	dd.linking_state(bucket, "aws_s3_bucket_versioning", ["bucket"]) == "possible" with input as inp
	dd.linking_state(bucket, "aws_s3_bucket_logging", ["bucket"]) == "absent" with input as inp
	dd.linking_state({"type": "aws_s3_bucket", "referenced_by": {"aws_s3_bucket_logging": {"bucket": ["aws_s3_bucket_logging.l"]}}}, "aws_s3_bucket_logging", ["bucket"]) == "linked" with input as inp

	# Another type being incomplete does not matter; this one being incomplete does.
	dd.linking_state(bucket, "aws_s3_bucket_logging", ["bucket"]) == "absent" with input as {"resources": {}, "incomplete": {"types": {"aws_instance": true}}}
	dd.linking_state(bucket, "aws_s3_bucket_logging", ["bucket"]) == "unknown" with input as {"resources": {}, "incomplete": {"types": {"aws_s3_bucket_logging": true}}}

	# A reference the scanner could not resolve may link.
	dd.linking_state(bucket, "aws_lambda_function", ["dead_letter_config"]) == "absent" with input as inp
	dd.linking_state(bucket, "aws_lambda_function", ["dead_letter_config"]) == "unknown" with input as {"incomplete": {"refs": {"aws_lambda_function.dead_letter_config": true}}}
	dd.linking_state(bucket, "aws_lambda_function", ["dead_letter_config"]) == "absent" with input as {"incomplete": {"refs": {"aws_lambda_function.role": true}}}
	dd.linking_state(bucket, "aws_lambda_function", ["dead_letter_config"]) == "unknown" with input as {"incomplete": {"parse": true}}

	# A module the scanner could not read may link to what its call passes it,
	# and to nothing else, even though it may hold resources of any type.
	passed := object.union(bucket, {"id": "aws_s3_bucket.passed"})
	unread := {"incomplete": {"types": {"*": true}, "targets": {"aws_s3_bucket.passed": true}}}
	dd.linking_state(passed, "aws_s3_bucket_logging", ["bucket"]) == "unknown" with input as unread
	dd.linking_state(object.union(bucket, {"id": "aws_s3_bucket.other"}), "aws_s3_bucket_logging", ["bucket"]) == "absent" with input as unread
}

# link_state is the outgoing mirror of linking_state: the same four states.
test_link_state_through_a_path if {
	res := {"type": "aws_lambda_function", "refs": {"aws_iam_role": {"role": ["aws_iam_role.app"]}}, "inferred_refs": {"aws_kms_key": {"key": ["aws_kms_key.k"]}}}
	dd.link_state(res, "aws_iam_role", ["role"]) == "linked" with input as {}
	dd.link_state(res, "aws_kms_key", ["key"]) == "possible" with input as {}
	dd.link_state(res, "aws_iam_role", ["other"]) == "absent" with input as {}
	dd.link_state(res, "*", ["role"]) == "linked" with input as {}
	not dd.link_state(res, "aws_iam_role", ["role", 0]) with input as {}

	# An unknown value at the path, or an incomplete unit, may hide a link.
	unknown := {"type": "aws_lambda_function", "unknowns": {"role": true}}
	dd.link_state(unknown, "aws_iam_role", ["role"]) == "unknown" with input as {}
	dd.link_state({"type": "aws_lambda_function"}, "aws_iam_role", ["role"]) == "unknown" with input as {"incomplete": {"parse": true}}

	# A reference under the path the scanner could not resolve, or an incomplete
	# target type, may link; another reference or type does not.
	bare := {"type": "aws_lambda_function"}
	dd.link_state(bare, "aws_iam_role", ["role"]) == "unknown" with input as {"incomplete": {"refs": {"aws_lambda_function.role": true}}}
	dd.link_state(bare, "aws_iam_role", ["role"]) == "absent" with input as {"incomplete": {"refs": {"aws_lambda_function.other": true}}}
	dd.link_state(bare, "aws_iam_role", ["role"]) == "unknown" with input as {"incomplete": {"types": {"aws_iam_role": true}}}
	dd.link_state(bare, "aws_iam_role", ["role"]) == "absent" with input as {"incomplete": {"types": {"aws_instance": true}}}
	dd.link_state(bare, "*", ["role"]) == "unknown" with input as {"incomplete": {"types": {"aws_instance": true}}}

	# A certain link is linked whatever is incomplete.
	dd.link_state(res, "aws_iam_role", ["role"]) == "linked" with input as {"incomplete": {"parse": true}}
}

test_linking_state_for_any_type if {
	bucket := {"type": "aws_s3_bucket"}
	dd.linking_state(bucket, "*", ["bucket"]) == "absent" with input as {"resources": {}}

	# "*" is unknown when any type is incomplete, or any reference under the path is open.
	dd.linking_state(bucket, "*", ["bucket"]) == "unknown" with input as {"incomplete": {"types": {"aws_instance": true}}}
	dd.linking_state(bucket, "*", ["bucket"]) == "unknown" with input as {"incomplete": {"refs": {"aws_instance.bucket": true}}}
	dd.linking_state(bucket, "*", ["bucket"]) == "absent" with input as {"incomplete": {"refs": {"aws_instance.bucket_policy": true}}}

	# A confirmed link is linked whatever is incomplete.
	dd.linking_state({"referenced_by": {"aws_s3_bucket_logging": {"bucket": ["aws_s3_bucket_logging.l"]}}}, "*", ["bucket"]) == "linked" with input as {"incomplete": {"types": {"aws_instance": true}}}
}

test_numeric_segment_is_undefined_for_links_and_strings if {
	res := {"type": "aws_lambda_function", "refs": {"aws_iam_role": {"role": ["aws_iam_role.app"]}}}
	dd.linked(res, "aws_iam_role", ["role"]) == {"aws_iam_role.app"}
	not dd.linked(res, "aws_iam_role", ["role", 0])
	not dd.maybe_linked(res, "*", ["role", 0])
	not dd.linking(res, "aws_iam_role", [0])
	not dd.maybe_linking(res, "aws_iam_role", ["role", 0])
	not dd.linking_state(res, "aws_iam_role", ["role", 0]) with input as {"resources": {}}
}

# An open ref under a data source is "data.<type>.<key>"; the "*" type sees it.
test_open_refs_of_data_sources_are_seen_by_any_type if {
	res := {"type": "aws_lambda_function"}
	dd.linking_state(res, "*", ["statement", "effect"]) == "unknown" with input as {"incomplete": {"refs": {"data.aws_iam_policy_document.statement.effect": true}}}
	dd.linking_state(res, "*", ["statement", "effect"]) == "absent" with input as {"incomplete": {"refs": {"data.aws_iam_policy_document.statement.other": true}}}
}

test_links_certain_and_possible if {
	res := {
		"type": "aws_lambda_function",
		"refs": {"aws_iam_role": {"role": ["aws_iam_role.app"]}},
		"inferred_refs": {"aws_iam_role": {"role": ["aws_iam_role.fallback"]}, "aws_kms_key": {"kms_key_arn": ["aws_kms_key.k"]}},
	}
	dd.linked(res, "aws_iam_role", ["role"]) == {"aws_iam_role.app"}
	dd.maybe_linked(res, "aws_iam_role", ["role"]) == {"aws_iam_role.app", "aws_iam_role.fallback"}
	dd.linked(res, "aws_kms_key", ["kms_key_arn"]) == set()
	dd.maybe_linked(res, "*", ["kms_key_arn"]) == {"aws_kms_key.k"}
	dd.linked(res, "aws_s3_bucket", ["bucket"]) == set()

	bucket := {
		"type": "aws_s3_bucket",
		"referenced_by": {"aws_s3_bucket_versioning": {"bucket": ["aws_s3_bucket_versioning.v"]}},
		"inferred_referenced_by": {"aws_s3_bucket_policy": {"bucket": ["aws_s3_bucket_policy.p"]}},
	}
	dd.linking(bucket, "aws_s3_bucket_versioning", ["bucket"]) == {"aws_s3_bucket_versioning.v"}
	dd.linking(bucket, "aws_s3_bucket_policy", ["bucket"]) == set()
	dd.maybe_linking(bucket, "*", ["bucket"]) == {"aws_s3_bucket_versioning.v", "aws_s3_bucket_policy.p"}
}

test_links_use_dotted_edge_keys if {
	res := {
		"type": "aws_lambda_function",
		"refs": {"aws_security_group": {"vpc_config.security_group_ids": ["aws_security_group.s"]}},
	}
	dd.linked(res, "aws_security_group", ["vpc_config", "security_group_ids"]) == {"aws_security_group.s"}
	dd.linked(res, "aws_security_group", ["vpc_config"]) == set()
}

test_is_present_and_known if {
	res := {
		"attrs": {"encrypted": true, "kms_key_id": null, "logging": [{"enabled": true}], "tags": {"Env": "prod"}},
		"unknowns": {"policy": true, "tags": {"Team": true}},
	}
	dd.is_present(res, ["encrypted"])
	dd.is_present(res, ["logging"])
	dd.is_present(res, ["logging", 0, "enabled"])
	not dd.is_present(res, ["kms_key_id"]) # null
	not dd.is_present(res, ["absent"])

	# A value written there, though unknown, is present.
	dd.is_present(res, ["policy"])
	dd.is_present(res, ["tags", "Team"])

	# Unknown existence is not presence: an unknown ancestor.
	not dd.is_present({"attrs": {}, "unknowns": {"settings": true}}, ["settings", 0, "tier"])
	not dd.is_present({"attrs": {}, "unknowns": {"_block": true}}, ["tier"])

	dd.known(res, "attrs", ["encrypted"]) == true
	dd.known(res, "attrs", ["tags", "Env"]) == "prod"
	not dd.known(res, "attrs", ["tags"]) # partly unknown
	not dd.known(res, "attrs", ["policy"])
	not dd.known(res, "attrs", ["kms_key_id"])

	# In computed, as policy documents are.
	doc := {"computed": {"policy_doc": {"Version": "2012-10-17"}}, "computed_unknowns": {"policy_doc": {"Statement": true}}}
	dd.known(doc, "computed", ["policy_doc", "Version"]) == "2012-10-17"
	not dd.known(doc, "computed", ["policy_doc"])
}

test_maybe_linking_attrs if {
	sg := {
		"referenced_by": {"aws_instance": {"vpc_security_group_ids": ["aws_instance.web"]}, "aws_security_group_rule": {"security_group_id": []}},
		"inferred_referenced_by": {"aws_lambda_function": {"vpc_config.security_group_ids": ["aws_lambda_function.f"]}},
	}
	dd.maybe_linking_attrs(sg) == {["aws_instance", ["vpc_security_group_ids"]], ["aws_lambda_function", ["vpc_config", "security_group_ids"]]}
	dd.maybe_linking_attrs({}) == set()
}
