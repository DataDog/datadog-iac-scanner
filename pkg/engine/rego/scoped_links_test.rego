# Table tests of datadog.scoped.links. Each direction is asked about a certain
# edge, candidate edges, no edge, an open path, an open path of the referring
# type, an incomplete type and the wildcard type.
package datadog.scoped_test

import data.datadog.scoped

# bucket is referred to by the bucket of ver, certainly, and may be by the
# role of att through a conditional between two roles.
bucket := {
	"type": "aws_s3_bucket", "id": "aws_s3_bucket.b",
	"_edges": {"out": [], "in": [{"path": ["bucket"], "from": "aws_s3_bucket_versioning.v", "type": "aws_s3_bucket_versioning", "certain": true}]},
	"_open": [],
}

ver := {
	"type": "aws_s3_bucket_versioning", "id": "aws_s3_bucket_versioning.v",
	"_edges": {"out": [{"path": ["bucket"], "to": "aws_s3_bucket.b", "type": "aws_s3_bucket", "certain": true}], "in": []},
	"_open": [],
}

att := {
	"type": "aws_iam_role_policy_attachment", "id": "aws_iam_role_policy_attachment.a",
	"_edges": {"in": [], "out": [
		{"path": ["role"], "to": "aws_iam_role.x", "type": "aws_iam_role", "certain": false},
		{"path": ["role"], "to": "aws_iam_role.y", "type": "aws_iam_role", "certain": false},
	]},
	"_open": [],
}

# loose reads its bucket from an unknown variable, and its logging block from
# a target no edge names.
loose := {
	"type": "aws_s3_bucket_versioning", "id": "aws_s3_bucket_versioning.w",
	"_edges": {"out": [], "in": []},
	"_open": [["bucket"], ["logging"]],
}

complete := {"types": {}, "open_in": {}}

open_ver := {"types": {}, "open_in": {"aws_s3_bucket_versioning": [["bucket"]]}}

test_links_out_certain if scoped.links(ver, "out", "aws_s3_bucket", ["bucket"]) == {"certain": {"aws_s3_bucket.b"}, "possible": {"aws_s3_bucket.b"}}
	with input._incomplete as complete

test_links_out_candidates if scoped.links(att, "out", "aws_iam_role", ["role"]) == {"certain": set(), "possible": {"aws_iam_role.x", "aws_iam_role.y"}}
	with input._incomplete as complete

test_links_out_other_type_absent if scoped.links(ver, "out", "aws_kms_key", ["bucket"]) == {"certain": set(), "possible": set()}
	with input._incomplete as complete

test_links_out_other_path_absent if count(scoped.links(ver, "out", "aws_s3_bucket", ["expected_bucket_owner"]).possible) == 0 with input._incomplete as complete

test_links_out_empty_path_reads_every_path if count(scoped.links(ver, "out", "aws_s3_bucket", []).certain) > 0 with input._incomplete as complete

test_links_out_path_below_an_edge if count(scoped.links(ver, "out", "aws_s3_bucket", ["bucket", "x"]).certain) > 0 with input._incomplete as complete

test_links_out_wildcard if scoped.links(att, "out", "*", ["role"]).possible == {"aws_iam_role.x", "aws_iam_role.y"} with input._incomplete as complete

test_links_out_open_is_unknown if scoped.links(loose, "out", "aws_s3_bucket", ["bucket"]) == {"certain": set()}
	with input._incomplete as complete

test_links_out_open_below_path if unknown(scoped.links(loose, "out", "aws_s3_bucket", [])) with input._incomplete as complete

test_links_out_open_above_path if unknown(scoped.links(loose, "out", "aws_s3_bucket", ["logging", "target_bucket"])) with input._incomplete as complete

test_links_out_beside_open_path if count(scoped.links(loose, "out", "aws_s3_bucket", ["expected_bucket_owner"]).possible) == 0 with input._incomplete as complete

test_links_out_incomplete_target_type if not scoped.links(ver, "out", "aws_kms_key", ["bucket"]).possible with input._incomplete as {"types": {"aws_kms_key": true}}

test_links_out_incomplete_referrer_type if unknown(scoped.links(ver, "out", "aws_kms_key", ["bucket"])) with input._incomplete as {"types": {"aws_s3_bucket_versioning": true}}

test_links_out_wildcard_any_incomplete_type if scoped.links(ver, "out", "*", ["bucket"]) == {"certain": {"aws_s3_bucket.b"}}
	with input._incomplete as {"types": {"aws_kms_key": true}}

test_links_in_certain if scoped.links(bucket, "in", "aws_s3_bucket_versioning", ["bucket"]) == {"certain": {"aws_s3_bucket_versioning.v"}, "possible": {"aws_s3_bucket_versioning.v"}}
	with input._incomplete as complete

test_links_in_other_type_absent if count(scoped.links(bucket, "in", "aws_s3_bucket_logging", ["bucket"]).possible) == 0 with input._incomplete as complete

test_links_in_open_referrer_type if scoped.links(bucket, "in", "aws_s3_bucket_versioning", ["bucket"]) == {"certain": {"aws_s3_bucket_versioning.v"}}
	with input._incomplete as open_ver

test_links_in_open_referrer_unknown if unknown(scoped.links(ver, "in", "aws_s3_bucket_versioning", ["bucket"])) with input._incomplete as open_ver

test_links_in_open_other_path if count(scoped.links(ver, "in", "aws_s3_bucket_versioning", ["mfa"]).possible) == 0 with input._incomplete as open_ver

test_links_in_wildcard_open if unknown(scoped.links(ver, "in", "*", ["bucket"])) with input._incomplete as open_ver

test_links_in_incomplete_referrer_type if unknown(scoped.links(bucket, "in", "aws_s3_bucket_logging", ["bucket"])) with input._incomplete as {"types": {"aws_s3_bucket_logging": true}}

test_links_in_without_open_in if count(scoped.links(bucket, "in", "aws_s3_bucket_logging", ["bucket"]).possible) == 0 with input._incomplete as {"types": {}}

# group is named by the literal resource_group_name of reg, which lock scopes
# by its id, via reg. A via edge has the candidates of a literal of its target
# only when an expression with references writes it, in both directions.
group := {
	"type": "azurerm_resource_group", "id": "azurerm_resource_group.g",
	"_edges": {"out": [], "in": [], "literal": [], "ids": ["example"]},
	"_open": [],
}

reg(referring) := {
	"type": "azurerm_container_registry", "id": "azurerm_container_registry.r",
	"_edges": {
		"out": [], "literal": [{"path": ["resource_group_name"], "value": "example", "referring": referring}],
		"in": [{"path": ["scope"], "from": "azurerm_management_lock.l", "type": "azurerm_management_lock", "certain": true, "via": true, "through": []}],
	},
	"_open": [],
}

lock := {
	"type": "azurerm_management_lock", "id": "azurerm_management_lock.l",
	"_edges": {"in": [], "out": [{"path": ["scope"], "to": "azurerm_container_registry.r", "type": "azurerm_container_registry", "certain": true, "via": true, "through": []}]},
	"_open": [],
}

group_literals(referring) := {"example": {
	"to": [{"to": "azurerm_resource_group.g", "type": "azurerm_resource_group", "attr": "name"}],
	"from": [{"from": "azurerm_container_registry.r", "type": "azurerm_container_registry", "path": ["resource_group_name"], "referring": referring}],
}}

group_resources(referring) := {
	"azurerm_resource_group": {group.id: group},
	"azurerm_container_registry": {"azurerm_container_registry.r": reg(referring)},
	"azurerm_management_lock": {lock.id: lock},
}

# via_possible is the possible locks of group and groups of lock.
via_possible := [
	scoped.links(group, "in", "azurerm_management_lock", ["scope"]).possible,
	scoped.links(lock, "out", "azurerm_resource_group", ["scope"]).possible,
]

test_links_via_configured_literal_absent if via_possible == [set(), set()]
	with input._incomplete as complete
	with input.resources as group_resources(false)
	with input._literals as group_literals(false)

test_links_via_referring_literal if via_possible == [{"azurerm_management_lock.l"}, {"azurerm_resource_group.g"}]
	with input._incomplete as complete
	with input.resources as group_resources(true)
	with input._literals as group_literals(true)

# unknown is true when the links neither link a resource nor are closed with no
# candidate.
unknown(l) if {
	count(l.certain) == 0
	not none(l)
}

none(l) if count(l.possible) == 0
