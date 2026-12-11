/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
)

// DDOutputLibraryCode is the built-in `data.datadog.output` Rego library
// (imported as `import data.datadog.output as dd_output` by scoped `results`
// rules). Embedding it in the engine ensures every scan mode (Datadog API,
// offline bundle, local `-q`, `test-rules`, `serve`, `custom`) provides
// `dd_output` without requiring a separate backend library endpoint.
const DDOutputLibraryCode = `package datadog.output

import rego.v1

# format builds a scoped IaC finding referencing resource at finding anchor path
# (e.g. [] for the resource block, or ["acl"] / ["logging", 0, "target_bucket"])
# with an optional declarative remediation (null when no deterministic fix is provided).
format(resource, path, remediation) := {
	"resource_id": resource.id,
	"path": path,
	"remediation": remediation,
}

# set sets the attribute or list item at the finding's path to value (replacing
# an existing pure literal or inserting the attribute when absent).
set(value) := {"set": value}

# remove deletes the pure literal attribute or list item at the finding's path.
remove := {"remove": true}

# add_block inserts an absent unlabeled nested block at the finding's path.
add_block(body) := {"add_block": body}
`

// DDScopedLibraryCode is the built-in `data.datadog.scoped` contract helper
// library embedded directly in the scanner alongside `data.datadog.output`.
// Scoped results rules read a resource only through these helpers: they never
// read resource.attrs, unknowns, refs, referenced_by or computed directly, and
// never import the legacy data.generic libraries.
//
// A path is an array of segments: attribute names, and integer indexes into
// lists and blocks (e.g. ["settings", 0, "backup_configuration"]). Link and
// string helpers take attribute names only: a numeric segment makes them
// undefined.
//
// space is "attrs" (what the configuration or plan sets) or "computed" (what the
// scanner derives: effective tags, policy documents, string templates).
//
// The helpers, by what they answer:
//
//	Values
//	  known(resource, space, path)                 the value at path, fully known and not null
//	  attr_or_default(resource, path, fallback)    the known value at path, or fallback when absent
//	  blocks(resource, path)                       the blocks at path, as a list
//	  map_keys(resource, space, path)              the keys of the map at path, unknown values included
//
//	Presence
//	  is_absent(resource, path)                    nothing is set at path and nothing may be
//	  is_block_absent(resource, path)              no block at path and none may exist
//	  is_present(resource, path)                   something is certainly written at path
//
//	Unknowns
//	  has_unknown(resource, space, path)           path or an ancestor is unknown
//	  has_unknown_under(resource, space, path)     as has_unknown, and anything below path too
//
//	Strings
//	  starts_with(resource, path, prefix)          the string at [attr] starts with prefix
//	  ends_with(resource, path, suffix)            the string at [attr] ends with suffix
//
//	Links, "*" is every type
//	  linked(resource, type, path)                 IDs resource certainly links to
//	  maybe_linked(resource, type, path)           IDs resource may link to
//	  linking(resource, from_type, path)           IDs of from_type certainly linking to resource
//	  maybe_linking(resource, from_type, path)     IDs of from_type that may link to resource
//	  linking_state(resource, from_type, path)     "linked", "unknown" or "absent"
//	  maybe_linking_attrs(resource)                set of [from_type, path] pairs that may link to resource
//
//	Types
//	  exists(type)                                 "present", "unknown" or "absent" for resources of type
//
// The link helpers raise findings from what is certain (linked, linking) and
// clear them from what may be (maybe_linked, maybe_linking). A possible link,
// such as a literal match, one of several instances, or a plan reference
// through an unknown value, never raises a finding.
const DDScopedLibraryCode = `package datadog.scoped

import rego.v1

# blocks(resource, path) normalizes an HCL block array or .tf.json / Plan
# SingleNestedAttribute object at path (e.g. ["versioning"] or
# ["settings", 0, "backup_configuration"]) into a list of block objects.
# Intended strictly for nested blocks: never use on map attributes such as
# tags or labels. A dynamic block with an unknown for_each is one of them,
# built from its content.
blocks(resource, path) := val if {
	val := _walk_path(resource.attrs, path)
	is_array(val)
} else := [val] if {
	val := _walk_path(resource.attrs, path)
	is_object(val)
} else := []

# is_block_absent(resource, path) is true when no block exists at path and
# neither path nor an ancestor is unknown.
is_block_absent(resource, path) if {
	count(blocks(resource, path)) == 0
	not has_unknown(resource, "attrs", path)
}

# is_absent(resource, path) is true when no value exists at path: it is not
# set and has no provider default the scanner knows (the scanner puts those
# in attrs, as Plan JSON does), and neither path nor an ancestor is unknown.
is_absent(resource, path) if {
	not _has_path(resource.attrs, path)
	not has_unknown(resource, "attrs", path)
}

# attr_or_default(resource, path, fallback) returns the known value at path,
# set or a provider default the scanner knows. It returns fallback only when
# path is provably absent (is_absent), and stays undefined when path or a part
# of its value is unknown. The fallback is the rule's reading of an attribute
# without a known default: provider defaults are in attrs already, in HCL as
# in Plan JSON.
attr_or_default(resource, path, _) := val if {
	not has_unknown_under(resource, "attrs", path)
	val := _walk_path(resource.attrs, path)
	val != null
}

attr_or_default(resource, path, fallback) := fallback if {
	is_absent(resource, path)
}

# has_unknown(resource, space, path) is true when path itself or any ancestor
# prefix of path is marked unknown in space ("attrs" | "computed").
has_unknown(resource, space, path) if {
	tree := _unknown_tree(resource, space)
	_unknown_prefix(tree, path)
}

# has_unknown_under(resource, space, path) is true when path, an ancestor, or
# any descendant under path is marked unknown in space.
has_unknown_under(resource, space, path) if has_unknown(resource, space, path)

has_unknown_under(resource, space, path) if {
	tree := _unknown_tree(resource, space)
	sub := _walk_path(tree, path)
	walk(sub, [_, v])
	v == true
}

# starts_with(resource, path, prefix) matches a known string at [attr], or the
# statically known literal prefix of a partially unknown HCL string template
# (e.g. "serviceAccount:${google_service_account.x.email}" or "${api}/*/*").
# A path longer than one attribute name is undefined.
starts_with(resource, path, prefix) if {
	attr := _attr_name(path)
	val := object.get(resource.attrs, attr, null)
	is_string(val)
	startswith(val, prefix)
}

starts_with(resource, path, prefix) if {
	attr := _attr_name(path)
	p := object.get(resource, ["computed", "string_templates", attr, "prefix"], null)
	is_string(p)
	startswith(p, prefix)
}

# ends_with(resource, path, suffix) is starts_with for the end of the string.
ends_with(resource, path, suffix) if {
	attr := _attr_name(path)
	val := object.get(resource.attrs, attr, null)
	is_string(val)
	endswith(val, suffix)
}

ends_with(resource, path, suffix) if {
	attr := _attr_name(path)
	s := object.get(resource, ["computed", "string_templates", attr, "suffix"], null)
	is_string(s)
	endswith(s, suffix)
}

_attr_name(path) := path[0] if {
	count(path) == 1
	is_string(path[0])
}

# map_keys(resource, space, path) is the set of keys of the map at path,
# counting keys whose value is unknown. It is undefined when the map itself or
# an ancestor is unknown, since its keys are then not known.
map_keys(resource, space, path) := keys if {
	not has_unknown(resource, space, path)
	known := _object_at(_value_tree(resource, space), path)
	unknown := _object_at(_unknown_tree(resource, space), path)
	keys := object.keys(known) | object.keys(unknown)
}

# known(resource, space, path) is the value at path in space ("attrs" |
# "computed") when it is known and not null, including every value under it;
# it is undefined otherwise.
known(resource, space, path) := val if {
	not has_unknown_under(resource, space, path)
	val := _walk_path(_value_tree(resource, space), path)
	val != null
}

# Links. A link is an edge of the scanner's graph, recorded under the dotted
# attribute names of its path (vpc_config.security_group_ids), without indexes.

# linked(resource, type, path) is the set of IDs resource certainly links to,
# through path, to a resource of type.
linked(resource, target_type, path) := _ids(resource, "refs", target_type, _edge_key(path))

# maybe_linked(resource, type, path) is the set of IDs resource may link to:
# confirmed and possible edges.
maybe_linked(resource, target_type, path) := linked(resource, target_type, path) | _ids(
	resource, "inferred_refs", target_type,
	_edge_key(path),
)

# linking(resource, from_type, path) is the set of IDs of resources of
# from_type that certainly link to resource through their path.
linking(resource, from_type, path) := _ids(resource, "referenced_by", from_type, _edge_key(path))

# maybe_linking(resource, from_type, path) is the set of IDs of resources of
# from_type that may link to resource through their path.
maybe_linking(resource, from_type, path) := linking(resource, from_type, path) | _ids(
	resource, "inferred_referenced_by", from_type,
	_edge_key(path),
)

# linking_state(resource, from_type, path) is "linked" when a resource of
# from_type certainly links to resource through path, "unknown" when one may,
# or when the scanner could not resolve the references of from_type under
# path (the unit is incomplete for that type, or for "*" for any type, or the
# reference is open), and "absent" when it provably does not.
linking_state(resource, from_type, path) := "linked" if {
	count(linking(resource, from_type, path)) > 0
} else := "unknown" if {
	count(maybe_linking(resource, from_type, path)) > 0
} else := "unknown" if {
	key := _edge_key(path)
	_edge_open(from_type, key)
} else := "absent" if {
	_edge_key(path)
}

# maybe_linking_attrs(resource) is the set of [from_type, path] pairs through
# which a resource of from_type may link to resource (confirmed or possible),
# for rules whose policy depends on how a resource is linked.
maybe_linking_attrs(resource) := {[t, split(attr, ".")] |
	some field in ["referenced_by", "inferred_referenced_by"]
	some t, by_attr in object.get(resource, field, {})
	some attr, ids in by_attr
	count(ids) > 0
}

# exists(type) is "present" when a resource of type exists (a conditional one
# counts), "unknown" when the unit may hold one it cannot see (the type, or the
# whole unit, is incomplete), and "absent" when none can.
exists(type) := "present" if {
	count(_resources_of(type)) > 0
} else := "unknown" if {
	_type_incomplete(type)
} else := "absent"

_resources_of(type) := object.get(object.get(input, "resources", {}), type, {})

_type_incomplete(_) if input.incomplete.parse == true

_type_incomplete(type) if input.incomplete.types[type] == true

# is_present(resource, path) is true when something is certainly written at
# path: a known, non-null value or block, or a value written there that is
# unknown (key = var.key, filebase64(...), a reference to another resource).
# It is false when the existence of path is what is unknown: an unknown
# ancestor (settings = var.cfg). Use it rather than "not is_absent", which is
# also true then.
is_present(resource, path) if {
	not has_unknown(resource, "attrs", path)
	val := _walk_path(resource.attrs, path)
	val != null
}

is_present(resource, path) if {
	tree := _unknown_tree(resource, "attrs")
	_walk_path(tree, path) == true
	not _unknown_ancestor(tree, path)
}

# _unknown_ancestor is true when the whole unknown tree, or a strict prefix of
# path, is unknown.
_unknown_ancestor(true, _)

_unknown_ancestor(tree, _) if tree._block == true

_unknown_ancestor(tree, path) if {
	some n in numbers.range(1, count(path) - 1)
	n >= 1
	n < count(path)
	_walk_path(tree, array.slice(path, 0, n)) == true
}

_ids(resource, field, target_type, key) := {id |
	some t in _link_types(resource, field, target_type)
	some id in object.get(resource, [field, t, key], [])
}

_link_types(resource, field, "*") := object.keys(object.get(resource, field, {}))

_link_types(_, _, target_type) := {target_type} if target_type != "*"

# _edge_key(path) is the dotted key an edge is recorded under: the attribute
# names of path joined with ".". Undefined when path has an index.
_edge_key(path) := concat(".", path) if {
	count(path) > 0
	every seg in path {
		is_string(seg)
	}
}

# _edge_open(from_type, key) is true when the scanner could not resolve the
# edges of from_type under key: the unit is incomplete, or the type is, or a
# reference under key is open. "*" stands for every type.
_edge_open(_, _) if input.incomplete.parse == true

_edge_open(from_type, _) if {
	from_type != "*"
	input.incomplete.types[from_type] == true
}

_edge_open("*", _) if {
	some v in object.get(input, ["incomplete", "types"], {})
	v == true
}

_edge_open(from_type, key) if {
	some ref, v in object.get(input, ["incomplete", "refs"], {})
	v == true
	ref == sprintf("%s.%s", [from_type, key])
}

# A ref is "<type>.<key>"; a data source's type is "data.<type>", so the key is
# matched as a suffix. Matching more refs than one type's only makes the edges
# open, never certain.
_edge_open("*", key) if {
	some ref, v in object.get(input, ["incomplete", "refs"], {})
	v == true
	endswith(ref, sprintf(".%s", [key]))
}

_missing := {"__dd_scoped_missing__": true}

_unknown_tree(resource, "attrs") := object.get(resource, "unknowns", {})

_unknown_tree(resource, "computed") := object.get(resource, "computed_unknowns", {})

_value_tree(resource, "attrs") := object.get(resource, "attrs", {})

_value_tree(resource, "computed") := object.get(resource, "computed", {})

_object_at(node, path) := val if {
	val := _walk_path(node, path)
	is_object(val)
} else := {}

_unknown_prefix(true, _)

_unknown_prefix(tree, _) if {
	tree._block == true
}

_unknown_prefix(tree, path) if {
	some n in numbers.range(1, count(path))
	prefix := array.slice(path, 0, n)
	_walk_path(tree, prefix) == true
}

_walk_path(node, path) := node if {
	count(path) == 0
} else := val if {
	count(path) > 0
	val := object.get(node, path, _missing)
	val != _missing
} else := val if {
	# Mixed array + singleton-object fallback (e.g. .tf.json or Plan
	# SingleNestedAttribute inside a list block): step one segment at a time,
	# treating integer 0 on an object as a no-op while preserving real array
	# indices (including 0 on arrays) for both values and unknown masks.
	count(path) > 0
	0 in path
	val := _walk_mixed(node, path)
	val != _missing
}

_step_at(cur, path, idx) := cur if {
	idx >= count(path)
} else := _missing if {
	cur == _missing
} else := val if {
	is_object(cur)
	is_string(path[idx])
	val := object.get(cur, path[idx], _missing)
} else := cur if {
	is_object(cur)
	path[idx] == 0
} else := cur[path[idx]] if {
	is_array(cur)
	is_number(path[idx])
	path[idx] >= 0
	path[idx] < count(cur)
} else := _missing

_walk_chunk(node, path, off) := v15 if {
	v0 := _step_at(node, path, off)
	v1 := _step_at(v0, path, off + 1)
	v2 := _step_at(v1, path, off + 2)
	v3 := _step_at(v2, path, off + 3)
	v4 := _step_at(v3, path, off + 4)
	v5 := _step_at(v4, path, off + 5)
	v6 := _step_at(v5, path, off + 6)
	v7 := _step_at(v6, path, off + 7)
	v8 := _step_at(v7, path, off + 8)
	v9 := _step_at(v8, path, off + 9)
	v10 := _step_at(v9, path, off + 10)
	v11 := _step_at(v10, path, off + 11)
	v12 := _step_at(v11, path, off + 12)
	v13 := _step_at(v12, path, off + 13)
	v14 := _step_at(v13, path, off + 14)
	v15 := _step_at(v14, path, off + 15)
}

_walk_mixed(node, path) := val if {
	count(path) <= 32
	c0 := _walk_chunk(node, path, 0)
	val := _walk_chunk(c0, path, 16)
} else := val if {
	count(path) > 32
	count(path) <= 64
	c0 := _walk_chunk(node, path, 0)
	c1 := _walk_chunk(c0, path, 16)
	c2 := _walk_chunk(c1, path, 32)
	val := _walk_chunk(c2, path, 48)
} else := _missing

_has_path(node, path) if {
	_walk_path(node, path) != null
}
`

// DDPolicyLibraryCode is the built-in `data.datadog.policy` shared cloud-policy
// Rego library (imported as `import data.datadog.policy as dd_policy`) owning
// shared IAM/KMS/OSS/S3 policy semantics so rules never re-implement principal,
// action, condition, or managed-alias matching locally, and the shared network
// (sensitive ports, CIDR exposure), TLS cipher and taggable-type facts.
const DDPolicyLibraryCode = `package datadog.policy

import rego.v1

import data.datadog.scoped as dd

is_allow(stmt) if {
	object.get(stmt, "Effect", "Allow") == "Allow"
}

# has_wildcard_principal is true when stmt explicitly grants to "*" (bare "*",
# bare array ["*"], any Principal map value equal to "*", or an AWS root ARN
# with wildcard account).
has_wildcard_principal(stmt) if {
	stmt.Principal == "*"
}

has_wildcard_principal(stmt) if {
	is_array(stmt.Principal)
	_has_wildcard_principal_val(stmt.Principal)
}

has_wildcard_principal(stmt) if {
	is_object(stmt.Principal)
	some vals in stmt.Principal
	_has_wildcard_principal_val(vals)
}

_has_wildcard_principal_val(val) if {
	is_string(val)
	_is_wildcard_principal_str(val)
}

_has_wildcard_principal_val(val) if {
	is_array(val)
	some v in val
	is_string(v)
	_is_wildcard_principal_str(v)
}

_is_wildcard_principal_str("*")

_is_wildcard_principal_str(s) if {
	regex.match(` + "`^arn:[^:]+:iam::\\*:root$`" + `, s)
}

# has_any_principal matches has_wildcard_principal, statements that omit
# Principal altogether (without NotPrincipal), and Allow statements with a
# NotPrincipal: those grant every principal except the ones listed.
has_any_principal(stmt) if {
	has_wildcard_principal(stmt)
}

has_any_principal(stmt) if {
	not stmt.Principal
	not stmt.NotPrincipal
}

has_any_principal(stmt) if {
	is_allow(stmt)
	stmt.NotPrincipal
}

has_wildcard_action(stmt, service_prefix) if {
	some act in _as_list(stmt.Action)
	is_string(act)
	_matches_wildcard_action(lower(act), lower(service_prefix))
}

_matches_wildcard_action("*", _)

_matches_wildcard_action(act, prefix) if {
	prefix != ""
	act == sprintf("%s:*", [prefix])
}

has_wildcard_resource(stmt) if {
	some r in _as_list(stmt.Resource)
	r == "*"
}

# unconditional(res, doc_attr, stmt_idx) is true when statement stmt_idx of
# the policy document computed.doc_attr of res has no Condition and no
# Condition that is unknown.
unconditional(res, doc_attr, stmt_idx) if {
	stmt := res.computed[doc_attr].Statement[stmt_idx]
	not _has_condition(stmt)
	not dd.has_unknown_under(res, "computed", [doc_attr, "Statement", stmt_idx, "Condition"])
}

_has_condition(stmt) if count(_condition(stmt)) > 0

# _condition(stmt) is the Condition block of a policy statement, under either
# key case, or {} when it has none.
_condition(stmt) := cond if {
	cond := object.get(stmt, "Condition", object.get(stmt, "condition", null))
	is_object(cond)
} else := {}

# is_managed_kms_alias matches an AWS managed KMS alias at the exact alias or
# ARN ":alias/..." boundary (never matching customer aliases containing it).
is_managed_kms_alias(val, alias) if {
	is_string(val)
	val == alias
}

is_managed_kms_alias(val, alias) if {
	is_string(val)
	endswith(val, sprintf(":%s", [alias]))
}

# allows_wildcard(stmt, service) is true when the policy statement allows every
# action of service (a "<service>:*" or "*" action) or grants to any principal.
allows_wildcard(stmt, service) if has_wildcard_action(stmt, service)

allows_wildcard(stmt, _) if has_wildcard_principal(stmt)

# gcp_public_members are the IAM members that make a GCP resource public.
gcp_public_members := {"allUsers", "allAuthenticatedUsers"}

# public_canned_acls are the canned ACLs that let everyone read, or read and
# write, a bucket or object. AWS S3 and Alibaba Cloud OSS name them the same.
public_canned_acls := {"public-read", "public-read-write"}

# azure_web_app_types are the azurerm resource types of an App Service web
# app: the legacy azurerm_app_service and its Windows and Linux successors.
azure_web_app_types := {"azurerm_app_service", "azurerm_windows_web_app", "azurerm_linux_web_app"}

# iam_actions_on_any_resource(principal, kind) is the set of IAM actions, lower
# cased, that the policies of principal, an IAM user, group or role (kind
# "user", "group" or "role"), allow on any resource ("Resource": "*"): its
# inline policies and the managed policies attached to it. Only policies
# certainly attached count: a finding is raised from them.
iam_actions_on_any_resource(principal, kind) := {lower(a) |
	inline := concat("", ["aws_iam_", kind, "_policy"])
	some pid in dd.linking(principal, inline, [kind])
	some a in _actions_on_any_resource(input.resources[inline][pid])
} | {lower(a) |
	some atype, attr in _iam_policy_attachments[kind]
	some aid in dd.linking(principal, atype, [attr])
	att := input.resources[atype][aid]
	some pid in dd.linked(att, "aws_iam_policy", ["policy_arn"])
	some a in _actions_on_any_resource(input.resources.aws_iam_policy[pid])
}

_iam_policy_attachments := {
	"user": {"aws_iam_user_policy_attachment": "user", "aws_iam_policy_attachment": "users"},
	"group": {"aws_iam_group_policy_attachment": "group", "aws_iam_policy_attachment": "groups"},
	"role": {"aws_iam_role_policy_attachment": "role", "aws_iam_policy_attachment": "roles"},
}

_actions_on_any_resource(pol) := {a |
	some stmt in pol.computed.policy_doc.Statement
	stmt.Effect == "Allow"
	"*" in _as_list(stmt.Resource)
	some a in _as_list(stmt.Action)
}

# cloudwatch_metric_monitored(mf) is true when an aws_cloudwatch_metric_alarm
# may alarm on a metric the log metric filter mf publishes. The scanner links
# such an alarm to mf under "metric" when it watches mf's metric name in its
# namespace (confirmed when both are known, possible when either is not); the
# alarm must also be in the same region, and one metric it evaluates must be
# one of mf's metric transformations: the same non-empty name and namespace,
# the same dimensions, and a unit the transformation publishes. The metrics an
# alarm evaluates are its own and those of its metric queries in this account
# whose result the alarm uses (return_data, or read by the expression of such
# a query). A value that is not known counts as matching, and metric queries
# that are unknown or generated by a dynamic block may evaluate any metric.
cloudwatch_metric_monitored(mf) if {
	some alarm in _cloudwatch_linked_alarms(mf)
	_same_region(alarm, mf)
	some metric in _alarm_evaluated_metrics(alarm)
	_filter_may_publish(mf, alarm, metric)
}

cloudwatch_metric_monitored(mf) if {
	some alarm in _cloudwatch_linked_alarms(mf)
	_same_region(alarm, mf)
	_metric_queries_not_known(alarm)
}

# A metric query whose identity or the metric it reads is unknown, or a list of
# queries that is unknown, may evaluate any metric. An unknown period or statistic
# does not change which metric is evaluated, so it does not count.
_metric_queries_not_known(alarm) if dd.has_unknown(alarm, "attrs", ["metric_query"])

_metric_queries_not_known(alarm) if {
	some qi, _ in dd.blocks(alarm, ["metric_query"])
	some field in ["id", "expression", "return_data", "account_id", "metric"]
	dd.has_unknown(alarm, "attrs", ["metric_query", qi, field])
}

_metric_queries_not_known(alarm) if {
	some qi, _ in dd.blocks(alarm, ["metric_query"])
	some mi, _ in dd.blocks(alarm, ["metric_query", qi, "metric"])
	some field in ["metric_name", "namespace", "dimensions", "unit"]
	dd.has_unknown_under(alarm, "attrs", ["metric_query", qi, "metric", mi, field])
}

_cloudwatch_linked_alarms(mf) := [alarm |
	some id in dd.maybe_linking(mf, "aws_cloudwatch_metric_alarm", ["metric"])
	alarm := object.get(input.resources, ["aws_cloudwatch_metric_alarm", id], null)
	alarm != null
]

_same_region(a, _) if not _known_region(a)

_same_region(_, b) if not _known_region(b)

_same_region(a, b) if _known_region(a) == _known_region(b)

_known_region(res) := res.computed.region if {
	is_string(res.computed.region)
	res.computed.region != ""
}

# The metrics an alarm evaluates, as {"path", "metric"}: the path of the
# object holding metric_name, namespace, dimensions and unit, and the object.
_alarm_evaluated_metrics(alarm) := {{"path": [], "metric": alarm.attrs} |
	not dd.is_absent(alarm, ["metric_name"])
} | {{"path": ["metric_query", qi, "metric", mi], "metric": metric} |
	queries := dd.blocks(alarm, ["metric_query"])
	returned := {i | some i, q in queries; object.get(q, "return_data", true) != false}
	some qi in graph.reachable(_query_reads(alarm, queries), returned)
	object.get(queries[qi], "account_id", null) in {null, ""}
	some mi, metric in dd.blocks(alarm, ["metric_query", qi, "metric"])
}

# For each metric query, the queries its expression may read: those whose id
# it names, or all of them when the expression is unknown.
_query_reads(alarm, queries) := {qi: {qj |
	some qj, other in queries
	_expression_may_read(alarm, qi, q, other)
} |
	some qi, q in queries
}

# principal_scoping_condition_keys are the global condition keys that limit a
# wildcard principal to specific callers or source resources, such as an AWS
# service delivering S3 or CloudTrail events to a topic, or a service principal
# such as lambda.amazonaws.com. aws:ResourceAccount is left out: in a resource
# policy the resource is always in its own account. aws:VpceAccount is left
# out: calls that do not go through a VPC endpoint do not carry it.
principal_scoping_condition_keys := {
	"aws:SourceArn",
	"aws:SourceAccount",
	"aws:SourceOwner",
	"aws:SourceOrgID",
	"aws:SourceOrgPaths",
	"aws:SourceVpc",
	"aws:SourceVpce",
	"aws:SourceIp",
	"aws:VpcSourceIp",
	"aws:PrincipalArn",
	"aws:PrincipalAccount",
	"aws:PrincipalOrgID",
	"aws:PrincipalOrgPaths",
	"aws:PrincipalServiceName",
	"aws:PrincipalServiceNamesList",
}

_principal_scoping_condition_keys_lower contains lower(k) if some k in principal_scoping_condition_keys

# principal_scoped_by_condition(stmt) is true when a Condition of the policy
# statement stmt limits its principal to specific callers, so that a "*"
# principal is not public. The condition must use an affirmative String, Arn
# or IpAddress operator (no negated or IfExists operator; ForAnyValue: is
# accepted, ForAllValues: only when Null = false also requires the key) on a
# key of principal_scoping_condition_keys, and none of its values may contain
# "*", be an unrestricted CIDR, be an IAM policy variable, or match anonymous
# callers (see is_unrestricted_iam_account_condition).
principal_scoped_by_condition(stmt) if {
	some op, block in _condition(stmt)
	some key, value in block
	op_normalized := lower(regex.replace(op, ` + "`^(?:ForAllValues:|ForAnyValue:)`" + `, ""))
	some family in {"string", "arn", "ipaddress"}
	startswith(op_normalized, family)
	not contains(op_normalized, "not")
	not endswith(op_normalized, "ifexists")
	_forallvalues_operator_is_safe(op, key, stmt)
	lower(key) in _principal_scoping_condition_keys_lower
	values := _as_list(value)
	count(values) > 0
	every v in values {
		not contains(v, "*")
		not is_unrestricted_cidr(v)
		not is_iam_policy_variable(v)
		not is_unrestricted_iam_account_condition(op_normalized, key, v)
	}
	not _cidrs_cover_address_space(key, values)
}

# _cidrs_cover_address_space(key, values) is true when key is an IP address
# condition key and its CIDRs, merged, cover the whole IPv4 or IPv6 space: as
# 0.0.0.0/1 and 128.0.0.0/1 together do, they admit every caller.
_cidrs_cover_address_space(key, values) if {
	lower(key) in {"aws:sourceip", "aws:vpcsourceip"}
	some cidr in net.cidr_merge([v | some v in values; is_string(v)])
	is_unrestricted_cidr(cidr)
}

# ForAllValues: is true when the request does not carry the key at all, so it
# only limits the caller when Null = false requires the key.
_forallvalues_operator_is_safe(op, _, _) if {
	not startswith(lower(op), "forallvalues:")
}

_forallvalues_operator_is_safe(op, key, stmt) if {
	startswith(lower(op), "forallvalues:")
	null_block := _condition(stmt).Null
	some null_key, null_value in null_block
	lower(null_key) == lower(key)
	some v in _as_list(null_value)
	_is_false_literal(v)
}

_is_false_literal(false)

_is_false_literal(v) if {
	is_string(v)
	lower(v) == "false"
}

# is_unrestricted_cidr(value) is true when value is "0.0.0.0/0" or "::/0", the
# CIDRs that cover every IPv4 or IPv6 address.
is_unrestricted_cidr(value) if value in {"0.0.0.0/0", "::/0"}

# is_iam_policy_variable(value) is true when value is an IAM policy variable
# such as ${aws:PrincipalAccount} (or $${aws:...}, as Terraform escapes it).
# A Terraform reference like ${aws_kms_key.example.arn} or a CloudFormation
# pseudo parameter like ${AWS::AccountId} is not one.
is_iam_policy_variable(value) if {
	is_string(value)
	regex.match(` + "`^\\$?\\$\\{[A-Za-z0-9]+:[^:}]+(?:/[^}]+)*\\}$`" + `, value)
}

# is_unrestricted_iam_account_condition(op, key, value) is true when a
# condition with the lower-cased operator op (prefix such as ForAnyValue:
# removed) on key matches every caller despite its value:
# aws:PrincipalAccount equal to "anonymous" (or a StringLike pattern matching
# it) lets anonymous callers in, and a StringLike pattern of twelve "?" on an
# account ID key matches every account.
is_unrestricted_iam_account_condition(op, key, value) if {
	lower(key) == "aws:principalaccount"
	is_string(value)
	op == "stringequals"
	value == "anonymous"
} else if {
	lower(key) == "aws:principalaccount"
	is_string(value)
	op == "stringequalsignorecase"
	lower(value) == "anonymous"
} else if {
	lower(key) == "aws:principalaccount"
	is_string(value)
	op == "stringlike"
	_iam_stringlike_matches_anonymous(value)
} else if {
	lower(key) in _account_id_condition_keys
	is_string(value)
	op == "stringlike"
	regex.match(` + "`^\\?{12}$`" + `, value)
}

_account_id_condition_keys := {"aws:principalaccount", "aws:sourceaccount", "aws:sourceowner"}

# Only IAM's * and ? wildcards reach glob.match, so OPA glob character classes
# do not change what an IAM StringLike pattern matches.
_iam_stringlike_matches_anonymous(pattern) if {
	regex.match(` + "`^[A-Za-z0-9*?]+$`" + `, pattern)
	glob.match(pattern, null, "anonymous")
}

# wildcard_principal_path(stmt) is the path under Principal of the "*" that
# grants stmt to every principal: ["AWS"] when Principal.AWS is or lists "*",
# ["Service"] when Principal.Service is or lists "*", [] when Principal itself
# is or lists "*". AWS wins over Service, and both over a bare "*", so a
# statement has one path. Undefined when no principal is "*".
wildcard_principal_path(stmt) := ["AWS"] if {
	_is_or_lists_wildcard(stmt.Principal.AWS)
} else := ["Service"] if {
	_is_or_lists_wildcard(stmt.Principal.Service)
} else := [] if {
	_is_or_lists_wildcard(stmt.Principal)
}

_is_or_lists_wildcard("*")

_is_or_lists_wildcard(value) if {
	is_array(value)
	"*" in value
}

# sensitive_ports are the TCP ports of well-known services (remote access,
# databases, caches, cluster and management services, web servers). A rule
# reports one of them exposed as a sensitive port; a port outside the set is
# an unknown port.
sensitive_ports := {
	20, # FTP
	21, # FTP
	22, # SSH
	23, # Telnet
	25, # SMTP
	53, # DNS
	80, # HTTP
	110, # POP3
	135, # MSSQL Debugger
	137, # NetBIOS Name Service
	138, # NetBIOS Datagram Service
	139, # NetBIOS Session Service
	161, # SNMP
	389, # LDAP
	443, # HTTPS
	445, # Microsoft-DS
	636, # LDAP SSL
	1433, # MSSQL Server
	1434, # MSSQL Browser
	1521, # Oracle DB
	1522, # Oracle Auto Data Warehouse
	2375, # Docker
	2376, # Docker
	2382, # SQL Server Analysis
	2383, # SQL Server Analysis
	2483, # Oracle DB SSL
	2484, # Oracle DB SSL
	3000, # Prevalent known internal port
	3020, # CIFS / SMB
	3306, # MySQL
	3389, # Remote Desktop
	4333, # MySQL
	4505, # SaltStack Master
	4506, # SaltStack Master
	5432, # PostgreSQL
	5500, # VNC Listener
	5601, # Kibana
	5900, # VNC Server
	5985, # WinRM for HTTP
	6379, # Redis
	7000, # Cassandra Internode Communication
	7001, # Cassandra
	7199, # Cassandra Monitoring
	8000, # Known internal web port
	8020, # HDFS NameNode
	8080, # Known internal web port
	8140, # Puppet Master
	8888, # Cassandra OpsCenter Website
	9000, # Hadoop Name Node
	9042, # Cassandra Client
	9090, # CiscoSecure, WebSM
	9160, # Cassandra Thrift
	9200, # Elastic Search
	9300, # Elastic Search
	11211, # Memcached
	11214, # Memcached SSL
	11215, # Memcached SSL
	27017, # Mongo
	27018, # Mongo Web Portal
	50070, # HDFS NameNode WebUI
	50470, # HDFS NameNode WebUI
	61620, # Cassandra OpsCenter
	61621, # Cassandra OpsCenter
}

# range_has_sensitive_port(from, to) is true when a port of sensitive_ports
# lies between the numbers from and to, both included.
range_has_sensitive_port(from, to) if {
	some port in sensitive_ports
	from <= port
	port <= to
}

# port_range_has_sensitive_port(text) is true when the port range text "*"
# (every port), a port ("22"), a range ("8000-8080") or a comma-separated
# list of them includes a port of sensitive_ports.
port_range_has_sensitive_port("*")

port_range_has_sensitive_port(text) if {
	some token in regex.split(` + "`[\\s,]`" + `, text)
	start := split(token, "-")[0]
	port := to_number(start)
	sprintf("%d", [port]) == start
	port in sensitive_ports
}

port_range_has_sensitive_port(text) if {
	some part in split(text, ",")
	bounds := split(part, "-")
	range_has_sensitive_port(to_number(trim(bounds[0], " ")), to_number(trim(bounds[1], " ")))
}

# tcp_port_open_to_internet(rule, port) is true when rule, an AWS security
# group or network ACL ingress rule (protocol, from_port and to_port,
# cidr_blocks, ipv6_cidr_blocks or cidr_block, action or rule_action), allows
# TCP traffic, or traffic of any protocol, to port from the internet: a CIDR
# of 0.0.0.0/0 or ::/0. An all-protocol rule covers every port, and ports 0 to
# 0 mean every port. cidr_blocks may also be a comma-separated string.
tcp_port_open_to_internet(rule, port) if {
	_rule_allows(rule)
	_rule_open_to_internet(rule)
	_protocol(rule.protocol) in {"TCP", "ALL"}
	_rule_includes_port(rule, port)
}

_rule_allows(rule) if {
	object.get(rule, "action", null) == null
	object.get(rule, "rule_action", null) == null
}

_rule_allows(rule) if {
	rule.action != null
	rule.action != "deny"
}

_rule_allows(rule) if {
	rule.rule_action != null
	rule.rule_action != "deny"
}

_rule_open_to_internet(rule) if {
	some cidr in _cidr_values(rule.cidr_blocks)
	is_unrestricted_cidr(cidr)
}

_rule_open_to_internet(rule) if {
	some cidr in _cidr_values(rule.ipv6_cidr_blocks)
	is_unrestricted_cidr(cidr)
}

_rule_open_to_internet(rule) if is_unrestricted_cidr(rule.cidr_block)

# _cidr_values(value) is the list of CIDRs in a rule's cidr_blocks or
# ipv6_cidr_blocks: the list itself, or the entries of a comma-separated string.
_cidr_values(value) := [trim_space(c) | some c in split(value, ",")] if is_string(value)

_cidr_values(value) := value if is_array(value)

# An all-protocol rule covers every port, whatever its from_port and to_port.
_rule_includes_port(rule, _) if _protocol(rule.protocol) == "ALL"

_rule_includes_port(rule, port) if {
	rule.from_port <= port
	rule.to_port >= port
}

# _protocol(protocol) is the protocol a security rule's protocol value names,
# upper cased: ALL for -1, all and * (any protocol), TCP for tcp and 6, UDP for
# udp and 17, compared case-insensitively. Undefined for any other value.
_protocol(protocol) := "ALL" if {
	_protocol_text(protocol) in {"-1", "all", "*"}
} else := "TCP" if {
	_protocol_text(protocol) in {"tcp", "6"}
} else := "UDP" if {
	_protocol_text(protocol) in {"udp", "17"}
}

_protocol_text(protocol) := lower(protocol) if is_string(protocol)

_protocol_text(protocol) := lower(sprintf("%v", [protocol])) if is_number(protocol)

# ip_protocols(protocol) is the list of IP protocols, upper cased, that a
# security rule's protocol value admits: all-protocol values (-1, all, *) admit
# TCP, UDP and ICMP, and tcp, udp (or 6, 17) in any case admit that protocol.
# Undefined for any other value.
ip_protocols(protocol) := ["TCP", "UDP", "ICMP"] if _protocol(protocol) == "ALL"

ip_protocols(protocol) := ["TCP"] if _protocol(protocol) == "TCP"

ip_protocols(protocol) := ["UDP"] if _protocol(protocol) == "UDP"

# is_private_cidr(value) is true when value, an IPv4 address or CIDR, lies in
# a private range: 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.
is_private_cidr(value) if {
	some private in ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]
	net.cidr_contains(private, value)
}

# ipv4_number(ip) is the dotted IPv4 address ip as a number (a.b.c.d is
# a*2^24 + b*2^16 + c*2^8 + d), so the size of a range is end - start.
ipv4_number(ip) := n if {
	parts := split(ip, ".")
	n := (((to_number(parts[0]) * 16777216) + (to_number(parts[1]) * 65536)) + (to_number(parts[2]) * 256)) + to_number(parts[3])
}

# aws_privilege_escalation_actions are the IAM actions with which a principal
# can grant itself, or a principal it controls, more permissions (new policy
# versions, access keys, login profiles, policy attachments and inline
# policies, group membership, trust policies, role passing and assumption),
# and the service wildcards that include them. A statement allowing "*"
# allows them all.
aws_privilege_escalation_actions := {
	"iam:CreatePolicyVersion",
	"iam:SetDefaultPolicyVersion",
	"iam:CreateAccessKey",
	"iam:CreateLoginProfile",
	"iam:UpdateLoginProfile",
	"iam:AttachUserPolicy",
	"iam:AttachGroupPolicy",
	"iam:AttachRolePolicy",
	"iam:PutUserPolicy",
	"iam:PutGroupPolicy",
	"iam:PutRolePolicy",
	"iam:AddUserToGroup",
	"iam:UpdateAssumeRolePolicy",
	"iam:PassRole",
	"iam:CreateServiceLinkedRole",
	"sts:AssumeRole",
	"iam:*",
	"sts:*",
}

# aws_privilege_escalation_managed_policies are the names of the AWS managed
# policies (arn:aws:iam::aws:policy/<path><name>) that allow one of
# aws_privilege_escalation_actions.
aws_privilege_escalation_managed_policies := {
	"AWSAppMeshFullAccess",
	"AWSAppRunnerFullAccess",
	"AWSAppSyncAdministrator",
	"AWSApplicationAutoscalingRDSClusterPolicy",
	"AWSApplicationDiscoveryServiceFullAccess",
	"AWSApplicationMigrationEC2Access",
	"AWSApplicationMigrationServiceRolePolicy",
	"AWSAuditManagerAdministratorAccess",
	"AWSB9InternalServicePolicy",
	"AWSBackupAdminPolicy",
	"AWSBackupFullAccess",
	"AWSBackupOperatorAccess",
	"AWSBackupOperatorPolicy",
	"AWSBatchFullAccess",
	"AWSBatchServiceRole",
	"AWSBudgetsActionsWithAWSResourceControlAccess",
	"AWSBugBustFullAccess",
	"AWSCertificateManagerFullAccess",
	"AWSCloud9Administrator",
	"AWSCloud9ServiceRolePolicy",
	"AWSCloud9User",
	"AWSCloudTrailFullAccess",
	"AWSCloudTrail_FullAccess",
	"AWSCodeCommitFullAccess",
	"AWSCodeCommitPowerUser",
	"AWSCodeDeployRoleForECS",
	"AWSCodeDeployRoleForECSLimited",
	"AWSCodePipelineFullAccess",
	"AWSCodePipeline_FullAccess",
	"AWSCodeStarFullAccess",
	"AWSCodeStarServiceRole",
	"AWSConfigMultiAccountSetupPolicy",
	"AWSConfigRemediationServiceRolePolicy",
	"AWSControlTowerServiceRolePolicy",
	"AWSDataPipelineRole",
	"AWSDataPipeline_FullAccess",
	"AWSDataPipeline_PowerUser",
	"AWSDataSyncFullAccess",
	"AWSDeepLensServiceRolePolicy",
	"AWSDeepRacerCloudFormationAccessPolicy",
	"AWSDeepRacerServiceRolePolicy",
	"AWSEC2FleetServiceRolePolicy",
	"AWSEC2SpotFleetServiceRolePolicy",
	"AWSEC2SpotServiceRolePolicy",
	"AWSElasticBeanstalkFullAccess",
	"AWSElasticBeanstalkManagedUpdatesCustomerRolePolicy",
	"AWSElasticBeanstalkManagedUpdatesServiceRolePolicy",
	"AWSElasticBeanstalkRoleCore",
	"AWSElasticBeanstalkService",
	"AWSElasticDisasterRecoveryConsoleFullAccess",
	"AWSElasticDisasterRecoveryServiceRolePolicy",
	"AWSElementalMediaConvertFullAccess",
	"AWSGlueConsoleFullAccess",
	"AWSGlueConsoleSageMakerNotebookFullAccess",
	"AWSGlueServiceNotebookRole",
	"AWSGlueServiceRole",
	"AWSGrafanaAccountAdministrator",
	"AWSHealthFullAccess",
	"AWSIQFullAccess",
	"AWSIQPermissionServiceRolePolicy",
	"AWSImageBuilderFullAccess",
	"AWSIoTDeviceDefenderEnableIoTLoggingMitigationAction",
	"AWSIoTDeviceTesterForFreeRTOSFullAccess",
	"AWSIoTDeviceTesterForGreengrassFullAccess",
	"AWSIoTSiteWiseConsoleFullAccess",
	"AWSLambdaFullAccess",
	"AWSLambdaReplicator",
	"AWSLambdaReplicatorInternal",
	"AWSLambda_FullAccess",
	"AWSLicenseManagerMasterAccountRolePolicy",
	"AWSLicenseManagerServiceRolePolicy",
	"AWSMarketplaceFullAccess",
	"AWSMarketplaceImageBuildFullAccess",
	"AWSMarketplaceSellerFullAccess",
	"AWSMarketplaceSellerProductsFullAccess",
	"AWSMigrationHubFullAccess",
	"AWSMigrationHubRefactorSpacesFullAccess",
	"AWSMigrationHubStrategyConsoleFullAccess",
	"AWSNetworkManagerFullAccess",
	"AWSOpsWorksCMServiceRole",
	"AWSOpsWorksFullAccess",
	"AWSOpsWorksRegisterCLI",
	"AWSOpsWorksRegisterCLI_OnPremises",
	"AWSOpsWorksRole",
	"AWSOpsWorks_FullAccess",
	"AWSOrganizationsServiceTrustPolicy",
	"AWSPanoramaFullAccess",
	"AWSPanoramaServiceRolePolicy",
	"AWSProtonFullAccess",
	"AWSRoboMakerFullAccess",
	"AWSRoboMakerServicePolicy",
	"AWSRoboMakerServiceRolePolicy",
	"AWSRoboMaker_FullAccess",
	"AWSSSOMasterAccountAdministrator",
	"AWSSSOServiceRolePolicy",
	"AWSSecurityHubFullAccess",
	"AWSServiceCatalogAdminFullAccess",
	"AWSServiceCatalogAppRegistryFullAccess",
	"AWSServiceRoleForAmazonEKSNodegroup",
	"AWSServiceRoleForGammaInternalAmazonEKSNodegroup",
	"AWSServiceRoleForImageBuilder",
	"AWSServiceRoleForSMS",
	"AWSStepFunctionsConsoleFullAccess",
	"AWSSystemsManagerChangeManagementServicePolicy",
	"AWSThinkboxAWSPortalAdminPolicy",
	"AWSThinkboxDeadlineResourceTrackerAdminPolicy",
	"AWSThinkboxDeadlineSpotEventPluginAdminPolicy",
	"AWSTransferConsoleFullAccess",
	"AWSTransferFullAccess",
	"AdministratorAccess",
	"AdministratorAccess-AWSElasticBeanstalk",
	"AdministratorAccess-Amplify",
	"AlexaForBusinessFullAccess",
	"AmazonAppStreamFullAccess",
	"AmazonApplicationWizardFullaccess",
	"AmazonAugmentedAIFullAccess",
	"AmazonAugmentedAIIntegratedAPIAccess",
	"AmazonBraketFullAccess",
	"AmazonBraketJobsExecutionPolicy",
	"AmazonChimeServiceRolePolicy",
	"AmazonCloudWatchRUMFullAccess",
	"AmazonCodeGuruProfilerFullAccess",
	"AmazonCodeGuruReviewerFullAccess",
	"AmazonCognitoPowerUser",
	"AmazonConnectFullAccess",
	"AmazonConnect_FullAccess",
	"AmazonDevOpsGuruConsoleFullAccess",
	"AmazonDevOpsGuruFullAccess",
	"AmazonDocDBConsoleFullAccess",
	"AmazonDocDBFullAccess",
	"AmazonDynamoDBFullAccess",
	"AmazonDynamoDBFullAccesswithDataPipeline",
	"AmazonEC2ContainerRegistryFullAccess",
	"AmazonEC2ContainerServiceEventsRole",
	"AmazonEC2ContainerServiceFullAccess",
	"AmazonEC2FullAccess",
	"AmazonEC2SpotFleetAutoscaleRole",
	"AmazonEC2SpotFleetRole",
	"AmazonEC2SpotFleetTaggingRole",
	"AmazonECS_FullAccess",
	"AmazonEKSClusterPolicy",
	"AmazonEKSConnectorServiceRolePolicy",
	"AmazonEKSServicePolicy",
	"AmazonEMRFullAccessPolicy_v2",
	"AmazonEMRServicePolicy_v2",
	"AmazonESCognitoAccess",
	"AmazonElastiCacheFullAccess",
	"AmazonElasticFileSystemFullAccess",
	"AmazonElasticFileSystemServiceRolePolicy",
	"AmazonElasticMapReduceFullAccess",
	"AmazonElasticMapReduceRole",
	"AmazonElasticTranscoder_FullAccess",
	"AmazonEventBridgeFullAccess",
	"AmazonEventBridgeSchemasFullAccess",
	"AmazonFSxConsoleFullAccess",
	"AmazonFSxFullAccess",
	"AmazonForecastFullAccess",
	"AmazonFraudDetectorFullAccessPolicy",
	"AmazonGuardDutyFullAccess",
	"AmazonHealthLakeFullAccess",
	"AmazonInspector2FullAccess",
	"AmazonInspectorFullAccess",
	"AmazonKendraFullAccess",
	"AmazonKeyspacesFullAccess",
	"AmazonKinesisAnalyticsFullAccess",
	"AmazonLaunchWizardFullaccess",
	"AmazonLaunchWizard_Fullaccess",
	"AmazonLexFullAccess",
	"AmazonLookoutEquipmentFullAccess",
	"AmazonLookoutMetricsFullAccess",
	"AmazonMCSFullAccess",
	"AmazonMQApiFullAccess",
	"AmazonMQFullAccess",
	"AmazonMSKFullAccess",
	"AmazonMacieFullAccess",
	"AmazonMacieHandshakeRole",
	"AmazonMechanicalTurkCrowdFullAccess",
	"AmazonMemoryDBFullAccess",
	"AmazonMonitronFullAccess",
	"AmazonOpenSearchServiceCognitoAccess",
	"AmazonPersonalizeFullAccess",
	"AmazonQLDBConsoleFullAccess",
	"AmazonQLDBFullAccess",
	"AmazonRDSCustomPreviewServiceRolePolicy",
	"AmazonRDSCustomServiceRolePolicy",
	"AmazonRDSFullAccess",
	"AmazonRedshiftAllCommandsFullAccess",
	"AmazonRedshiftDataFullAccess",
	"AmazonRedshiftFullAccess",
	"AmazonSSMFullAccess",
	"AmazonSSMServiceRolePolicy",
	"AmazonSageMakerAdmin-ServiceCatalogProductsServiceRolePolicy",
	"AmazonSageMakerEdgeDeviceFleetPolicy",
	"AmazonSageMakerFullAccess",
	"AmazonSageMakerPipelinesIntegrations",
	"AmazonWorkMailFullAccess",
	"ApplicationDiscoveryServiceContinuousExportServiceRolePolicy",
	"AutoScalingConsoleFullAccess",
	"AutoScalingFullAccess",
	"AutoScalingServiceRolePolicy",
	"AwsGlueDataBrewFullAccessPolicy",
	"BatchServiceRolePolicy",
	"CloudFormationStackSetsOrgMemberServiceRolePolicy",
	"CloudWatchApplicationInsightsFullAccess",
	"CloudWatchEventsFullAccess",
	"CloudWatchFullAccess",
	"CloudWatchSyntheticsFullAccess",
	"ConfigConformsServiceRolePolicy",
	"DataScientist",
	"DatabaseAdministrator",
	"DynamoDBReplicationServiceRolePolicy",
	"EC2FastLaunchServiceRolePolicy",
	"EC2FleetTimeShiftableServiceRolePolicy",
	"ElasticLoadBalancingFullAccess",
	"FMSServiceRolePolicy",
	"GlobalAcceleratorFullAccess",
	"IAMAccessAnalyzerFullAccess",
	"IAMFullAccess",
	"NeptuneConsoleFullAccess",
	"NeptuneFullAccess",
	"NetworkAdministrator",
	"PowerUserAccess",
	"Route53RecoveryReadinessServiceRolePolicy",
	"ServerMigrationServiceConsoleFullAccess",
	"ServerMigrationServiceLaunchRole",
	"ServerMigrationServiceRole",
	"ServerMigration_ServiceRole",
	"ServiceQuotasFullAccess",
	"SystemAdministrator",
}

# weak_ciphers are the TLS cipher suites, by their IANA, OpenSSL or GnuTLS
# name, that a load balancer policy should not enable.
weak_ciphers := {
	"ADH-AES128-GCM-SHA256",
	"ADH-AES128-SHA",
	"ADH-AES128-SHA256",
	"ADH-AES256-GCM-SHA384",
	"ADH-AES256-SHA",
	"ADH-AES256-SHA256",
	"ADH-CAMELLIA128-SHA",
	"ADH-CAMELLIA128-SHA256",
	"ADH-CAMELLIA256-SHA",
	"ADH-CAMELLIA256-SHA256",
	"ADH-DES-CBC3-SHA",
	"ADH-SEED-SHA",
	"AECDH-AES128-SHA",
	"AECDH-AES256-SHA",
	"AECDH-DES-CBC3-SHA",
	"AECDH-NULL-SHA",
	"AES128-CCM",
	"AES128-CCM8",
	"AES128-GCM-SHA256",
	"AES128-SHA",
	"AES128-SHA256",
	"AES256-CCM",
	"AES256-CCM8",
	"AES256-GCM-SHA384",
	"AES256-SHA",
	"AES256-SHA256",
	"CAMELLIA128-SHA",
	"CAMELLIA128-SHA256",
	"CAMELLIA256-SHA",
	"CAMELLIA256-SHA256",
	"DES-CBC3-SHA",
	"DHE-DSS-AES128-GCM-SHA256",
	"DHE-DSS-AES128-SHA",
	"DHE-DSS-AES128-SHA256",
	"DHE-DSS-AES256-GCM-SHA384",
	"DHE-DSS-AES256-SHA",
	"DHE-DSS-AES256-SHA256",
	"DHE-DSS-CAMELLIA128-SHA",
	"DHE-DSS-CAMELLIA128-SHA256",
	"DHE-DSS-CAMELLIA256-SHA",
	"DHE-DSS-CAMELLIA256-SHA256",
	"DHE-DSS-DES-CBC3-SHA",
	"DHE-DSS-SEED-SHA",
	"DHE-PSK-3DES-EDE-CBC-SHA",
	"DHE-PSK-AES128-CBC-SHA",
	"DHE-PSK-AES128-CBC-SHA256",
	"DHE-PSK-AES128-CCM8",
	"DHE-PSK-AES256-CBC-SHA",
	"DHE-PSK-AES256-CBC-SHA384",
	"DHE-PSK-AES256-CCM8",
	"DHE-PSK-CAMELLIA128-SHA256",
	"DHE-PSK-CAMELLIA256-SHA384",
	"DHE-PSK-NULL-SHA",
	"DHE-PSK-NULL-SHA256",
	"DHE-PSK-NULL-SHA384",
	"DHE-RSA-AES128-CCM8",
	"DHE-RSA-AES128-SHA",
	"DHE-RSA-AES128-SHA256",
	"DHE-RSA-AES256-CCM8",
	"DHE-RSA-AES256-SHA",
	"DHE-RSA-AES256-SHA256",
	"DHE-RSA-CAMELLIA128-SHA",
	"DHE-RSA-CAMELLIA128-SHA256",
	"DHE-RSA-CAMELLIA256-SHA",
	"DHE-RSA-CAMELLIA256-SHA256",
	"DHE-RSA-DES-CBC3-SHA",
	"DHE-RSA-SEED-SHA",
	"ECDHE-ECDSA-AES128-CCM",
	"ECDHE-ECDSA-AES128-CCM8",
	"ECDHE-ECDSA-AES128-SHA",
	"ECDHE-ECDSA-AES128-SHA256",
	"ECDHE-ECDSA-AES256-CCM",
	"ECDHE-ECDSA-AES256-CCM8",
	"ECDHE-ECDSA-AES256-SHA",
	"ECDHE-ECDSA-AES256-SHA384",
	"ECDHE-ECDSA-CAMELLIA128-SHA256",
	"ECDHE-ECDSA-CAMELLIA256-SHA384",
	"ECDHE-ECDSA-DES-CBC3-SHA",
	"ECDHE-ECDSA-NULL-SHA",
	"ECDHE-PSK-3DES-EDE-CBC-SHA",
	"ECDHE-PSK-AES128-CBC-SHA",
	"ECDHE-PSK-AES128-CBC-SHA256",
	"ECDHE-PSK-AES256-CBC-SHA",
	"ECDHE-PSK-AES256-CBC-SHA384",
	"ECDHE-PSK-CAMELLIA128-SHA256",
	"ECDHE-PSK-CAMELLIA256-SHA384",
	"ECDHE-PSK-NULL-SHA",
	"ECDHE-PSK-NULL-SHA256",
	"ECDHE-PSK-NULL-SHA384",
	"ECDHE-RSA-AES128-SHA",
	"ECDHE-RSA-AES128-SHA256",
	"ECDHE-RSA-AES256-SHA",
	"ECDHE-RSA-AES256-SHA384",
	"ECDHE-RSA-CAMELLIA128-SHA256",
	"ECDHE-RSA-CAMELLIA256-SHA384",
	"ECDHE-RSA-DES-CBC3-SHA",
	"ECDHE-RSA-NULL-SHA",
	"IDEA-CBC-SHA",
	"NULL-MD5",
	"NULL-SHA",
	"NULL-SHA256",
	"PSK-3DES-EDE-CBC-SHA",
	"PSK-AES128-CBC-SHA",
	"PSK-AES128-CBC-SHA256",
	"PSK-AES128-CCM",
	"PSK-AES128-CCM8",
	"PSK-AES128-GCM-SHA256",
	"PSK-AES256-CBC-SHA",
	"PSK-AES256-CBC-SHA384",
	"PSK-AES256-CCM",
	"PSK-AES256-CCM8",
	"PSK-AES256-GCM-SHA384",
	"PSK-CAMELLIA128-SHA256",
	"PSK-CAMELLIA256-SHA384",
	"PSK-CHACHA20-POLY1305",
	"PSK-NULL-SHA",
	"PSK-NULL-SHA256",
	"PSK-NULL-SHA384",
	"RSA-PSK-3DES-EDE-CBC-SHA",
	"RSA-PSK-AES128-CBC-SHA",
	"RSA-PSK-AES128-CBC-SHA256",
	"RSA-PSK-AES128-GCM-SHA256",
	"RSA-PSK-AES256-CBC-SHA",
	"RSA-PSK-AES256-CBC-SHA384",
	"RSA-PSK-AES256-GCM-SHA384",
	"RSA-PSK-CAMELLIA128-SHA256",
	"RSA-PSK-CAMELLIA256-SHA384",
	"RSA-PSK-CHACHA20-POLY1305",
	"RSA-PSK-NULL-SHA",
	"RSA-PSK-NULL-SHA256",
	"RSA-PSK-NULL-SHA384",
	"SEED-SHA",
	"SRP-3DES-EDE-CBC-SHA",
	"SRP-AES-128-CBC-SHA",
	"SRP-AES-256-CBC-SHA",
	"SRP-DSS-3DES-EDE-CBC-SHA",
	"SRP-DSS-AES-128-CBC-SHA",
	"SRP-DSS-AES-256-CBC-SHA",
	"SRP-RSA-3DES-EDE-CBC-SHA",
	"SRP-RSA-AES-128-CBC-SHA",
	"SRP-RSA-AES-256-CBC-SHA",
	"TLS_AES_128_CCM_8_SHA256",
	"TLS_DHE_DSS_3DES_EDE_CBC_SHA1",
	"TLS_DHE_DSS_AES_128_CBC_SHA1",
	"TLS_DHE_DSS_AES_128_CBC_SHA256",
	"TLS_DHE_DSS_AES_128_GCM_SHA256",
	"TLS_DHE_DSS_AES_256_CBC_SHA1",
	"TLS_DHE_DSS_AES_256_CBC_SHA256",
	"TLS_DHE_DSS_AES_256_GCM_SHA384",
	"TLS_DHE_DSS_CAMELLIA_128_CBC_SHA1",
	"TLS_DHE_DSS_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_DSS_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_DSS_CAMELLIA_256_CBC_SHA1",
	"TLS_DHE_DSS_CAMELLIA_256_CBC_SHA256",
	"TLS_DHE_DSS_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
	"TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	"TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
	"TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
	"TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	"TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
	"TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
	"TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256",
	"TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
	"TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384",
	"TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
	"TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_DSS_WITH_DES_CBC_SHA",
	"TLS_DHE_DSS_WITH_SEED_CBC_SHA",
	"TLS_DHE_PSK_3DES_EDE_CBC_SHA1",
	"TLS_DHE_PSK_AES_128_CBC_SHA1",
	"TLS_DHE_PSK_AES_128_CBC_SHA256",
	"TLS_DHE_PSK_AES_128_CCM_8",
	"TLS_DHE_PSK_AES_256_CBC_SHA1",
	"TLS_DHE_PSK_AES_256_CBC_SHA384",
	"TLS_DHE_PSK_AES_256_CCM_8",
	"TLS_DHE_PSK_ARCFOUR_128_SHA1",
	"TLS_DHE_PSK_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_PSK_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_PSK_CAMELLIA_256_CBC_SHA384",
	"TLS_DHE_PSK_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_PSK_NULL_SHA1",
	"TLS_DHE_PSK_NULL_SHA256",
	"TLS_DHE_PSK_NULL_SHA384",
	"TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
	"TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
	"TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
	"TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
	"TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
	"TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256",
	"TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
	"TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384",
	"TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
	"TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_PSK_WITH_NULL_SHA",
	"TLS_DHE_PSK_WITH_NULL_SHA256",
	"TLS_DHE_PSK_WITH_NULL_SHA384",
	"TLS_DHE_PSK_WITH_RC4_128_SHA",
	"TLS_DHE_RSA_3DES_EDE_CBC_SHA1",
	"TLS_DHE_RSA_AES_128_CBC_SHA1",
	"TLS_DHE_RSA_AES_128_CBC_SHA256",
	"TLS_DHE_RSA_AES_128_CCM_8",
	"TLS_DHE_RSA_AES_256_CBC_SHA1",
	"TLS_DHE_RSA_AES_256_CBC_SHA256",
	"TLS_DHE_RSA_AES_256_CCM_8",
	"TLS_DHE_RSA_CAMELLIA_128_CBC_SHA1",
	"TLS_DHE_RSA_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_RSA_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_RSA_CAMELLIA_256_CBC_SHA1",
	"TLS_DHE_RSA_CAMELLIA_256_CBC_SHA256",
	"TLS_DHE_RSA_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_DHE_RSA_WITH_AES_128_CCM_8",
	"TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	"TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	"TLS_DHE_RSA_WITH_AES_256_CCM_8",
	"TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DHE_RSA_WITH_DES_CBC_SHA",
	"TLS_DHE_RSA_WITH_SEED_CBC_SHA",
	"TLS_DH_ANON_3DES_EDE_CBC_SHA1",
	"TLS_DH_ANON_AES_128_CBC_SHA1",
	"TLS_DH_ANON_AES_128_CBC_SHA256",
	"TLS_DH_ANON_AES_128_GCM_SHA256",
	"TLS_DH_ANON_AES_256_CBC_SHA1",
	"TLS_DH_ANON_AES_256_CBC_SHA256",
	"TLS_DH_ANON_AES_256_GCM_SHA384",
	"TLS_DH_ANON_ARCFOUR_128_MD5",
	"TLS_DH_ANON_CAMELLIA_128_CBC_SHA1",
	"TLS_DH_ANON_CAMELLIA_128_CBC_SHA256",
	"TLS_DH_ANON_CAMELLIA_128_GCM_SHA256",
	"TLS_DH_ANON_CAMELLIA_256_CBC_SHA1",
	"TLS_DH_ANON_CAMELLIA_256_CBC_SHA256",
	"TLS_DH_ANON_CAMELLIA_256_GCM_SHA384",
	"TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
	"TLS_DH_DSS_WITH_AES_128_CBC_SHA",
	"TLS_DH_DSS_WITH_AES_128_CBC_SHA256",
	"TLS_DH_DSS_WITH_AES_128_GCM_SHA256",
	"TLS_DH_DSS_WITH_AES_256_CBC_SHA",
	"TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
	"TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
	"TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256",
	"TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256",
	"TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384",
	"TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",
	"TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DH_DSS_WITH_DES_CBC_SHA",
	"TLS_DH_DSS_WITH_SEED_CBC_SHA",
	"TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_DH_RSA_WITH_AES_128_CBC_SHA",
	"TLS_DH_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_DH_RSA_WITH_AES_256_CBC_SHA",
	"TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
	"TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DH_RSA_WITH_DES_CBC_SHA",
	"TLS_DH_RSA_WITH_SEED_CBC_SHA",
	"TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
	"TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
	"TLS_DH_anon_WITH_AES_128_CBC_SHA",
	"TLS_DH_anon_WITH_AES_128_CBC_SHA256",
	"TLS_DH_anon_WITH_AES_128_GCM_SHA256",
	"TLS_DH_anon_WITH_AES_256_CBC_SHA",
	"TLS_DH_anon_WITH_AES_256_CBC_SHA256",
	"TLS_DH_anon_WITH_AES_256_GCM_SHA384",
	"TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
	"TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
	"TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
	"TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
	"TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_DH_anon_WITH_DES_CBC_SHA",
	"TLS_DH_anon_WITH_RC4_128_MD5",
	"TLS_DH_anon_WITH_SEED_CBC_SHA",
	"TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
	"TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
	"TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
	"TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_3DES_EDE_CBC_SHA1",
	"TLS_ECDHE_ECDSA_AES_128_CBC_SHA1",
	"TLS_ECDHE_ECDSA_AES_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_AES_128_CCM",
	"TLS_ECDHE_ECDSA_AES_128_CCM_8",
	"TLS_ECDHE_ECDSA_AES_256_CBC_SHA1",
	"TLS_ECDHE_ECDSA_AES_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_AES_256_CCM",
	"TLS_ECDHE_ECDSA_AES_256_CCM_8",
	"TLS_ECDHE_ECDSA_ARCFOUR_128_SHA1",
	"TLS_ECDHE_ECDSA_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_NULL_SHA1",
	"TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
	"TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_WITH_NULL_SHA",
	"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	"TLS_ECDHE_PSK_3DES_EDE_CBC_SHA1",
	"TLS_ECDHE_PSK_AES_128_CBC_SHA1",
	"TLS_ECDHE_PSK_AES_128_CBC_SHA256",
	"TLS_ECDHE_PSK_AES_256_CBC_SHA1",
	"TLS_ECDHE_PSK_AES_256_CBC_SHA384",
	"TLS_ECDHE_PSK_ARCFOUR_128_SHA1",
	"TLS_ECDHE_PSK_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_PSK_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_PSK_NULL_SHA1",
	"TLS_ECDHE_PSK_NULL_SHA256",
	"TLS_ECDHE_PSK_NULL_SHA384",
	"TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
	"TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
	"TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
	"TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
	"TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
	"TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256",
	"TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",
	"TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_PSK_WITH_NULL_SHA",
	"TLS_ECDHE_PSK_WITH_NULL_SHA256",
	"TLS_ECDHE_PSK_WITH_NULL_SHA384",
	"TLS_ECDHE_PSK_WITH_RC4_128_SHA",
	"TLS_ECDHE_RSA_3DES_EDE_CBC_SHA1",
	"TLS_ECDHE_RSA_AES_128_CBC_SHA1",
	"TLS_ECDHE_RSA_AES_128_CBC_SHA256",
	"TLS_ECDHE_RSA_AES_256_CBC_SHA1",
	"TLS_ECDHE_RSA_AES_256_CBC_SHA384",
	"TLS_ECDHE_RSA_ARCFOUR_128_SHA1",
	"TLS_ECDHE_RSA_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_RSA_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDHE_RSA_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_RSA_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDHE_RSA_NULL_SHA1",
	"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_NULL_SHA",
	"TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	"TLS_ECDH_ANON_3DES_EDE_CBC_SHA1",
	"TLS_ECDH_ANON_AES_128_CBC_SHA1",
	"TLS_ECDH_ANON_AES_256_CBC_SHA1",
	"TLS_ECDH_ANON_ARCFOUR_128_SHA1",
	"TLS_ECDH_ANON_NULL_SHA1",
	"TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDH_ECDSA_WITH_NULL_SHA",
	"TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
	"TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_ECDH_RSA_WITH_NULL_SHA",
	"TLS_ECDH_RSA_WITH_RC4_128_SHA",
	"TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
	"TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
	"TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
	"TLS_ECDH_anon_WITH_NULL_SHA",
	"TLS_ECDH_anon_WITH_RC4_128_SHA",
	"TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
	"TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
	"TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
	"TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
	"TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
	"TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
	"TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
	"TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
	"TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
	"TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
	"TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
	"TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
	"TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
	"TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
	"TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
	"TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
	"TLS_KRB5_WITH_DES_CBC_MD5",
	"TLS_KRB5_WITH_DES_CBC_SHA",
	"TLS_KRB5_WITH_IDEA_CBC_MD5",
	"TLS_KRB5_WITH_IDEA_CBC_SHA",
	"TLS_KRB5_WITH_RC4_128_MD5",
	"TLS_KRB5_WITH_RC4_128_SHA",
	"TLS_NULL_WITH_NULL_NULL",
	"TLS_PSK_3DES_EDE_CBC_SHA1",
	"TLS_PSK_AES_128_CBC_SHA1",
	"TLS_PSK_AES_128_CBC_SHA256",
	"TLS_PSK_AES_128_CCM",
	"TLS_PSK_AES_128_CCM_8",
	"TLS_PSK_AES_128_GCM_SHA256",
	"TLS_PSK_AES_256_CBC_SHA1",
	"TLS_PSK_AES_256_CBC_SHA384",
	"TLS_PSK_AES_256_CCM",
	"TLS_PSK_AES_256_CCM_8",
	"TLS_PSK_AES_256_GCM_SHA384",
	"TLS_PSK_ARCFOUR_128_SHA1",
	"TLS_PSK_CAMELLIA_128_CBC_SHA256",
	"TLS_PSK_CAMELLIA_128_GCM_SHA256",
	"TLS_PSK_CAMELLIA_256_CBC_SHA384",
	"TLS_PSK_CAMELLIA_256_GCM_SHA384",
	"TLS_PSK_CHACHA20_POLY1305",
	"TLS_PSK_DHE_WITH_AES_128_CCM_8",
	"TLS_PSK_DHE_WITH_AES_256_CCM_8",
	"TLS_PSK_NULL_SHA1",
	"TLS_PSK_NULL_SHA256",
	"TLS_PSK_NULL_SHA384",
	"TLS_PSK_WITH_3DES_EDE_CBC_SHA",
	"TLS_PSK_WITH_AES_128_CBC_SHA",
	"TLS_PSK_WITH_AES_128_CBC_SHA256",
	"TLS_PSK_WITH_AES_128_CCM",
	"TLS_PSK_WITH_AES_128_CCM_8",
	"TLS_PSK_WITH_AES_128_GCM_SHA256",
	"TLS_PSK_WITH_AES_256_CBC_SHA",
	"TLS_PSK_WITH_AES_256_CBC_SHA384",
	"TLS_PSK_WITH_AES_256_CCM",
	"TLS_PSK_WITH_AES_256_CCM_8",
	"TLS_PSK_WITH_AES_256_GCM_SHA384",
	"TLS_PSK_WITH_ARIA_128_CBC_SHA256",
	"TLS_PSK_WITH_ARIA_128_GCM_SHA256",
	"TLS_PSK_WITH_ARIA_256_CBC_SHA384",
	"TLS_PSK_WITH_ARIA_256_GCM_SHA384",
	"TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
	"TLS_PSK_WITH_NULL_SHA",
	"TLS_PSK_WITH_NULL_SHA256",
	"TLS_PSK_WITH_NULL_SHA384",
	"TLS_PSK_WITH_RC4_128_SHA",
	"TLS_RSA_3DES_EDE_CBC_SHA1",
	"TLS_RSA_AES_128_CBC_SHA1",
	"TLS_RSA_AES_128_CBC_SHA256",
	"TLS_RSA_AES_128_CCM",
	"TLS_RSA_AES_128_CCM_8",
	"TLS_RSA_AES_128_GCM_SHA256",
	"TLS_RSA_AES_256_CBC_SHA1",
	"TLS_RSA_AES_256_CBC_SHA256",
	"TLS_RSA_AES_256_CCM",
	"TLS_RSA_AES_256_CCM_8",
	"TLS_RSA_AES_256_GCM_SHA384",
	"TLS_RSA_ARCFOUR_128_MD5",
	"TLS_RSA_ARCFOUR_128_SHA1",
	"TLS_RSA_CAMELLIA_128_CBC_SHA1",
	"TLS_RSA_CAMELLIA_128_CBC_SHA256",
	"TLS_RSA_CAMELLIA_128_GCM_SHA256",
	"TLS_RSA_CAMELLIA_256_CBC_SHA1",
	"TLS_RSA_CAMELLIA_256_CBC_SHA256",
	"TLS_RSA_CAMELLIA_256_GCM_SHA384",
	"TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
	"TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
	"TLS_RSA_EXPORT_WITH_RC4_40_MD5",
	"TLS_RSA_NULL_MD5",
	"TLS_RSA_NULL_SHA1",
	"TLS_RSA_NULL_SHA256",
	"TLS_RSA_PSK_3DES_EDE_CBC_SHA1",
	"TLS_RSA_PSK_AES_128_CBC_SHA1",
	"TLS_RSA_PSK_AES_128_CBC_SHA256",
	"TLS_RSA_PSK_AES_128_GCM_SHA256",
	"TLS_RSA_PSK_AES_256_CBC_SHA1",
	"TLS_RSA_PSK_AES_256_CBC_SHA384",
	"TLS_RSA_PSK_AES_256_GCM_SHA384",
	"TLS_RSA_PSK_ARCFOUR_128_SHA1",
	"TLS_RSA_PSK_CAMELLIA_128_CBC_SHA256",
	"TLS_RSA_PSK_CAMELLIA_128_GCM_SHA256",
	"TLS_RSA_PSK_CAMELLIA_256_CBC_SHA384",
	"TLS_RSA_PSK_CAMELLIA_256_GCM_SHA384",
	"TLS_RSA_PSK_CHACHA20_POLY1305",
	"TLS_RSA_PSK_NULL_SHA1",
	"TLS_RSA_PSK_NULL_SHA256",
	"TLS_RSA_PSK_NULL_SHA384",
	"TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
	"TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
	"TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
	"TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
	"TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
	"TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
	"TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
	"TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256",
	"TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
	"TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384",
	"TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
	"TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	"TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
	"TLS_RSA_PSK_WITH_NULL_SHA",
	"TLS_RSA_PSK_WITH_NULL_SHA256",
	"TLS_RSA_PSK_WITH_NULL_SHA384",
	"TLS_RSA_PSK_WITH_RC4_128_SHA",
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_RSA_WITH_AES_128_CBC_SHA",
	"TLS_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_RSA_WITH_AES_128_CCM",
	"TLS_RSA_WITH_AES_128_CCM_8",
	"TLS_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_RSA_WITH_AES_256_CBC_SHA",
	"TLS_RSA_WITH_AES_256_CBC_SHA256",
	"TLS_RSA_WITH_AES_256_CCM",
	"TLS_RSA_WITH_AES_256_CCM_8",
	"TLS_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_RSA_WITH_ARIA_128_CBC_SHA256",
	"TLS_RSA_WITH_ARIA_128_GCM_SHA256",
	"TLS_RSA_WITH_ARIA_256_CBC_SHA384",
	"TLS_RSA_WITH_ARIA_256_GCM_SHA384",
	"TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
	"TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	"TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	"TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
	"TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	"TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	"TLS_RSA_WITH_DES_CBC_SHA",
	"TLS_RSA_WITH_IDEA_CBC_SHA",
	"TLS_RSA_WITH_NULL_MD5",
	"TLS_RSA_WITH_NULL_SHA",
	"TLS_RSA_WITH_NULL_SHA256",
	"TLS_RSA_WITH_RC4_128_MD5",
	"TLS_RSA_WITH_RC4_128_SHA",
	"TLS_RSA_WITH_SEED_CBC_SHA",
	"TLS_SHA256_SHA256",
	"TLS_SHA384_SHA384",
	"TLS_SM4_CCM_SM3",
	"TLS_SM4_GCM_SM3",
	"TLS_SRP_SHA_3DES_EDE_CBC_SHA1",
	"TLS_SRP_SHA_AES_128_CBC_SHA1",
	"TLS_SRP_SHA_AES_256_CBC_SHA1",
	"TLS_SRP_SHA_DSS_3DES_EDE_CBC_SHA1",
	"TLS_SRP_SHA_DSS_AES_128_CBC_SHA1",
	"TLS_SRP_SHA_DSS_AES_256_CBC_SHA1",
	"TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
	"TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
	"TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
	"TLS_SRP_SHA_RSA_3DES_EDE_CBC_SHA1",
	"TLS_SRP_SHA_RSA_AES_128_CBC_SHA1",
	"TLS_SRP_SHA_RSA_AES_256_CBC_SHA1",
	"TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
	"TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
	"TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
	"TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
	"TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
	"TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
}

` + ddPolicyTaggableTypes + `
_expression_may_read(alarm, qi, _, _) if dd.has_unknown(alarm, "attrs", ["metric_query", qi, "expression"])

_expression_may_read(_, _, q, other) if {
	is_string(q.expression)
	other.id in regex.find_n(` + "`[A-Za-z_][A-Za-z0-9_]*`" + `, q.expression, -1)
}

# A query whose id is unknown may be the one the expression names.
_expression_may_read(_, _, q, other) if {
	is_string(q.expression)
	not is_string(other.id)
}

# mf may publish the metric of alarm at metric.path: one of its metric
# transformations has the same name, namespace and dimensions, and publishes
# the unit the alarm asks for. A transformation that is unknown, or generated
# by a dynamic block, may publish any metric.
_filter_may_publish(mf, _, _) if dd.has_unknown(mf, "attrs", ["metric_transformation"])

_filter_may_publish(mf, alarm, metric) if {
	some ti, t in dd.blocks(mf, ["metric_transformation"])
	tp := ["metric_transformation", ti]
	_may_be_same_name(alarm, array.concat(metric.path, ["metric_name"]), mf, array.concat(tp, ["name"]))
	_may_be_same_name(alarm, array.concat(metric.path, ["namespace"]), mf, array.concat(tp, ["namespace"]))
	_dimensions_may_be_same(alarm, array.concat(metric.path, ["dimensions"]), mf, array.concat(tp, ["dimensions"]))
	_unit_may_be_published(object.get(metric.metric, "unit", null), mf, tp, t)
}

# _may_be_same(a, ap, b, bp): the value of a at ap may be the value of b at bp.
_may_be_same(a, ap, _, _) if dd.has_unknown(a, "attrs", ap)

_may_be_same(_, _, b, bp) if dd.has_unknown(b, "attrs", bp)

_may_be_same(a, ap, b, bp) if _attr_at(a, ap) == _attr_at(b, bp)

_attr_at(res, path) := object.get(res.attrs, path, null)

# A metric name or namespace is a non-empty string: an empty one names no
# metric.
_may_be_same_name(a, ap, b, bp) if {
	_may_be_same(a, ap, b, bp)
	_attr_at(a, ap) != ""
	_attr_at(b, bp) != ""
}

_dimensions_may_be_same(a, ap, _, _) if dd.has_unknown(a, "attrs", ap)

_dimensions_may_be_same(_, _, b, bp) if dd.has_unknown(b, "attrs", bp)

_dimensions_may_be_same(a, ap, b, bp) if {
	keys := dd.map_keys(a, "attrs", ap)
	keys == dd.map_keys(b, "attrs", bp)
	every k in keys {
		_may_be_same(a, array.concat(ap, [k]), b, array.concat(bp, [k]))
	}
}

# The alarm's unit may be one the transformation at tp, t, publishes: an
# alarm that names no unit, or an unknown one, accepts any, and a
# transformation without a unit publishes "None".
_unit_may_be_published(unit, _, _, _) if not is_string(unit)

_unit_may_be_published("", _, _, _)

_unit_may_be_published(_, mf, tp, _) if dd.has_unknown(mf, "attrs", array.concat(tp, ["unit"]))

_unit_may_be_published(unit, _, _, t) if unit == _published_unit(object.get(t, "unit", null))

_published_unit(unit) := "None" if {
	unit in {null, ""}
} else := unit

# cloudwatch_filter_has_clauses(mf, clauses) is true when the pattern of the
# log metric filter mf, as the scanner parses it (computed.filter_expr),
# compares, for each clause {"selector", "op", "value"}, clause.selector with
# clause.value by clause.op somewhere (quotes around the value aside). It is
# false when the pattern could not be parsed.
cloudwatch_filter_has_clauses(mf, clauses) if {
	expr := mf.computed.filter_expr
	every clause in clauses {
		count(_filter_comparisons(expr, clause)) > 0
	}
}

# cloudwatch_filter_requires_clauses(mf, clauses) is true when the pattern of
# the log metric filter mf matches only events every clause matches: for each
# clause, the pattern cannot match once its comparisons equal to the clause
# are false, whatever its other comparisons are.
cloudwatch_filter_requires_clauses(mf, clauses) if {
	expr := mf.computed.filter_expr
	every clause in clauses {
		_filter_root_decided(expr, "&&", _filter_comparisons(expr, clause))
	}
}

# cloudwatch_filter_accepts_each(mf, clauses, guard) is true when the pattern
# of the log metric filter mf compares each clause, and matches every event
# that matches the clause and guard, whatever its other comparisons are: each
# clause is an alternative of the pattern, alone or next to guard (e.g.
# "$.eventSource = ec2.amazonaws.com" for EC2 events).
cloudwatch_filter_accepts_each(mf, clauses, guard) if {
	expr := mf.computed.filter_expr
	every clause in clauses {
		matching := _filter_comparisons(expr, clause)
		count(matching) > 0
		_filter_root_decided(expr, "||", matching | _filter_comparisons(expr, guard))
	}
}

# The keys of the comparisons of expr equal to clause; a key is the path of a
# node joined with "/" (the root is "").
_filter_comparisons(expr, clause) := {concat("/", p) |
	walk(expr, [p, node])
	is_object(node)
	node._selector == clause.selector
	node._op == clause.op
	_filter_value_is(node._value, clause.value)
}

_filter_value_is(raw, value) if trim(raw, "\"") == value

_filter_value_is(raw, value) if trim(raw, "'") == value

# _filter_root_decided(expr, op, seeds) is true when the root of expr is
# decided once the comparisons seeds are: a node joining with op is decided
# when either side is, a node joining with the other connective when both
# are. With "&&", decided means "cannot match"; with "||", "matches".
_filter_root_decided(expr, op, seeds) if {
	nodes := {concat("/", p) | walk(expr, [p, node]); is_object(node); is_string(node._op)}
	either := {concat("/", array.concat(p, [side])): {concat("/", p)} |
		walk(expr, [p, node])
		is_object(node)
		node._op == op
		some side in ["_left", "_right"]
	}
	edges := object.union({k: set() | some k in nodes}, either)
	both := [[concat("/", p), concat("/", array.concat(p, ["_left"])), concat("/", array.concat(p, ["_right"]))] |
		walk(expr, [p, node])
		is_object(node)
		node._op == _other_connective[op]
	]
	"" in _decide_32(edges, both, seeds)
}

_other_connective := {"&&": "||", "||": "&&"}

# Each stage doubles the rounds of the previous one; a round propagates
# through the "either" edges, then decides the "both" nodes. 32 rounds cover
# 32 alternations of && and || on a path, past any real pattern.
_decide_1(edges, both, seeds) := reached | {b[0] | some b in both; b[1] in reached; b[2] in reached} if {
	reached := graph.reachable(edges, seeds)
}

_decide_2(edges, both, seeds) := _decide_1(edges, both, _decide_1(edges, both, seeds))

_decide_4(edges, both, seeds) := _decide_2(edges, both, _decide_2(edges, both, seeds))

_decide_8(edges, both, seeds) := _decide_4(edges, both, _decide_4(edges, both, seeds))

_decide_16(edges, both, seeds) := _decide_8(edges, both, _decide_8(edges, both, seeds))

_decide_32(edges, both, seeds) := _decide_16(edges, both, _decide_16(edges, both, seeds))

_as_list(x) := x if {
	is_array(x)
} else := [x] if {
	x != null
} else := []
`

// ddPolicyTaggableTypes is the part of DDPolicyLibraryCode that lists the
// resource types the rules requiring tags or labels check.
//
//nolint:misspell // provider resource type names, such as aws_fsx_lustre_file_system
const ddPolicyTaggableTypes = `# aws_taggable_types, azure_taggable_types and gcp_labelable_types are the
# resource types that take tags (AWS, Azure) or labels (Google Cloud), which
# the rules requiring tags check.
aws_taggable_types := {
	"aws_accessanalyzer_analyzer",
	"aws_acm_certificate",
	"aws_acmpca_certificate_authority",
	"aws_ami",
	"aws_ami_copy",
	"aws_ami_from_instance",
	"aws_api_gateway_api_key",
	"aws_api_gateway_client_certificate",
	"aws_api_gateway_domain_name",
	"aws_api_gateway_rest_api",
	"aws_api_gateway_stage",
	"aws_api_gateway_usage_plan",
	"aws_api_gateway_vpc_link",
	"aws_apigatewayv2_api",
	"aws_apigatewayv2_domain_name",
	"aws_apigatewayv2_stage",
	"aws_apigatewayv2_vpc_link",
	"aws_appmesh_gateway_route",
	"aws_appmesh_mesh",
	"aws_appmesh_route",
	"aws_appmesh_virtual_gateway",
	"aws_appmesh_virtual_node",
	"aws_appmesh_virtual_router",
	"aws_appmesh_virtual_service",
	"aws_appsync_graphql_api",
	"aws_athena_workgroup",
	"aws_autoscaling_group",
	"aws_backup_plan",
	"aws_backup_vault",
	"aws_batch_compute_environment",
	"aws_batch_job_definition",
	"aws_batch_job_queue",
	"aws_cloud9_environment_ec2",
	"aws_cloudformation_stack",
	"aws_cloudformation_stack_set",
	"aws_cloudfront_distribution",
	"aws_cloudhsm_v2_cluster",
	"aws_cloudtrail",
	"aws_cloudwatch_composite_alarm",
	"aws_cloudwatch_event_bus",
	"aws_cloudwatch_event_rule",
	"aws_cloudwatch_log_group",
	"aws_cloudwatch_metric_alarm",
	"aws_codeartifact_domain",
	"aws_codeartifact_repository",
	"aws_codebuild_project",
	"aws_codebuild_report_group",
	"aws_codecommit_repository",
	"aws_codedeploy_app",
	"aws_codedeploy_deployment_group",
	"aws_codepipeline_webhook",
	"aws_codestarconnections_connection",
	"aws_codestarnotifications_notification_rule",
	"aws_cognito_identity_pool",
	"aws_cognito_user_pool",
	"aws_config_aggregate_authorization",
	"aws_config_config_rule",
	"aws_config_configuration_aggregator",
	"aws_customer_gateway",
	"aws_datapipeline_pipeline",
	"aws_datasync_agent",
	"aws_datasync_location_efs",
	"aws_datasync_location_fsx_windows_file_system",
	"aws_datasync_location_nfs",
	"aws_datasync_location_s3",
	"aws_datasync_location_smb",
	"aws_datasync_task",
	"aws_dax_cluster",
	"aws_db_cluster_snapshot",
	"aws_db_event_subscription",
	"aws_db_instance",
	"aws_db_option_group",
	"aws_db_parameter_group",
	"aws_db_proxy",
	"aws_db_proxy_endpoint",
	"aws_db_security_group",
	"aws_db_subnet_group",
	"aws_default_network_acl",
	"aws_default_route_table",
	"aws_default_security_group",
	"aws_default_subnet",
	"aws_directory_service_directory",
	"aws_dlm_lifecycle_policy",
	"aws_dms_certificate",
	"aws_dms_endpoint",
	"aws_dms_event_subscription",
	"aws_dms_replication_instance",
	"aws_dms_replication_subnet_group",
	"aws_dms_replication_task",
	"aws_docdb_cluster",
	"aws_docdb_cluster_instance",
	"aws_docdb_cluster_parameter_group",
	"aws_docdb_subnet_group",
	"aws_dx_connection",
	"aws_dx_hosted_private_virtual_interface_accepter",
	"aws_dx_hosted_public_virtual_interface",
	"aws_dx_hosted_transit_virtual_interface_accepter",
	"aws_dx_lag",
	"aws_dx_private_virtual_interface",
	"aws_dx_public_virtual_interface",
	"aws_dx_transit_virtual_interface",
	"aws_dynamodb_table",
	"aws_ebs_snapshot",
	"aws_ebs_snapshot_copy",
	"aws_ebs_volume",
	"aws_ec2_capacity_reservation",
	"aws_ec2_carrier_gateway",
	"aws_ec2_client_vpn_endpoint",
	"aws_ec2_fleet",
	"aws_ec2_local_gateway_route_table_vpc_association",
	"aws_ec2_managed_prefix_list",
	"aws_ec2_traffic_mirror_filter",
	"aws_ec2_traffic_mirror_session",
	"aws_ec2_traffic_mirror_target",
	"aws_ec2_transit_gateway",
	"aws_ec2_transit_gateway_peering_attachment",
	"aws_ec2_transit_gateway_peering_attachment_accepter",
	"aws_ec2_transit_gateway_route_table",
	"aws_ec2_transit_gateway_vpc_attachment",
	"aws_ec2_transit_gateway_vpc_attachment_accepter",
	"aws_ecr_repository",
	"aws_ecs_capacity_provider",
	"aws_ecs_cluster",
	"aws_ecs_service",
	"aws_ecs_task_definition",
	"aws_efs_access_point",
	"aws_efs_file_system",
	"aws_egress_only_internet_gateway",
	"aws_eip",
	"aws_eks_addon",
	"aws_eks_cluster",
	"aws_eks_fargate_profile",
	"aws_eks_node_group",
	"aws_elastic_beanstalk_application",
	"aws_elastic_beanstalk_application_version",
	"aws_elastic_beanstalk_environment",
	"aws_elasticache_cluster",
	"aws_elasticache_replication_group",
	"aws_elasticache_subnet_group",
	"aws_elasticsearch_domain",
	"aws_elb",
	"aws_emr_cluster",
	"aws_flow_log",
	"aws_fsx_lustre_file_system",
	"aws_fsx_windows_file_system",
	"aws_gamelift_alias",
	"aws_gamelift_build",
	"aws_gamelift_fleet",
	"aws_gamelift_game_session_queue",
	"aws_glacier_vault",
	"aws_globalaccelerator_accelerator",
	"aws_glue_crawler",
	"aws_glue_dev_endpoint",
	"aws_glue_job",
	"aws_glue_ml_transform",
	"aws_glue_registry",
	"aws_glue_schema",
	"aws_glue_trigger",
	"aws_glue_workflow",
	"aws_guardduty_detector",
	"aws_guardduty_filter",
	"aws_guardduty_ipset",
	"aws_guardduty_threatintelset",
	"aws_iam_instance_profile",
	"aws_iam_openid_connect_provider",
	"aws_iam_policy",
	"aws_iam_role",
	"aws_iam_saml_provider",
	"aws_iam_server_certificate",
	"aws_iam_user",
	"aws_imagebuilder_component",
	"aws_imagebuilder_distribution_configuration",
	"aws_imagebuilder_image",
	"aws_imagebuilder_image_pipeline",
	"aws_imagebuilder_image_recipe",
	"aws_imagebuilder_infrastructure_configuration",
	"aws_inspector_assessment_template",
	"aws_instance",
	"aws_internet_gateway",
	"aws_iot_topic_rule",
	"aws_key_pair",
	"aws_kinesis_analytics_application",
	"aws_kinesis_firehose_delivery_stream",
	"aws_kinesis_stream",
	"aws_kinesis_video_stream",
	"aws_kinesisanalyticsv2_application",
	"aws_kms_external_key",
	"aws_kms_key",
	"aws_lambda_function",
	"aws_launch_template",
	"aws_lb",
	"aws_lb_target_group",
	"aws_licensemanager_license_configuration",
	"aws_lightsail_instance",
	"aws_media_convert_queue",
	"aws_media_package_channel",
	"aws_media_store_container",
	"aws_mq_broker",
	"aws_mq_configuration",
	"aws_msk_cluster",
	"aws_mwaa_environment",
	"aws_nat_gateway",
	"aws_neptune_cluster",
	"aws_neptune_cluster_instance",
	"aws_neptune_cluster_parameter_group",
	"aws_neptune_event_subscription",
	"aws_neptune_parameter_group",
	"aws_neptune_subnet_group",
	"aws_network_acl",
	"aws_network_interface",
	"aws_networkfirewall_firewall",
	"aws_networkfirewall_firewall_policy",
	"aws_networkfirewall_rule_group",
	"aws_opsworks_custom_layer",
	"aws_opsworks_ganglia_layer",
	"aws_opsworks_haproxy_layer",
	"aws_opsworks_java_app_layer",
	"aws_opsworks_memcached_layer",
	"aws_opsworks_mysql_layer",
	"aws_opsworks_nodejs_app_layer",
	"aws_opsworks_php_app_layer",
	"aws_opsworks_rails_app_layer",
	"aws_opsworks_stack",
	"aws_opsworks_static_web_layer",
	"aws_organizations_account",
	"aws_organizations_organizational_unit",
	"aws_organizations_policy",
	"aws_pinpoint_app",
	"aws_placement_group",
	"aws_qldb_ledger",
	"aws_ram_resource_share",
	"aws_rds_cluster",
	"aws_rds_cluster_endpoint",
	"aws_rds_cluster_instance",
	"aws_rds_cluster_parameter_group",
	"aws_redshift_cluster",
	"aws_redshift_event_subscription",
	"aws_redshift_parameter_group",
	"aws_redshift_snapshot_copy_grant",
	"aws_redshift_snapshot_schedule",
	"aws_redshift_subnet_group",
	"aws_resourcegroups_group",
	"aws_route53_health_check",
	"aws_route53_resolver_endpoint",
	"aws_route53_resolver_firewall_domain_list",
	"aws_route53_resolver_firewall_rule_group",
	"aws_route53_resolver_firewall_rule_group_association",
	"aws_route53_resolver_query_log_config",
	"aws_route53_resolver_rule",
	"aws_route53_zone",
	"aws_route_table",
	"aws_s3_bucket",
	"aws_s3_bucket_object",
	"aws_s3_object_copy",
	"aws_s3control_bucket",
	"aws_sagemaker_app",
	"aws_sagemaker_domain",
	"aws_sagemaker_endpoint",
	"aws_sagemaker_endpoint_configuration",
	"aws_sagemaker_feature_group",
	"aws_sagemaker_image",
	"aws_sagemaker_model",
	"aws_sagemaker_model_package_group",
	"aws_sagemaker_notebook_instance",
	"aws_sagemaker_user_profile",
	"aws_secretsmanager_secret",
	"aws_security_group",
	"aws_serverlessapplicationrepository_cloudformation_stack",
	"aws_service_discovery_http_namespace",
	"aws_service_discovery_private_dns_namespace",
	"aws_service_discovery_public_dns_namespace",
	"aws_service_discovery_service",
	"aws_servicecatalog_portfolio",
	"aws_sfn_activity",
	"aws_sfn_state_machine",
	"aws_shield_protection",
	"aws_signer_signing_profile",
	"aws_sns_topic",
	"aws_spot_fleet_request",
	"aws_spot_instance_request",
	"aws_sqs_queue",
	"aws_ssm_activation",
	"aws_ssm_document",
	"aws_ssm_maintenance_window",
	"aws_ssm_parameter",
	"aws_ssm_patch_baseline",
	"aws_ssoadmin_permission_set",
	"aws_storagegateway_cached_iscsi_volume",
	"aws_storagegateway_gateway",
	"aws_storagegateway_nfs_file_share",
	"aws_storagegateway_smb_file_share",
	"aws_storagegateway_stored_iscsi_volume",
	"aws_storagegateway_tape_pool",
	"aws_subnet",
	"aws_swf_domain",
	"aws_synthetics_canary",
	"aws_transfer_server",
	"aws_transfer_user",
	"aws_vpc",
	"aws_vpc_dhcp_options",
	"aws_vpc_endpoint",
	"aws_vpc_endpoint_service",
	"aws_vpc_peering_connection",
	"aws_vpc_peering_connection_accepter",
	"aws_vpn_connection",
	"aws_vpn_gateway",
	"aws_waf_rate_based_rule",
	"aws_waf_rule",
	"aws_waf_rule_group",
	"aws_waf_web_acl",
	"aws_wafregional_rate_based_rule",
	"aws_wafregional_rule",
	"aws_wafregional_rule_group",
	"aws_wafregional_web_acl",
	"aws_wafv2_ip_set",
	"aws_wafv2_regex_pattern_set",
	"aws_wafv2_rule_group",
	"aws_wafv2_web_acl",
	"aws_workspaces_directory",
	"aws_workspaces_ip_group",
	"aws_workspaces_workspace",
	"aws_xray_group",
	"aws_xray_sampling_rule",
}

azure_taggable_types := {
	"azurerm_aadb2c_directory",
	"azurerm_active_directory_domain_service",
	"azurerm_analysis_services_server",
	"azurerm_api_connection",
	"azurerm_api_management",
	"azurerm_api_management_named_value",
	"azurerm_app_configuration",
	"azurerm_app_configuration_feature",
	"azurerm_app_configuration_key",
	"azurerm_app_service",
	"azurerm_app_service_certificate",
	"azurerm_app_service_certificate_order",
	"azurerm_app_service_environment",
	"azurerm_app_service_environment_v3",
	"azurerm_app_service_managed_certificate",
	"azurerm_app_service_plan",
	"azurerm_app_service_slot",
	"azurerm_application_gateway",
	"azurerm_application_insights",
	"azurerm_application_insights_standard_web_test",
	"azurerm_application_insights_web_test",
	"azurerm_application_insights_workbook",
	"azurerm_application_insights_workbook_template",
	"azurerm_application_load_balancer",
	"azurerm_application_load_balancer_frontend",
	"azurerm_application_load_balancer_subnet_association",
	"azurerm_application_security_group",
	"azurerm_arc_kubernetes_cluster",
	"azurerm_arc_machine_extension",
	"azurerm_arc_private_link_scope",
	"azurerm_arc_resource_bridge_appliance",
	"azurerm_attestation_provider",
	"azurerm_automanage_configuration",
	"azurerm_automation_account",
	"azurerm_automation_dsc_configuration",
	"azurerm_automation_python3_package",
	"azurerm_automation_runbook",
	"azurerm_automation_watcher",
	"azurerm_availability_set",
	"azurerm_bastion_host",
	"azurerm_batch_account",
	"azurerm_bot_channels_registration",
	"azurerm_bot_connection",
	"azurerm_bot_service_azure_bot",
	"azurerm_bot_web_app",
	"azurerm_capacity_reservation",
	"azurerm_capacity_reservation_group",
	"azurerm_cdn_endpoint",
	"azurerm_cdn_frontdoor_endpoint",
	"azurerm_cdn_frontdoor_firewall_policy",
	"azurerm_cdn_frontdoor_profile",
	"azurerm_cdn_profile",
	"azurerm_cognitive_account",
	"azurerm_communication_service",
	"azurerm_confidential_ledger",
	"azurerm_container_app",
	"azurerm_container_app_environment",
	"azurerm_container_app_environment_certificate",
	"azurerm_container_group",
	"azurerm_container_registry",
	"azurerm_container_registry_agent_pool",
	"azurerm_container_registry_task",
	"azurerm_container_registry_webhook",
	"azurerm_cosmosdb_account",
	"azurerm_cosmosdb_cassandra_cluster",
	"azurerm_cosmosdb_postgresql_cluster",
	"azurerm_custom_ip_prefix",
	"azurerm_custom_provider",
	"azurerm_dashboard",
	"azurerm_dashboard_grafana",
	"azurerm_data_factory",
	"azurerm_data_protection_backup_vault",
	"azurerm_data_protection_resource_guard",
	"azurerm_data_share_account",
	"azurerm_database_migration_project",
	"azurerm_database_migration_service",
	"azurerm_databox_edge_device",
	"azurerm_databricks_access_connector",
	"azurerm_databricks_workspace",
	"azurerm_datadog_monitor",
	"azurerm_dedicated_hardware_security_module",
	"azurerm_dedicated_host",
	"azurerm_dedicated_host_group",
	"azurerm_dev_center",
	"azurerm_dev_center_project",
	"azurerm_dev_test_global_vm_shutdown_schedule",
	"azurerm_dev_test_lab",
	"azurerm_dev_test_linux_virtual_machine",
	"azurerm_dev_test_policy",
	"azurerm_dev_test_schedule",
	"azurerm_dev_test_virtual_network",
	"azurerm_dev_test_windows_virtual_machine",
	"azurerm_digital_twins_instance",
	"azurerm_disk_access",
	"azurerm_disk_encryption_set",
	"azurerm_disk_pool",
	"azurerm_dns_a_record",
	"azurerm_dns_aaaa_record",
	"azurerm_dns_caa_record",
	"azurerm_dns_cname_record",
	"azurerm_dns_mx_record",
	"azurerm_dns_ns_record",
	"azurerm_dns_ptr_record",
	"azurerm_dns_srv_record",
	"azurerm_dns_txt_record",
	"azurerm_dns_zone",
	"azurerm_elastic_cloud_elasticsearch",
	"azurerm_email_communication_service",
	"azurerm_eventgrid_domain",
	"azurerm_eventgrid_system_topic",
	"azurerm_eventgrid_topic",
	"azurerm_eventhub_cluster",
	"azurerm_eventhub_namespace",
	"azurerm_express_route_circuit",
	"azurerm_express_route_gateway",
	"azurerm_express_route_port",
	"azurerm_firewall",
	"azurerm_firewall_policy",
	"azurerm_fluid_relay_server",
	"azurerm_frontdoor",
	"azurerm_frontdoor_firewall_policy",
	"azurerm_function_app",
	"azurerm_function_app_slot",
	"azurerm_gallery_application",
	"azurerm_gallery_application_version",
	"azurerm_graph_account",
	"azurerm_graph_services_account",
	"azurerm_hdinsight_hadoop_cluster",
	"azurerm_hdinsight_hbase_cluster",
	"azurerm_hdinsight_interactive_query_cluster",
	"azurerm_hdinsight_kafka_cluster",
	"azurerm_hdinsight_spark_cluster",
	"azurerm_healthbot",
	"azurerm_healthcare_dicom_service",
	"azurerm_healthcare_fhir_service",
	"azurerm_healthcare_medtech_service",
	"azurerm_healthcare_service",
	"azurerm_healthcare_workspace",
	"azurerm_hpc_cache",
	"azurerm_image",
	"azurerm_integration_service_environment",
	"azurerm_iot_security_solution",
	"azurerm_iot_time_series_insights_event_source_eventhub",
	"azurerm_iot_time_series_insights_event_source_iothub",
	"azurerm_iot_time_series_insights_gen2_environment",
	"azurerm_iot_time_series_insights_reference_data_set",
	"azurerm_iot_time_series_insights_standard_environment",
	"azurerm_iotcentral_application",
	"azurerm_iothub",
	"azurerm_iothub_device_update_account",
	"azurerm_iothub_device_update_instance",
	"azurerm_iothub_dps",
	"azurerm_ip_group",
	"azurerm_key_vault",
	"azurerm_key_vault_certificate",
	"azurerm_key_vault_key",
	"azurerm_key_vault_managed_hardware_security_module",
	"azurerm_key_vault_managed_storage_account",
	"azurerm_key_vault_managed_storage_account_sas_token_definition",
	"azurerm_key_vault_secret",
	"azurerm_kubernetes_cluster",
	"azurerm_kubernetes_cluster_node_pool",
	"azurerm_kubernetes_fleet_manager",
	"azurerm_kusto_cluster",
	"azurerm_lab_service_lab",
	"azurerm_lab_service_plan",
	"azurerm_lb",
	"azurerm_linux_function_app",
	"azurerm_linux_function_app_slot",
	"azurerm_linux_virtual_machine",
	"azurerm_linux_virtual_machine_scale_set",
	"azurerm_linux_web_app",
	"azurerm_linux_web_app_slot",
	"azurerm_load_test",
	"azurerm_local_network_gateway",
	"azurerm_log_analytics_cluster",
	"azurerm_log_analytics_query_pack",
	"azurerm_log_analytics_query_pack_query",
	"azurerm_log_analytics_saved_search",
	"azurerm_log_analytics_solution",
	"azurerm_log_analytics_workspace",
	"azurerm_logic_app_integration_account",
	"azurerm_logic_app_standard",
	"azurerm_logic_app_workflow",
	"azurerm_logz_monitor",
	"azurerm_logz_sub_account",
	"azurerm_machine_learning_compute_cluster",
	"azurerm_machine_learning_compute_instance",
	"azurerm_machine_learning_datastore_blobstorage",
	"azurerm_machine_learning_datastore_datalake_gen2",
	"azurerm_machine_learning_datastore_fileshare",
	"azurerm_machine_learning_inference_cluster",
	"azurerm_machine_learning_synapse_spark",
	"azurerm_machine_learning_workspace",
	"azurerm_maintenance_configuration",
	"azurerm_managed_application",
	"azurerm_managed_application_definition",
	"azurerm_managed_disk",
	"azurerm_managed_lustre_file_system",
	"azurerm_management_group_template_deployment",
	"azurerm_maps_account",
	"azurerm_maps_creator",
	"azurerm_mariadb_server",
	"azurerm_media_live_event",
	"azurerm_media_services_account",
	"azurerm_media_streaming_endpoint",
	"azurerm_mobile_network",
	"azurerm_mobile_network_attached_data_network",
	"azurerm_mobile_network_data_network",
	"azurerm_mobile_network_packet_core_control_plane",
	"azurerm_mobile_network_packet_core_data_plane",
	"azurerm_mobile_network_service",
	"azurerm_mobile_network_sim_group",
	"azurerm_mobile_network_sim_policy",
	"azurerm_mobile_network_site",
	"azurerm_mobile_network_slice",
	"azurerm_monitor_action_group",
	"azurerm_monitor_action_rule_action_group",
	"azurerm_monitor_action_rule_suppression",
	"azurerm_monitor_activity_log_alert",
	"azurerm_monitor_alert_processing_rule_action_group",
	"azurerm_monitor_alert_processing_rule_suppression",
	"azurerm_monitor_alert_prometheus_rule_group",
	"azurerm_monitor_autoscale_setting",
	"azurerm_monitor_data_collection_endpoint",
	"azurerm_monitor_data_collection_rule",
	"azurerm_monitor_metric_alert",
	"azurerm_monitor_private_link_scope",
	"azurerm_monitor_scheduled_query_rules_alert",
	"azurerm_monitor_scheduled_query_rules_alert_v2",
	"azurerm_monitor_scheduled_query_rules_log",
	"azurerm_monitor_smart_detector_alert_rule",
	"azurerm_monitor_workspace",
	"azurerm_mssql_database",
	"azurerm_mssql_elasticpool",
	"azurerm_mssql_failover_group",
	"azurerm_mssql_job_agent",
	"azurerm_mssql_managed_instance",
	"azurerm_mssql_server",
	"azurerm_mssql_virtual_machine",
	"azurerm_mssql_virtual_machine_group",
	"azurerm_mysql_flexible_server",
	"azurerm_mysql_server",
	"azurerm_nat_gateway",
	"azurerm_netapp_account",
	"azurerm_netapp_pool",
	"azurerm_netapp_snapshot_policy",
	"azurerm_netapp_volume",
	"azurerm_network_connection_monitor",
	"azurerm_network_ddos_protection_plan",
	"azurerm_network_function_azure_traffic_collector",
	"azurerm_network_function_collector_policy",
	"azurerm_network_interface",
	"azurerm_network_manager",
	"azurerm_network_profile",
	"azurerm_network_security_group",
	"azurerm_network_watcher",
	"azurerm_network_watcher_flow_log",
	"azurerm_nginx_deployment",
	"azurerm_notification_hub",
	"azurerm_notification_hub_namespace",
	"azurerm_orbital_contact_profile",
	"azurerm_orbital_spacecraft",
	"azurerm_orchestrated_virtual_machine_scale_set",
	"azurerm_palo_alto_local_rulestack_rule",
	"azurerm_palo_alto_next_generation_firewall_virtual_hub_local_rulestack",
	"azurerm_palo_alto_next_generation_firewall_virtual_hub_panorama",
	"azurerm_palo_alto_next_generation_firewall_virtual_network_local_rulestack",
	"azurerm_palo_alto_next_generation_firewall_virtual_network_panorama",
	"azurerm_point_to_site_vpn_gateway",
	"azurerm_portal_dashboard",
	"azurerm_postgresql_flexible_server",
	"azurerm_postgresql_server",
	"azurerm_powerbi_embedded",
	"azurerm_private_dns_a_record",
	"azurerm_private_dns_aaaa_record",
	"azurerm_private_dns_cname_record",
	"azurerm_private_dns_mx_record",
	"azurerm_private_dns_ptr_record",
	"azurerm_private_dns_resolver",
	"azurerm_private_dns_resolver_dns_forwarding_ruleset",
	"azurerm_private_dns_resolver_inbound_endpoint",
	"azurerm_private_dns_resolver_outbound_endpoint",
	"azurerm_private_dns_srv_record",
	"azurerm_private_dns_txt_record",
	"azurerm_private_dns_zone",
	"azurerm_private_dns_zone_virtual_network_link",
	"azurerm_private_endpoint",
	"azurerm_private_link_service",
	"azurerm_proximity_placement_group",
	"azurerm_public_ip",
	"azurerm_public_ip_prefix",
	"azurerm_purview_account",
	"azurerm_recovery_services_vault",
	"azurerm_redis_cache",
	"azurerm_redis_enterprise_cluster",
	"azurerm_relay_namespace",
	"azurerm_resource_deployment_script_azure_cli",
	"azurerm_resource_deployment_script_azure_power_shell",
	"azurerm_resource_group",
	"azurerm_resource_group_template_deployment",
	"azurerm_route_filter",
	"azurerm_route_server",
	"azurerm_route_table",
	"azurerm_search_service",
	"azurerm_security_center_automation",
	"azurerm_sentinel_threat_intelligence_indicator",
	"azurerm_service_fabric_cluster",
	"azurerm_service_fabric_managed_cluster",
	"azurerm_service_plan",
	"azurerm_servicebus_namespace",
	"azurerm_shared_image",
	"azurerm_shared_image_gallery",
	"azurerm_shared_image_version",
	"azurerm_signalr_service",
	"azurerm_snapshot",
	"azurerm_spatial_anchors_account",
	"azurerm_spring_cloud_service",
	"azurerm_sql_database",
	"azurerm_sql_elasticpool",
	"azurerm_sql_failover_group",
	"azurerm_sql_managed_instance",
	"azurerm_sql_server",
	"azurerm_ssh_public_key",
	"azurerm_stack_hci_cluster",
	"azurerm_static_site",
	"azurerm_storage_account",
	"azurerm_storage_mover",
	"azurerm_storage_sync",
	"azurerm_stream_analytics_cluster",
	"azurerm_stream_analytics_job",
	"azurerm_subnet_service_endpoint_storage_policy",
	"azurerm_subscription",
	"azurerm_subscription_template_deployment",
	"azurerm_synapse_private_link_hub",
	"azurerm_synapse_spark_pool",
	"azurerm_synapse_sql_pool",
	"azurerm_synapse_workspace",
	"azurerm_tenant_template_deployment",
	"azurerm_traffic_manager_profile",
	"azurerm_user_assigned_identity",
	"azurerm_video_analyzer",
	"azurerm_virtual_desktop_application_group",
	"azurerm_virtual_desktop_host_pool",
	"azurerm_virtual_desktop_scaling_plan",
	"azurerm_virtual_desktop_workspace",
	"azurerm_virtual_hub",
	"azurerm_virtual_hub_security_partner_provider",
	"azurerm_virtual_machine",
	"azurerm_virtual_machine_extension",
	"azurerm_virtual_machine_scale_set",
	"azurerm_virtual_network",
	"azurerm_virtual_network_gateway",
	"azurerm_virtual_network_gateway_connection",
	"azurerm_virtual_wan",
	"azurerm_vmware_private_cloud",
	"azurerm_voice_services_communications_gateway",
	"azurerm_voice_services_communications_gateway_test_line",
	"azurerm_vpn_gateway",
	"azurerm_vpn_server_configuration",
	"azurerm_vpn_site",
	"azurerm_web_application_firewall_policy",
	"azurerm_web_pubsub",
	"azurerm_windows_function_app",
	"azurerm_windows_function_app_slot",
	"azurerm_windows_virtual_machine",
	"azurerm_windows_virtual_machine_scale_set",
	"azurerm_windows_web_app",
	"azurerm_windows_web_app_slot",
}

gcp_labelable_types := {
	"google_active_directory_domain",
	"google_alloydb_backup",
	"google_alloydb_cluster",
	"google_alloydb_instance",
	"google_artifact_registry_repository",
	"google_assured_workloads_workload",
	"google_beyondcorp_app_connection",
	"google_beyondcorp_app_connector",
	"google_beyondcorp_app_gateway",
	"google_bigquery_dataset",
	"google_bigquery_job",
	"google_bigquery_table",
	"google_bigtable_instance",
	"google_certificate_manager_certificate",
	"google_certificate_manager_certificate_issuance_config",
	"google_certificate_manager_certificate_map",
	"google_certificate_manager_certificate_map_entry",
	"google_certificate_manager_dns_authorization",
	"google_certificate_manager_trust_config",
	"google_cloud_identity_group",
	"google_cloud_run_v2_job",
	"google_cloud_run_v2_service",
	"google_clouddeploy_delivery_pipeline",
	"google_clouddeploy_target",
	"google_cloudfunctions2_function",
	"google_cloudfunctions_function",
	"google_composer_environment",
	"google_compute_address",
	"google_compute_disk",
	"google_compute_external_vpn_gateway",
	"google_compute_forwarding_rule",
	"google_compute_global_forwarding_rule",
	"google_compute_image",
	"google_compute_instance",
	"google_compute_instance_from_template",
	"google_compute_instance_template",
	"google_compute_region_disk",
	"google_compute_region_instance_template",
	"google_compute_snapshot",
	"google_compute_vpn_tunnel",
	"google_data_fusion_instance",
	"google_database_migration_service_connection_profile",
	"google_database_migration_service_private_connection",
	"google_dataflow_job",
	"google_dataplex_asset",
	"google_dataplex_datascan",
	"google_dataplex_lake",
	"google_dataplex_task",
	"google_dataplex_zone",
	"google_dataproc_cluster",
	"google_dataproc_job",
	"google_dataproc_metastore_service",
	"google_dataproc_workflow_template",
	"google_datastream_connection_profile",
	"google_datastream_private_connection",
	"google_datastream_stream",
	"google_dialogflow_cx_intent",
	"google_dns_managed_zone",
	"google_edgecontainer_cluster",
	"google_edgecontainer_node_pool",
	"google_edgecontainer_vpn_connection",
	"google_edgenetwork_network",
	"google_edgenetwork_subnet",
	"google_eventarc_trigger",
	"google_filestore_backup",
	"google_filestore_instance",
	"google_filestore_snapshot",
	"google_gke_backup_backup_plan",
	"google_gke_backup_restore_plan",
	"google_gke_hub_feature",
	"google_gke_hub_membership",
	"google_gke_hub_membership_binding",
	"google_gke_hub_namespace",
	"google_gke_hub_scope",
	"google_gke_hub_scope_rbac_role_binding",
	"google_healthcare_consent_store",
	"google_healthcare_dicom_store",
	"google_healthcare_fhir_store",
	"google_healthcare_hl7_v2_store",
	"google_integration_connectors_connection",
	"google_kms_crypto_key",
	"google_memcache_instance",
	"google_ml_engine_model",
	"google_monitoring_notification_channel",
	"google_network_connectivity_hub",
	"google_network_connectivity_policy_based_route",
	"google_network_connectivity_service_connection_policy",
	"google_network_connectivity_spoke",
	"google_network_management_connectivity_test",
	"google_network_security_address_group",
	"google_network_services_edge_cache_keyset",
	"google_network_services_edge_cache_origin",
	"google_network_services_edge_cache_service",
	"google_network_services_gateway",
	"google_notebooks_instance",
	"google_privateca_ca_pool",
	"google_privateca_certificate",
	"google_privateca_certificate_authority",
	"google_privateca_certificate_template",
	"google_project",
	"google_pubsub_subscription",
	"google_pubsub_topic",
	"google_recaptcha_enterprise_key",
	"google_redis_instance",
	"google_secret_manager_secret",
	"google_spanner_instance",
	"google_storage_bucket",
	"google_tpu_node",
	"google_vertex_ai_dataset",
	"google_vertex_ai_endpoint",
	"google_vertex_ai_featurestore",
	"google_vertex_ai_featurestore_entitytype",
	"google_vertex_ai_featurestore_entitytype_feature",
	"google_vertex_ai_index",
	"google_vertex_ai_index_endpoint",
	"google_vertex_ai_tensorboard",
	"google_workflows_workflow",
}
`

// BuiltinScopedLibrarySources returns the raw Rego source for every built-in
// scoped contract module keyed by module name.
func BuiltinScopedLibrarySources() map[string]string {
	return map[string]string{
		"DatadogOutput": DDOutputLibraryCode,
		"DatadogScoped": DDScopedLibraryCode,
		"DatadogPolicy": DDPolicyLibraryCode,
	}
}

var (
	builtinScopedOnce    sync.Once
	builtinScopedModules map[string]*ast.Module
)

// BuiltinScopedModules returns the pre-parsed AST modules for every built-in
// scoped contract library (`data.datadog.output` and `data.datadog.scoped`).
func BuiltinScopedModules() map[string]*ast.Module {
	builtinScopedOnce.Do(func() {
		sources := BuiltinScopedLibrarySources()
		builtinScopedModules = make(map[string]*ast.Module, len(sources))
		for name, code := range sources {
			mod, err := ast.ParseModuleWithOpts(name+".rego", code, ast.ParserOptions{RegoVersion: ast.RegoV1})
			if err != nil {
				panic(err)
			}
			builtinScopedModules[name] = mod
		}
	})
	return builtinScopedModules
}

// SetScopedLibrarySourcesForTest replaces the built-in scoped libraries with
// sources, keyed as BuiltinScopedLibrarySources keys them, until the returned
// function restores them. Mutation tests use it to change a helper and check
// that some rule test notices. It clears the compiled-query caches and
// is not safe while scans run.
func SetScopedLibrarySourcesForTest(sources map[string]string) (restore func(), err error) {
	parsed := make(map[string]*ast.Module, len(sources))
	for name, code := range sources {
		mod, perr := ast.ParseModuleWithOpts(name+".rego", code, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if perr != nil {
			return nil, perr
		}
		parsed[name] = mod
	}
	prev := BuiltinScopedModules()
	builtinScopedModules = parsed
	ResetCompiledQueryCachesForTest()
	return func() {
		builtinScopedModules = prev
		ResetCompiledQueryCachesForTest()
	}, nil
}
