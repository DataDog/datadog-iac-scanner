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
// It exposes the 6 minimal orthogonal primitives over the scoped contract so
// scoped rules never need to import legacy `data.generic.common` or
// `data.generic.terraform`.
const DDScopedLibraryCode = `package datadog.scoped

import rego.v1

# 1. blocks(resource, path) normalizes an HCL block array or .tf.json / Plan
#    SingleNestedAttribute object at path (e.g. ["versioning"] or
#    ["settings", 0, "backup_configuration"]) into a list of block objects.
#    Intended strictly for nested blocks — never use on map attributes such as
#    tags or labels.
blocks(resource, path) := val if {
	val := _walk_path(resource.attrs, path)
	is_array(val)
} else := [val] if {
	val := _walk_path(resource.attrs, path)
	is_object(val)
} else := []

# 2. is_block_absent(resource, path) is true when no block exists at path,
#    neither path nor an ancestor is unknown, and no unexpanded dynamic block
#    can generate blocks at path.
is_block_absent(resource, path) if {
	count(blocks(resource, path)) == 0
	not has_unknown(resource, "attrs", path)
	not _has_open_block(resource, path)
}

# 3. is_absent(resource, path) is true when no value exists at path, neither
#    path nor an ancestor is unknown, and no open dynamic block covers path.
is_absent(resource, path) if {
	not _has_path(resource.attrs, path)
	not has_unknown(resource, "attrs", path)
	not _has_open_block(resource, path)
}

# 4. attr_or_default(resource, path, fallback) returns the known value at path
#    if set, returns fallback ONLY when path is provably absent (handling
#    provider defaults consistently across HCL where defaults are omitted and
#    Plan JSON where defaults are materialized), and stays undefined when path
#    is unknown or covered by an open dynamic block.
attr_or_default(resource, path, _) := val if {
	not has_unknown(resource, "attrs", path)
	not _has_open_block(resource, path)
	val := _walk_path(resource.attrs, path)
}

attr_or_default(resource, path, fallback) := fallback if {
	is_absent(resource, path)
}

# 5. has_unknown(resource, space, path) is true when path itself or any
#    ancestor prefix of path is marked unknown in space ("attrs" | "computed").
has_unknown(resource, space, path) if {
	tree := _unknown_tree(resource, space)
	_unknown_prefix(tree, path)
}

# 6. has_unknown_under(resource, space, path) is true when path, an ancestor,
#    or any descendant under path is marked unknown in space ("attrs" | "computed").
has_unknown_under(resource, space, path) if {
	has_unknown(resource, space, path)
}

has_unknown_under(resource, space, path) if {
	tree := _unknown_tree(resource, space)
	sub := _walk_path(tree, path)
	walk(sub, [_, v])
	v == true
}

# 7. referrers(resource, from_type, attr_path) returns the reverse-edge
#    evidence for incoming edges from resources of type from_type on attr_path:
#      - confirmed: definite expression refs from non-conditional resources
#      - possible:  conditional confirmed refs + inferred/candidate edges
#                   (classified by the scanner so rules need not inspect
#                   input.resources[from_type] dynamically)
#      - open:      true when parse/type/ref incompleteness could hide a referrer
#    Note: positive misconfiguration checks still fire on conditional resources
#    (resources with uncertain count/for_each); only absence/compliance edges
#    classify conditional sources as possible.
referrers(resource, from_type, attr_path) := {
	"confirmed": object.get(resource, ["referenced_by", from_type, attr_path], []),
	"possible": object.get(resource, ["inferred_referenced_by", from_type, attr_path], []),
	"open": _edge_open_bool(from_type, attr_path),
}

# 8. targets(resource, target_type, attr_path) mirrors referrers for forward
#    edges from resource to resources of type target_type on attr_path:
#      - confirmed: definite expression/structural refs
#      - possible:  inferred/candidate edges (literal matches, Plan dependency
#                   candidates, or multi-instance collections)
targets(resource, target_type, attr_path) := {
	"confirmed": object.get(resource, ["refs", target_type, attr_path], []),
	"possible": object.get(resource, ["inferred_refs", target_type, attr_path], []),
}

# referrer_state(resource, from_type, attr_path) summarizes simple existence
# into "present", "absent", or "unknown".
referrer_state(resource, from_type, attr_path) := "present" if {
	count(referrers(resource, from_type, attr_path).confirmed) > 0
} else := "unknown" if {
	r := referrers(resource, from_type, attr_path)
	count(r.possible) > 0
} else := "unknown" if {
	referrers(resource, from_type, attr_path).open
} else := "absent"

_missing := {"__dd_scoped_missing__": true}

_unknown_tree(resource, "attrs") := object.get(resource, "unknowns", {})

_unknown_tree(resource, "computed") := object.get(resource, "computed_unknowns", {})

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
	# Handle object-form singleton blocks (e.g. .tf.json versioning: {"enabled": true}
	# or Plan SingleNestedAttribute) when rules index them with 0 after dd.blocks.
	count(path) >= 2
	0 in path
	stripped := [seg | some seg in path; seg != 0]
	count(stripped) > 0
	_zeros_hit_objects(node, path)
	val := object.get(node, stripped, _missing)
	val != _missing
}

_zeros_hit_objects(node, path) if {
	every idx, seg in path {
		_zero_seg_ok(node, path, idx, seg)
	}
}

_zero_seg_ok(_, _, _, seg) if {
	seg != 0
}

_zero_seg_ok(node, path, idx, 0) if {
	prefix := [s | some j, s in path; j < idx; s != 0]
	target := object.get(node, prefix, _missing)
	is_object(target)
}

_has_path(node, path) if {
	_ := _walk_path(node, path)
}

_has_open_block(resource, path) if {
	open := object.get(resource, "open_blocks", {})
	str_segs := [s | some s in path; is_string(s)]
	some n in numbers.range(1, count(str_segs))
	key := concat(".", array.slice(str_segs, 0, n))
	open[key] == true
}

_is_edge_open(_, _) if {
	input.incomplete.parse == true
}

_is_edge_open(from_type, _) if {
	input.incomplete.types[from_type] == true
}

_is_edge_open(from_type, attr_path) if {
	input.incomplete.refs[sprintf("%s.%s", [from_type, attr_path])] == true
}

_edge_open_bool(from_type, attr_path) if {
	_is_edge_open(from_type, attr_path)
} else := false
`

// BuiltinScopedLibrarySources returns the raw Rego source for every built-in
// scoped contract module keyed by module name.
func BuiltinScopedLibrarySources() map[string]string {
	return map[string]string{
		"DatadogOutput": DDOutputLibraryCode,
		"DatadogScoped": DDScopedLibraryCode,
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
