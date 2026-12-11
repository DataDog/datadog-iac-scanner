package datadog.scoped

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

# is_block_absent(resource, path) is true when no block exists at path,
# neither path nor an ancestor is unknown, and the unit was read completely
# (not incomplete.parse).
is_block_absent(resource, path) if {
	count(blocks(resource, path)) == 0
	not has_unknown(resource, "attrs", path)
	not input.incomplete.parse == true
}

# is_absent(resource, path) is true when no value exists at path: it is not
# set and has no provider default the scanner knows (the scanner puts those
# in attrs, as Plan JSON does), neither path nor an ancestor is unknown, and
# the unit was read completely (not incomplete.parse).
is_absent(resource, path) if {
	not _has_path(resource.attrs, path)
	not has_unknown(resource, "attrs", path)
	not input.incomplete.parse == true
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

# link_state(resource, target_type, path) is the state of the links resource
# makes through path to resources of target_type ("*" for any type): "linked"
# when it certainly links to one, "possible" when only an inferred edge may,
# "unknown" when no link is visible but the value at path, or the references
# that could set it, are not all known (see _out_open), and "absent" when none
# can exist. Undefined when path has an index.
link_state(resource, target_type, path) := "linked" if {
	count(linked(resource, target_type, path)) > 0
} else := "possible" if {
	count(maybe_linked(resource, target_type, path)) > 0
} else := "unknown" if {
	_out_open(resource, target_type, path)
} else := "absent" if {
	_edge_key(path)
}

# _out_open is true when a link of resource through path may be invisible: the
# value at path is unknown, the unit is incomplete (parse), the references of
# resource under path are open, or a target type is incomplete ("*" for all).
_out_open(resource, _, path) if {
	_edge_key(path)
	has_unknown(resource, "attrs", path)
}

_out_open(_, _, path) if {
	_edge_key(path)
	input.incomplete.parse == true
}

_out_open(resource, _, path) if {
	key := _edge_key(path)
	input.incomplete.refs[sprintf("%s.%s", [resource.type, key])] == true
}

_out_open(_, target_type, path) if {
	_edge_key(path)
	input.incomplete.types[target_type] == true
}

_out_open(_, target_type, path) if {
	_edge_key(path)
	target_type != "*"
	input.incomplete.types["*"] == true
}

_out_open(_, "*", path) if {
	_edge_key(path)
	some v in object.get(input, ["incomplete", "types"], {})
	v == true
}

# linking_state(resource, from_type, path) is the incoming counterpart of
# link_state: "linked" when a resource of from_type certainly links to resource
# through path, "possible" when one may (an inferred edge), "unknown" when none
# is visible but the scanner could not resolve the references of from_type under
# path (the unit is incomplete, for from_type or for "*", or the reference is
# open), or when something it could not read may link to resource
# (incomplete.targets), and "absent" when none can exist. "*" is any type.
linking_state(resource, from_type, path) := "linked" if {
	count(linking(resource, from_type, path)) > 0
} else := "possible" if {
	count(maybe_linking(resource, from_type, path)) > 0
} else := "unknown" if {
	key := _edge_key(path)
	_edge_open(from_type, key)
} else := "unknown" if {
	_edge_key(path)
	input.incomplete.targets[resource.id] == true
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
# counts), "unknown" when the unit may hold one it cannot see (the type, every
# type, or the whole unit, is incomplete), and "absent" when none can.
exists(type) := "present" if {
	count(_resources_of(type)) > 0
} else := "unknown" if {
	_type_incomplete(type)
} else := "absent"

_resources_of(type) := object.get(object.get(input, "resources", {}), type, {})

_type_incomplete(_) if input.incomplete.parse == true

_type_incomplete(type) if input.incomplete.types[type] == true

_type_incomplete(_) if input.incomplete.types["*"] == true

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
