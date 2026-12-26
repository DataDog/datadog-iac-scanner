# Package datadog.scoped reads the values of a resource with their unknowns. A
# value is known, unknown or absent. It is unknown when Terraform left it
# unknown, when the resource's type is incomplete, or when it is of a
# representative. It is absent when it is missing or null. Otherwise it is
# known.
#
# A representative stands for things whose number is unknown, none included:
# a resource x[*] for the instances of an unknown count or for_each, and a
# representative block for the blocks of a dynamic block with an unknown
# for_each. What it knows holds in each of them, so value answers for it, but
# whether a value is absent from them is not known, nor is a list of blocks
# that holds a representative block.
#
# A resource is one entry of input.resources, with the fields the payload of
# pkg/terraform/project gives it. space is "attrs" or "computed". A path is an
# array of attribute names and list indexes.
package datadog.scoped

# _incomplete is true when the type of a resource may be missing instances: the
# unit has a gap for it, or for every type. settled of scoped.go reads
# _incomplete_types the same way for the builtins, which read values, but for
# a type that is false there with "*": the unit has read the values of its
# instances wholly, though it may miss instances of it (unit.Gaps.Settled).
_incomplete(t) if input._incomplete.types[t]

_incomplete(t) if input._incomplete.types["*"]

# _incomplete_types are the types _incomplete reads, which the builtins below
# are given: a builtin cannot read input. It is internal, so a results rule can
# neither read it nor replace it.
default _incomplete_types := {}

_incomplete_types := input._incomplete.types

# state is "unknown", "absent" or "known": the library's own answer, which
# absent, fields and the tests of the library read. A rule asks absent, value
# or keys instead, which are undefined unless they know, so that it never
# concludes from a value it does not know. It is unknown when the resource has
# no type or its type is incomplete; when the value at path, one of its
# ancestors, or anything under it is unknown in the mask r._unknowns[space];
# and when the value is of a
# representative: r is one, or path is in, at or above a representative block
# of r. Otherwise it is absent when the value is missing or null, and known.
# datadog_scoped_state answers it in Go (pkg/engine/rego/scoped.go).
state(r, space, path) := datadog_scoped_state(r, space, path, _incomplete_types)

# absent is true when the value at path is absent, missing or null, as state
# answers "absent", and undefined otherwise: when it is unknown or known.
# datadog_scoped_absent answers it in Go.
absent(r, space, path) if datadog_scoped_absent(r, space, path, _incomplete_types)

# fields is the object of the fields of names at path that are present, each
# its value, when each is known or absent, and is undefined when one is
# unknown: a field it lacks is absent.
fields(r, space, path, names) := {n: v |
	some n in names
	v := value(r, space, array.concat(path, [n]))
} if {
	every n in names {
		datadog_scoped_state(r, space, array.concat(path, [n]), _incomplete_types) != "unknown"
	}
}

# value is the value at path when it is known and not null, and is undefined
# otherwise. Comparisons use value. The value of a representative holds in
# each thing it stands for, but a list that holds a representative block is
# not the list Terraform plans. datadog_scoped_value answers it in Go, as
# datadog_scoped_starts_with and ends_with answer the functions of the same
# names.
value(r, space, path) := datadog_scoped_value(r, space, path, _incomplete_types)

# keys is the set of the keys of the map, or of the indexes of the list, at
# path, when the set is known, whatever the values under them: every key whose
# value is false or unknown included, but not one whose value is null, which
# is absent, as value has it; a list has every index. It is undefined
# otherwise: when the value is absent, or of another kind, or unknown at path
# or above it, when the type is incomplete,
# and when path is at or above a representative block, as a list that holds
# one is not the list Terraform plans. As value, it answers for a
# representative and in a representative block. An empty map or list has the
# empty set of keys. A set is a list
# here: a set with an unknown element has no known length, but that element
# can only merge with an element equal to it, so every and some over its
# indexes ask what they would of the set. datadog_scoped_keys answers it in Go.
keys(r, space, path) := datadog_scoped_keys(r, space, path, _incomplete_types)

# some_keys is the set of the keys of the map, or of the indexes of the list,
# at path that the payload holds: those of keys, and where keys is undefined,
# when the type is incomplete, the value is of a representative or path is at
# or above a representative block, those it has, possibly not all of them. It
# holds the index of a representative block, the only element of its list, and
# of an unknown element. A rule iterates it only, as the domain of some k in or
# some k, _ in, and reads the value under each key with value, absent or
# fields, which answer for what they know. datadog_scoped_some_keys answers it
# in Go.
some_keys(r, space, path) := datadog_scoped_some_keys(r, space, path, _incomplete_types)

# starts_with is true or false for a known string, and undefined when the
# value is unknown, unless the start the unit knows of the unknown string
# (r._partial) decides: a template with literal text before an unknown value.
# An absent value or a value of another kind is false. The value of a
# representative answers for it, as value does.
starts_with(r, space, path, s) := datadog_scoped_starts_with(r, space, path, s, _incomplete_types)

# ends_with is starts_with at the end of the string, with the end the unit
# knows of an unknown one.
ends_with(r, space, path, s) := datadog_scoped_ends_with(r, space, path, s, _incomplete_types)

# present is true when the unit has an instance of type t that is not a
# representative, and undefined otherwise. That the unit has none is
# count(instances(t)) == 0, which is undefined when it may have some.
present(t) if {
	some r in object.get(input.resources, t, {})
	not r._maybe
}

# instances is the instances of type t in the unit, keyed by address as
# input.resources[t] holds them, when the unit has all of them: t is not
# incomplete, nor is every type, and no instance of t is a representative,
# which stands for instances whose number is unknown. It is {} for a type the
# unit has no instance of and has all of, and undefined otherwise, and for
# "*", which is no type. It says the unit holds no other instance of t, as
# the absent state of links says no other resource is linked: a claim over
# the unit, which knows nothing of the resources of other units.
instances(t) := object.get(object.get(input, "resources", {}), t, {}) if {
	is_string(t)
	t != "*"
	not _incomplete(t)
	not _has_representative(t)
}

_has_representative(t) if {
	some r in object.get(object.get(input, "resources", {}), t, {})
	r._maybe
}

# links answers whether r refers to resources of type t ("out"), or resources
# of type t refer to r ("in"), through the values under path: a prefix of
# attribute names on the referring side, with no index. t is "*" for any type.
# The answer is {certain, possible}, with certain a subset of possible when
# both are defined:
#
# - certain is the ids of the resources certainly linked: the referring value
#   equals an attribute that identifies the target, in every plan, or the
#   values of a join key the payload lists are known and equal
#   (pkg/terraform/project/joins.go).
# - possible is the ids of every resource that may be linked, the certain
#   ones included. It is defined only when the links are closed: no referring
#   value under path may refer to a resource no edge names, as one read from
#   an unknown variable may, and no type the links read may be incomplete.
#
# So a resource is linked when count(certain) > 0, and none is when
# count(possible) == 0, which is undefined when the links are open. That a
# resource is not in certain says nothing: it may still be linked.
links(r, direction, t, path) := object.union(
	{"certain": certain},
	_possible_of(edges, _closed_links(r, direction, t, path)),
) if {
	edges := _link_edges(r, direction, t, path)
	certain := {_peer(e) | some e in edges; e.certain}
}

# _link_edges are the edges of r in direction to or from type t whose referring
# path overlaps path: an edge from a whole object, such as a nested attribute,
# may be from the value at path in it. They are those of _edges, and the
# possible links of the edges via their target and of the literals, which
# datadog_scoped_link_edges resolves in Go (pkg/engine/rego/links.go).
_link_edges(r, direction, t, path) := datadog_scoped_link_edges(
	r, direction, t, path,
	object.get(input, "resources", {}), object.get(input, "_literals", {}),
)

_peer(e) := e.to

_peer(e) := e.from

# _overlaps is true when one of p and q is a prefix of the other.
_overlaps(p, q) if {
	n := min([count(p), count(q)])
	array.slice(p, 0, n) == array.slice(q, 0, n)
}

default _closed_links(_, _, _, _) := false

_closed_links(r, direction, t, path) if not _open_links(r, direction, t, path)

# _open_links is true when the links of r may be to or from resources no edge
# names: an open path of r, or of a referrer of type t, overlaps path, or a type
# the links read is incomplete. A referrer of an incomplete type may hold edges
# the unit did not read, and so may a target of one.
_open_links(r, "out", _, path) if {
	some p in r._open
	_overlaps(p, path)
}

_open_links(r, "out", _, _) if _incomplete(r.type)

_open_links(_, _, t, _) if _incomplete_type(t)

_open_links(_, "in", t, path) if {
	some p in _open_in(t)
	_overlaps(p, path)
}

_incomplete_type("*") if count(input._incomplete.types) > 0

_incomplete_type(t) if {
	t != "*"
	_incomplete(t)
}

_open_in("*") := [p | some paths in object.get(input._incomplete, "open_in", {}); some p in paths]

_open_in(t) := object.get(object.get(input._incomplete, "open_in", {}), t, []) if t != "*"

_possible_of(edges, true) := {"possible": {_peer(e) | some e in edges}}

_possible_of(_, false) := {}
