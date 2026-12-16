# Table tests of datadog.scoped. Each function is asked about every kind of
# value: null, missing, list, string, number, nested object, unknown leaf,
# unknown ancestor, unknown descendant and a resource of an incomplete type.
package datadog.scoped_test

import data.datadog.scoped

# res holds one resource of each kind at a path of attrs. The unknown kinds are
# masked in _unknowns, as the payload masks them.
res := {
	"type": "aws_x",
	"id": "aws_x.a",
	"attrs": {
		"nul": null,
		"list": ["a", "b"],
		"str": "abc",
		"num": 3,
		"obj": {"k": {"v": "z"}},
		"desc": {"y": "ok"},
	},
	"computed": {},
	"_unknowns": {
		"attrs": {"unk": true, "anc": true, "desc": {"x": true}},
		"computed": {},
	},
}

# inc is a resource of a type the unit may not have read completely.
inc := {"type": "aws_inc", "id": "aws_inc.a", "attrs": {"str": "abc"}, "computed": {}, "_unknowns": {"attrs": {}, "computed": {}}}

doc := {
	"resources": {"aws_x": {"aws_x.a": res}, "aws_inc": {"aws_inc.a": inc}},
	"_incomplete": {"types": {"aws_inc": true}},
}

# state of each kind, with its path.
test_state_null if scoped.state(res, "attrs", ["nul"]) == "absent"

# absent holds where state is "absent" only.
test_absent if {
	scoped.absent(res, "attrs", ["nul"])
	scoped.absent(res, "attrs", ["missing"])
	not scoped.absent(res, "attrs", ["str"])
	not scoped.absent(res, "attrs", ["unk"])
}

# known_but leaves out an unknown member at an ignored key, and is undefined
# when another is unknown.
test_known_but if {
	scoped.known_but(res, "attrs", ["desc"], {"x"}) == {"y": "ok"}
	not scoped.known_but(res, "attrs", ["desc"], {"z"})
	scoped.known_but(res, "attrs", ["str"], {"x"}) == "abc"
}

# fields leaves out a field that is absent, and is undefined when one is
# unknown.
test_fields if {
	scoped.fields(res, "attrs", [], ["str", "nul", "missing"]) == {"str": "abc"}
	not scoped.fields(res, "attrs", [], ["str", "unk"])
}

test_state_missing if scoped.state(res, "attrs", ["missing"]) == "absent"

test_state_list if scoped.state(res, "attrs", ["list"]) == "known"

test_state_string if scoped.state(res, "attrs", ["str"]) == "known"

test_state_number if scoped.state(res, "attrs", ["num"]) == "known"

test_state_nested_object if scoped.state(res, "attrs", ["obj"]) == "known"

test_state_unknown_leaf if scoped.state(res, "attrs", ["unk"]) == "unknown"

test_state_unknown_ancestor if scoped.state(res, "attrs", ["anc", "child"]) == "unknown"

test_state_unknown_descendant if scoped.state(res, "attrs", ["desc"]) == "unknown"

test_state_incomplete_type if scoped.state(inc, "attrs", ["str"]) == "unknown" with input as doc

test_state_wildcard_incomplete if scoped.state(res, "attrs", ["str"]) == "unknown" with input as {"_incomplete": {"types": {"*": true}}}

test_state_no_type_is_unknown if scoped.state({"attrs": {"str": "abc"}, "_unknowns": {"attrs": {}, "computed": {}}}, "attrs", ["str"]) == "unknown"

test_state_computed_space_is_separate if scoped.state(res, "computed", ["str"]) == "absent"

# lst masks one element of a list unknown.
lst := {"type": "aws_x", "attrs": {"l": ["a", "b"]}, "_unknowns": {"attrs": {"l": [false, true]}}}

test_state_unknown_list_element if scoped.state(lst, "attrs", ["l", 1]) == "unknown"

test_state_known_beside_unknown_list_element if scoped.state(lst, "attrs", ["l", 0]) == "known"

test_state_type_marked_complete if scoped.state(res, "attrs", ["str"]) == "known" with input as {"_incomplete": {"types": {"aws_x": false}}}

# rep is a representative, which may stand for no instance: its values hold in
# each instance it stands for. blk has a representative block at rule, which
# stands for every block of a dynamic block, none included.
rep := object.union(res, {"id": "aws_x.a[*]", "_maybe": true})

blk := {
	"type": "aws_x",
	"id": "aws_x.b",
	"attrs": {"bucket": "b", "rule": [{"status": "Enabled", "filter": [{"prefix": "p"}]}]},
	"computed": {},
	"_unknowns": {"attrs": {}, "computed": {}},
	"_representatives": [["rule"]],
}

test_state_representative_known_is_unknown if scoped.state(rep, "attrs", ["str"]) == "unknown"

test_state_representative_absent_is_unknown if scoped.state(rep, "attrs", ["missing"]) == "unknown"

test_state_representative_block_is_unknown if scoped.state(blk, "attrs", ["rule"]) == "unknown"

test_state_in_representative_block_is_unknown if scoped.state(blk, "attrs", ["rule", 0, "status"]) == "unknown"

test_state_absent_in_representative_block_is_unknown if scoped.state(blk, "attrs", ["rule", 0, "missing"]) == "unknown"

test_state_above_representative_block_is_unknown if scoped.state(blk, "attrs", []) == "unknown"

test_state_beside_representative_block if scoped.state(blk, "attrs", ["bucket"]) == "known"

test_state_absent_beside_representative_block if scoped.state(blk, "attrs", ["missing"]) == "absent"

test_state_representative_block_only_in_attrs if scoped.state(blk, "computed", ["rule"]) == "absent"

test_state_maybe_false_is_not_representative if scoped.state(object.union(res, {"_maybe": false}), "attrs", ["str"]) == "known"

# value is defined for a known, non-null kind, and undefined otherwise.
test_value_list if scoped.value(res, "attrs", ["list"]) == ["a", "b"]

test_value_string if scoped.value(res, "attrs", ["str"]) == "abc"

test_value_number if scoped.value(res, "attrs", ["num"]) == 3

test_value_nested_object if scoped.value(res, "attrs", ["obj"]) == {"k": {"v": "z"}}

test_value_list_element if scoped.value(res, "attrs", ["list", 1]) == "b"

test_value_past_list_end_undefined if not scoped.value(res, "attrs", ["list", 2])

test_value_into_string_undefined if not scoped.value(res, "attrs", ["str", 0])

test_value_empty_path_is_the_space if scoped.value(blk, "computed", []) == {}

# A value that is false or true is still the value at its path, not a missing
# one.
test_value_false if scoped.value({"type": "aws_x", "attrs": {"off": false}, "_unknowns": {"attrs": {}}}, "attrs", ["off"]) == false

test_value_true if scoped.value({"type": "aws_x", "attrs": {"on": true}, "_unknowns": {"attrs": {}}}, "attrs", ["on"]) == true

test_value_null_undefined if not scoped.value(res, "attrs", ["nul"])

test_value_missing_undefined if not scoped.value(res, "attrs", ["missing"])

test_value_unknown_leaf_undefined if not scoped.value(res, "attrs", ["unk"])

test_value_unknown_ancestor_undefined if not scoped.value(res, "attrs", ["anc", "child"])

test_value_unknown_descendant_undefined if not scoped.value(res, "attrs", ["desc"])

test_value_incomplete_undefined if not scoped.value(inc, "attrs", ["str"]) with input as doc

test_value_representative if scoped.value(rep, "attrs", ["str"]) == "abc"

test_value_in_representative_block if scoped.value(blk, "attrs", ["rule", 0, "filter", 0, "prefix"]) == "p"

test_value_representative_block if scoped.value(blk, "attrs", ["rule", 0]) == {"status": "Enabled", "filter": [{"prefix": "p"}]}

test_value_representative_block_list_undefined if not scoped.value(blk, "attrs", ["rule"])

test_value_above_representative_block_undefined if not scoped.value(blk, "attrs", [])

# keys is the keys of a map, or the indexes of a list, whose keys are known,
# whatever the values under them, and undefined otherwise. The payload leaves
# out a value that is unknown and masks it, so a key of the mask is a key too.
# A key whose value is null is absent, as value has it.
# km holds maps and lists with values known and unknown.
km := {
	"type": "aws_x",
	"attrs": {
		"known": {"a": "1", "b": "2"},
		"one_unknown": {"a": "1"},
		"falsy": {"off": false, "none": null, "on": true},
		"list": ["a", null, "c"],
		"empty_map": {},
		"empty_list": [],
		"deep": {"m": {"x": {"y": "z"}}},
		"nul": null,
	},
	"computed": {"tags": {"a": "1"}},
	"_unknowns": {
		"attrs": {
			"one_unknown": {"b": true},
			"whole_map": true,
			"list": [false, true, false],
			"whole_list": true,
			"deep": {"m": {"x": {"w": true}}},
		},
		"computed": {},
	},
}

test_keys_all_known if scoped.keys(km, "attrs", ["known"]) == {"a", "b"}

test_keys_with_an_unknown_value if scoped.keys(km, "attrs", ["one_unknown"]) == {"a", "b"}

test_keys_whole_map_unknown_undefined if not scoped.keys(km, "attrs", ["whole_map"])

test_keys_under_an_unknown_map_undefined if not scoped.keys(km, "attrs", ["whole_map", "a"])

test_keys_list_with_an_unknown_element if scoped.keys(km, "attrs", ["list"]) == {0, 1, 2}

test_keys_whole_list_unknown_undefined if not scoped.keys(km, "attrs", ["whole_list"])

test_keys_false_value_included_null_value_absent if scoped.keys(km, "attrs", ["falsy"]) == {"off", "on"}

test_keys_empty_map if scoped.keys(km, "attrs", ["empty_map"]) == set()

test_keys_empty_list if scoped.keys(km, "attrs", ["empty_list"]) == set()

test_keys_unknown_below_a_key if scoped.keys(km, "attrs", ["deep", "m"]) == {"x"}

test_keys_of_a_value_with_an_unknown_beside if scoped.keys(km, "attrs", ["deep", "m", "x"]) == {"y", "w"}

test_keys_computed if scoped.keys(km, "computed", ["tags"]) == {"a"}

test_keys_null_undefined if not scoped.keys(km, "attrs", ["nul"])

test_keys_missing_undefined if not scoped.keys(km, "attrs", ["missing"])

test_keys_string_undefined if not scoped.keys(res, "attrs", ["str"])

test_keys_unknown_leaf_undefined if not scoped.keys(res, "attrs", ["unk"])

test_keys_unknown_ancestor_undefined if not scoped.keys(res, "attrs", ["anc", "child"])

test_keys_incomplete_undefined if not scoped.keys(km, "attrs", ["known"]) with input as {"_incomplete": {"types": {"aws_x": true}}}

test_keys_wildcard_incomplete_undefined if not scoped.keys(km, "attrs", ["known"]) with input as {"_incomplete": {"types": {"*": true}}}

test_keys_no_type_undefined if not scoped.keys(object.remove(km, ["type"]), "attrs", ["known"])

# The keys of a representative hold in each instance it stands for, as its
# values do, and so do those in a representative block. A list that holds a
# representative block is not the list Terraform plans.
test_keys_representative if scoped.keys(object.union(km, {"_maybe": true}), "attrs", ["known"]) == {"a", "b"}

test_keys_above_representative_block_undefined if not scoped.keys(blk, "attrs", [])

test_keys_at_representative_block_undefined if not scoped.keys(blk, "attrs", ["rule"])

test_keys_in_representative_block if scoped.keys(blk, "attrs", ["rule", 0]) == {"filter", "status"}

test_keys_deep_in_representative_block if scoped.keys(blk, "attrs", ["rule", 0, "filter"]) == {0}

test_keys_beside_representative_block if scoped.keys(blk, "computed", []) == set()

# nested is {"k": 1} under 33 steps "a": the reads follow a path of any length.
nested := {
	"type": "aws_x", "attrs": json.unmarshal(concat("", array.concat(
		[`{"a":` | some _ in numbers.range(1, 33)],
		array.concat([`{"k":1}`], [`}` | some _ in numbers.range(1, 33)]),
	))),
	"_unknowns": {"attrs": {}},
}

test_keys_deep if scoped.keys(nested, "attrs", [x | some _ in numbers.range(1, 33); x := "a"]) == {"k"}

# starts_with: true, false and undefined, for each kind.
test_starts_with_string_yes if scoped.starts_with(res, "attrs", ["str"], "a") == true

test_starts_with_string_no if scoped.starts_with(res, "attrs", ["str"], "z") == false

test_starts_with_list_no if scoped.starts_with(res, "attrs", ["list"], "a") == false

test_starts_with_null_no if scoped.starts_with(res, "attrs", ["nul"], "a") == false

test_starts_with_missing_no if scoped.starts_with(res, "attrs", ["missing"], "a") == false

test_starts_with_number_no if scoped.starts_with(res, "attrs", ["num"], "a") == false

test_starts_with_nested_object_no if scoped.starts_with(res, "attrs", ["obj"], "a") == false

test_starts_with_unknown_leaf if count([x | x := scoped.starts_with(res, "attrs", ["unk"], "a")]) == 0

test_starts_with_unknown_ancestor if count([x | x := scoped.starts_with(res, "attrs", ["anc", "child"], "a")]) == 0

test_starts_with_unknown_descendant if count([x | x := scoped.starts_with(res, "attrs", ["desc"], "a")]) == 0

test_starts_with_incomplete if count([x | x := scoped.starts_with(inc, "attrs", ["str"], "a")]) == 0 with input as doc

test_starts_with_representative_yes if scoped.starts_with(rep, "attrs", ["str"], "a") == true

test_starts_with_representative_no if scoped.starts_with(rep, "attrs", ["str"], "z") == false

test_starts_with_representative_absent if count([x | x := scoped.starts_with(rep, "attrs", ["missing"], "a")]) == 0

test_ends_with_representative_yes if scoped.ends_with(rep, "attrs", ["str"], "c") == true

test_ends_with_representative_absent if count([x | x := scoped.ends_with(rep, "attrs", ["missing"], "c")]) == 0

# part has unknown strings: name with a known start and end in _partial,
# which decide what they can, and bare with none.
part := {
	"type": "aws_x",
	"id": "aws_x.p",
	"attrs": {},
	"computed": {},
	"_unknowns": {"attrs": {"name": true, "bare": true}, "computed": {"name": true}},
	"_partial": [{"path": ["name"], "prefix": "logs-", "suffix": "/prod"}],
}

test_starts_with_partial_yes if scoped.starts_with(part, "attrs", ["name"], "logs") == true

test_starts_with_partial_past_the_prefix_unknown if count([x | x := scoped.starts_with(part, "attrs", ["name"], "logs-a")]) == 0

test_starts_with_partial_no if scoped.starts_with(part, "attrs", ["name"], "api-") == false

test_ends_with_partial_yes if scoped.ends_with(part, "attrs", ["name"], "prod") == true

test_ends_with_partial_past_the_suffix_unknown if count([x | x := scoped.ends_with(part, "attrs", ["name"], "a/prod")]) == 0

test_ends_with_partial_no if scoped.ends_with(part, "attrs", ["name"], "/dev") == false

test_starts_with_without_partial_unknown if count([x | x := scoped.starts_with(part, "attrs", ["bare"], "logs")]) == 0

test_starts_with_partial_of_attrs_only if count([x | x := scoped.starts_with(part, "computed", ["name"], "logs")]) == 0

test_starts_with_partial_incomplete if {
	count([x | x := scoped.starts_with(part, "attrs", ["name"], "logs")]) == 0 with input as {"_incomplete": {"types": {"aws_x": true}}}
}

test_ends_with_string_yes if scoped.ends_with(res, "attrs", ["str"], "c") == true

test_ends_with_string_no if scoped.ends_with(res, "attrs", ["str"], "a") == false

test_ends_with_null_no if scoped.ends_with(res, "attrs", ["nul"], "c") == false

test_ends_with_number_no if scoped.ends_with(res, "attrs", ["num"], "3") == false

test_ends_with_unknown_leaf if count([x | x := scoped.ends_with(res, "attrs", ["unk"], "c")]) == 0

test_ends_with_unknown_descendant if count([x | x := scoped.ends_with(res, "attrs", ["desc"], "c")]) == 0

test_ends_with_incomplete if count([x | x := scoped.ends_with(inc, "attrs", ["str"], "c")]) == 0 with input as doc

# present: a type with an instance that is not a representative.
test_present if scoped.present("aws_x") with input as doc

test_present_not_with_no_instance if not scoped.present("aws_missing") with input as doc

test_present_not_with_only_representatives if {
	not scoped.present("aws_x") with input as {"resources": {"aws_x": {"aws_x.a[*]": object.union(res, {"_maybe": true})}}, "_incomplete": {"types": {}}}
}

test_present_with_an_instance_beside_a_representative if {
	scoped.present("aws_x") with input as {"resources": {"aws_x": {"aws_x.a[*]": object.union(res, {"_maybe": true}), "aws_x.b": res}}, "_incomplete": {"types": {}}}
}

# instances is the instances of a type when the unit has all of them.
test_instances_complete_type if scoped.instances("aws_x") == {"aws_x.a": res} with input as doc

test_instances_absent_type if scoped.instances("aws_missing") == {} with input as doc

test_instances_incomplete_type_undefined if not scoped.instances("aws_inc") with input as doc

test_instances_absent_incomplete_type_undefined if not scoped.instances("aws_gone") with input as {"resources": {}, "_incomplete": {"types": {"aws_gone": true}}}

test_instances_wildcard_incomplete_undefined if not scoped.instances("aws_x") with input as object.union(doc, {"_incomplete": {"types": {"*": true}}})

test_instances_type_marked_complete if scoped.instances("aws_x") == {"aws_x.a": res} with input as object.union(doc, {"_incomplete": {"types": {"aws_x": false}}})

test_instances_representative_undefined if not scoped.instances("aws_x") with input as {"resources": {"aws_x": {"aws_x.a[*]": rep, "aws_x.b": res}}, "_incomplete": {"types": {}}}

test_instances_any_type_undefined if not scoped.instances("*") with input as doc

test_instances_no_input if scoped.instances("aws_x") == {} with input as {}

# A path as deep as a container's added capabilities in a Kubernetes cron job,
# 17 steps, is read.
deep_res := {"type": "t", "attrs": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": {"a": "leaf"}}}}}}}}}}}}}}}}}, "_unknowns": {"attrs": {}, "computed": {}}}

test_value_seventeen_steps if scoped.value(deep_res, "attrs", [x | some i in numbers.range(1, 17); x := "a"]) == "leaf"
