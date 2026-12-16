# The scoped contract for Terraform rules

A Terraform rule whose module defines a `results` rule follows the scoped
contract. A module that defines `DatadogPolicy` is a legacy rule and reads
`input.document`. The entry point is the only switch: no flag turns the
contract on, and default, custom and local rules follow it alike. A module
that defines both is rejected (`datadog/results-and-policy`).

This page is the reference for what such a rule reads, which functions it calls,
what it returns, and what the scanner does with it.

## What a rule is evaluated on

The scanner evaluates each `results` rule once per **unit**:

- a **root module**: a directory of `.tf` or `.tf.json` files no other scanned
  directory calls as a module, decoded with the modules it calls;
- a **plan**: the JSON of `terraform show -json`, scanned with
  `--x-terraform-plan`.

A plan made from a root module of the same scan is merged with it: its
instances take the positions of the root's blocks and the references the root
traces, and its findings are reported as the root's (see
[Plans](#plans)).

## The input

```
input.resources[<type>][<address>] = {
  "id":       <address>,
  "type":     <type>,
  "attrs":    { ... },
  "computed": { ... },
  _internal fields_
}
```

- `<type>` is the resource type (`aws_s3_bucket`), `data.<type>` for a data
  source, or a pseudo type for a declaration: `terraform.variable`,
  `terraform.output` and `terraform.module` (a module call).
- `<address>` is Terraform's address of the instance, as in
  `module.m["a"].aws_s3_bucket.b[0]`. An instance of a `count` or `for_each`
  whose keys are unknown is a **representative**, addressed `x[*]`: it stands
  for every instance of the block, possibly none.
- `attrs` holds the values Terraform plans, with the unknown ones left out.
  The schema of the type decides which attributes are blocks. A block is always
  a list, a single block a one-element list.
- An attribute the configuration omits has the value a provider fact gives
  for its type, path and provider major, and is unknown without one: the
  provider may plan a default the schema does not record. What Terraform
  plans itself, as `terraform_data`, has it null.
- The provider major of a unit is the one `terraform init` would install: the
  version in the root's `.terraform.lock.hcl` when its constraints admit it,
  or else the newest major the `required_providers` of the root and of the
  modules it calls admit. A major Terraform may install that the scanner has
  no schema for, newer than its own or with no constraint at all, has no
  facts; a module the scanner cannot read leaves a provider its major only
  when the constraints it read admit one. A repository that commits its lock
  file gets the facts of its providers.
- `computed` holds keys the scanner derives the same way from a plan and from a
  configuration: normalized policy documents, effective tags, `filter_expr`
  and the provisioners of a managed resource. `filter_expr` is the tree of a
  CloudWatch Logs filter pattern: `{op, left, right}` joins two patterns and
  `{selector, op, value}` compares a selector with a value, the text of the
  literal; a regular expression between percent signs (`%Create.*%`) keeps
  them and has `kind` `"regex"`.

The fields whose name starts with `_` (`_unknowns`, `_sensitive`, `_maybe`,
`_representatives`, `_edges`, `_open`, `_partial` on a resource,
`_incomplete` and `_literals` on `input`) are how the library answers
"unknown" and resolves links. A rule never reads them (`payload_read`), never reads `input.document`
(`payload_read`), and never parses an `id`
(`parsed_id`). So that no other form reaches them, it reads
`input` only as `input.resources.<type>`, by a literal or a variable, or
through `instances`, a resource or `input` only by a literal key, and passes
neither a resource nor the resources of a type to a builtin but `count`, a
comparison or `print`: `x := input`, `rs := input.resources`,
`walk(input, ...)`, `walk(r, ...)`, `r[k]` and `json.marshal(r)` are
rejected (`payload_read`). The functions of
`data.datadog.scoped` and `data.datadog.output`, and those of the module,
take a resource.

Source: `pkg/terraform/project/value.go` (`Value`).

## The library

A rule imports `data.datadog.scoped` (`pkg/engine/rego/scoped.rego`) to read
values and `data.datadog.output` (`pkg/engine/rego/output.rego`) to build its
result. The rule source may also supply a shared library, which rules import as
`data.datadog.policy`. It is written against the same two packages and
validated as a rule is (see [Validation](#validation)), but its content is not
part of this contract. A value is **known**, **unknown** or **absent**:

- unknown when Terraform left it unknown, when its type is incomplete in the
  unit, or when it belongs to a
  representative (the resource is one, or the path is in, at or above a
  representative block). A module call the unit could not expand makes
  every type incomplete, but for the values of the instances and declarations
  it has: what their blocks write is known, as a call's `source` by its
  caller, though the unit may lack the instances and calls the unexpanded
  module makes, and what a value reads of its outputs is unknown;
- absent when it is missing or null;
- known otherwise.

`space` is `"attrs"` or `"computed"`. A path is an array of attribute names and
list indexes. The path of `links` is a prefix of attribute names, with no
index.

Each function a rule calls is undefined unless it knows its answer, so a rule
never reads an unknown as known:

| Function | Answers |
|---|---|
| `value(r, space, path)` | the value when it is known and not null; undefined otherwise |
| `absent(r, space, path)` | true when the value is absent; undefined when it is known or unknown |
| `keys(r, space, path)` | the set of the keys of a map, or of the indexes of a list, when the set is known; undefined otherwise |
| `known_but(r, space, path, ignored)` | the value as `value` answers it, but for a member of an object under it at a key of the set `ignored` (lower-case, compared case-insensitively) that is unknown, which it leaves out; undefined when any other value under it is unknown |
| `fields(r, space, path, names)` | the object of the fields of `names` at `path` that are present, each its value, when each is known or absent; undefined when one is unknown |
| `starts_with(r, space, path, s)`, `ends_with(...)` | true or false; undefined when the string is unknown, unless its known start or end, of a template, decides |
| `present(t)` | true when the unit has an instance of type `t` that is not a representative; undefined otherwise |
| `instances(t)` | the instances of type `t`, keyed by address as `input.resources[t]` holds them, when the unit has all of them; undefined otherwise. `count(instances(t)) == 0` says the unit has none |
| `links(r, direction, t, path)` | `{linked, candidates}`; `direction` is `"out"` or `"in"`, `t` is a type or `"*"`. `count(links(...).linked) > 0` says a resource is linked, `count(links(...).candidates) == 0` that none is |

`state(r, space, path)`, which answers `"known"`, `"unknown"` or `"absent"`,
is the library's own; a rule never calls it, nor any other function of
`data.datadog.scoped` (`payload_read`).

`keys`:

- The set of keys is known when the value is present and not null, the type
  is not incomplete, Terraform did not leave
  the value unknown at `path` or above it, and the path is not at or above a
  representative block (a list that holds one is not the list Terraform
  plans). As `value`, `keys` answers for a representative and in a
  representative block, as what they know holds in each thing they stand
  for. The values under the keys may be unknown: a map with an unknown value
  has that key, and a list with an unknown element has its index.
- A key of a map is in the set when its value is `false` or unknown, and not
  when it is `null`, which is absent, as `value` has it: the payload leaves out
  a null value of a map. A list has every index, of a null element too. An
  empty map or list has the empty set.
- A set is a list in the payload, and its indexes are given as a list's. A set
  with an unknown element has no known length, as two elements may turn out
  equal and merge, but an element with an unknown can only merge with an
  element equal to it, so `every` and `some` over its indexes ask what they
  would of the set.

`instances`:

- It is defined when neither `t` nor every type is incomplete in the unit, and
  no instance of `t` is a representative. It is `{}` for a type the unit has
  no instance of and has all of, and undefined for `"*"`.
- It is a claim over the unit, as `"absent"` of `links` is: no other instance
  of `t` is in the unit. A unit with a module call it could not expand has
  every type incomplete, and so has a plan that errored. A file it could not
  parse makes incomplete the types its top-level block headers declare, read
  without parsing it: those of its resource and data blocks, and
  `terraform.output` for an output block. It makes every type incomplete when
  it has another block that may change any type (a variable, a module call, a
  provider or terraform block, or in an override file any block but a
  resource, data or output block), and when its headers cannot all be read: a
  JSON file, one that cannot be read, or one with a token outside a block or
  a bracket, quote or heredoc that does not close. A resource or module call
  with an unknown `count` or `for_each` has a representative.
- `x in dd.instances(t)` tests whether `x` is one of the resources, not one
  of the addresses: use `instances` as a domain of `every` or `some`.

`links`:

- A link is a reference, or an equal value of a join key the scanner lists
  (`joins` in `pkg/terraform/project/joins.go`). A join key links an instance
  of one type, at a path, to an instance of another when the values of some
  attributes of the first equal, in order, those of the second, all of them
  of one element of a block where a side reads one:

  | From, at path | Values | To | Values | Conditions |
  |---|---|---|---|---|
  | `aws_cloudwatch_metric_alarm`, `["metric_name"]` | `metric_name`, `namespace` | `aws_cloudwatch_log_metric_filter` | `metric_transformation[*].name`, `metric_transformation[*].namespace` | dimensions, unit, region |
  | `aws_cloudwatch_metric_alarm`, `["metric_query"]` | `metric_query[*].metric[*].metric_name`, `metric_query[*].metric[*].namespace` | `aws_cloudwatch_log_metric_filter` | `metric_transformation[*].name`, `metric_transformation[*].namespace` | dimensions, unit, account, region, `return_data` |
  | `aws_instance`, `aws_spot_instance_request`, `["security_groups"]` | `security_groups[*]` | `aws_security_group` | `name` | |

  An alarm also watches only the series of the dimensions and the unit it
  names: its `dimensions` (or those of the metric of a metric query) must
  name the keys of the transformation's `dimensions`, none when both are
  null, and its `unit`, when set, must be the transformation's, `"None"`
  when null. A metric query with `account_id` may watch another account
  than the filter's, which the unit does not know, and one whose
  `return_data` is `false` watches nothing unless an `expression` of the
  alarm reads its `id` or calls `METRICS`. The alarm and the filter are in
  one region: the `region` aws 6 lets each set, else that of the provider
  configuration it is planned with. Two regions that are known and differ
  are no link; two instances of one configuration that sets none are in one
  region, which the environment gives; any other region the unit does not
  know is unknown. An instance of aws 5, which has no `region` argument, is
  in the region of its provider configuration, which a plan shows in its
  configuration by the instance's `provider_config_key`. A condition that fails is no
  link; one that is unknown, on either side, opens the path as an unknown
  value does, and an unknown `return_data`, `id` or `expression` makes the
  query a candidate.

  The link is certain when every value of both sides is known and equal, as
  a literal `metric_name` naming the filter's metric is; a value written as a
  reference to the filter is equal too. A value that is missing or null on
  either side equals nothing. Equal values in a representative block, which
  may stand for no block, make a candidate. When a value is unknown on
  either side and the known values do not already differ, the path of the
  instance of the first type is open: its links, and the links to every
  instance of the second type from the first, at that path, are open, never
  `"absent"`. So `"absent"` from a join key still claims that no instance of
  the unit may hold an equal value. An unknown value of one filter opens the
  links of the alarms it may match to every filter, not to it alone.
  `security_groups` the configuration omits is unknown until the provider
  reads back the names of the groups the instance is launched in, which
  other attributes name, so it opens nothing; written, an unknown element or
  set opens the path.
- `linked` is the ids of the resources the values under `path` certainly refer
  to (`"out"`), or that certainly refer to `r` (`"in"`).
- `candidates` is every resource that may be linked. It is defined only when
  the links are closed: no value under `path` may refer to a resource no edge
  names, and no type the links read is incomplete.
- A resource is linked when `count(linked) > 0`; none is when
  `count(candidates) == 0`, which is undefined when the links are open.

## What a rule must not conclude from

A value may be unknown, and the library leaves an unknown undefined. A form
that is true when its operand is undefined, empty or lacks members would raise
a finding on a value that may be set. The validator
(`pkg/terraform/schemapath/forms.go`) gives each term that reads resources one
of two kinds:

- **certain**: undefined unless all it reads is known, and exact when
  defined: `value`, `absent`, `keys`, `fields`, `instances`, `present`,
  `starts_with`, `ends_with`, the `candidates` of `links`, `known_but` but
  for the members at the keys it ignores, which it may lack, a resource of
  `instances` and its `id` and `type`, a builtin over certain terms, a
  collection or comprehension of certain terms bound outside it, and a raw
  value passed, outside a negation, to a builtin whose parameter is a string,
  a number or a boolean (`startswith(r.attrs.name, "x")`): a raw value that is
  one is not the `null` of an unknown element;
- **partial**: it may be defined while it lacks unknown members, or hold
  `null` for an unknown element of a list: a value of `attrs` or `computed`
  read as a ref, but an attribute or a field whose schema type is a string,
  a number or a boolean, read at its name, which is certain
  (`r.attrs.retention_period > 90`, `to_number(r.attrs.port)`), though not
  under `not ... == ...`, which OPA does not evaluate first,
  `input.resources.<type>`, the `linked` of `links`, and a
  comprehension, a partial set rule or the value of a rule whose body reads a
  resource itself, which drops a member when what it reads is unknown.

A positive use of either is sound: it is undefined, so false, when what it
reads is unknown. The validator rejects a partial operand in the forms that
are true when an operand is undefined or lacks members
(`unknown_value`), and accepts a certain one, since OPA evaluates the
operands of a call, a comparison or a membership before the expression, so the
expression is undefined when an operand is:

- `not`: of a partial term, of a call of a function of `data.datadog.scoped`,
  or of a function or rule that reads resources itself or is passed a partial
  term. `not v in {...}` for `v := dd.value(...)`, and
  `not dd.value(...) in {...}`, pass;
- a rule's `else` or `default`, which gives its constant when what the body
  reads is unknown: compared to that constant, compared other than with
  `==`, tested for membership in a set that holds it, passed to a builtin, or
  used alone when it is not `false`. An `else` whose value is not a constant
  is rejected wherever it is used but positively;
- `count` of a partial collection compared other than as `count(x) > 0` (or
  `0 < count(x)`, `count(x) >= 1`, `1 <= count(x)`, `count(x) != 0`), or used
  in arithmetic;
- a set difference `A - B` with `B` partial, in any use: it negates `B`.
  A difference of numbers (`count(...) - 1`, a number) is arithmetic;
- `every` over a domain that is not certain: it is true over an empty one;
- `!=` over a partial term, but `x != null`;
- `x == false` where `x` is a comparison or a membership over a partial term;
- `x == null`, `x == []`, `x == {}`, `x == set()` over a partial term;
- a comparison or membership over resources used as a value: an element of a
  collection, a key, or an argument of a builtin, where it is `false`, not
  undefined, when what it reads is unknown;
- an argument of a builtin whose parameter is not a string, a number or a
  boolean (`sum`, `concat`'s array, `json.marshal`, `object.keys`, …), and
  `object.get`, `object.union` with a right operand, over a partial term;
- `==`, `<`, `<=`, `>`, `>=` with a partial side, unless the other side is a
  scalar: a partial collection equals no scalar.

A function or a rule of the module, or of the shared library, is checked at
each call, with its parameters what the caller passes: a negation in the
library is rejected in the rule that passes it a partial term, and accepted
in one that passes a certain one. Alone, the library has no caller.

So write "the value is not one of these" as `v := dd.value(...)` then
`not v in {...}`, and "x is none of the targets that may be linked" as
`not x in dd.links(...).candidates`. "Not P" written as
`count({true} - {true | P}) > 0` is a negation of `P` and is rejected.

A rule never iterates `candidates`, by `some`, a ref step or `walk`
(`link_candidates`): a candidate may not be linked. It reads the
answer of `links` only by a field at a literal step (`.candidates`,
`.linked`), and may bind it to a variable or pass it to a function
of the module. It may iterate `instances(t)`, whose instances are certain, and
each of them is a resource as an element of `input.resources[t]` is.

## What a rule returns

```rego
results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["acl"]) == "public-read"
	result := dd_output.format(b, ["acl"], dd_output.set("private"))
}
```

`format(resource, path, remediation)` gives `{"id", "path", "remediation"}`:

- `id` names an instance of the unit. A result whose `id` names none, or whose
  `path` is neither an array nor `null`, is dropped and is an error of the
  rule; the rule's other results are still reported.
- `path` is where the finding is, as in `value`. It may be `[]` for the
  resource itself.
- `remediation` is a fix, or `null`: `set(value)` writes `value` at `path`,
  `remove` deletes the attribute at `path`, `add_block(body)` adds the block at
  `path` with `body`.

## Where a finding is reported

- **File and line.** The finding is on the line of the deepest step of `path`
  the configuration writes, else on the header of the resource's block
  (`config.Locate`, `pkg/terraform/unit/config/origin.go`). An override file,
  a dynamic block, a map key and a multi-line value each have their own line.
  A step that names nested blocks with no index after it (`["ingress"]`,
  `["ingress", "cidr_blocks"]`) is on the header of the block the
  configuration writes, as a legacy finding is; when it writes several, on
  the first of them, in the file that declares the resource, then in source
  order.
  A path into a JSON document an attribute holds, written from the attribute
  (`["policy", "Statement", 2, "Principal"]`) or from its computed document
  (`["policy_doc", ...]`), is on the line of the deepest step of it the
  document writes, a key or an element, when the configuration writes the
  document as `jsonencode` of constructors or as the JSON text of a heredoc
  or a string in HCL. The path reads the document as `computed` has it: a
  key in another case, as a condition key is lower-case, and the element 0
  of a value that is no array are found. A document a data source renders,
  or one of a Terraform JSON file, is on the attribute's line, as a legacy
  finding is.
  A path at `["provisioner"]`, the name of the blocks a rule reads in
  `computed.provisioners`, is on the provisioner block, the first without an
  index, an argument of one on its line, and a `connection` block on its own;
  in a plan, which has them in the configuration of the instance's block, on
  the key `provisioners`, the provisioner, or the expression of the
  argument, a connection on its provisioner.
- **Region.** The region, the block and the source lines are those the
  Terraform detector gives the line (`DetectKindLine.LocateLine`,
  `pkg/detector/terraform/terraform_detect.go`), as for a legacy finding: in
  HCL the block holding the line and the point its fix goes, the end of the
  block for a block header, which is where a finding on a missing attribute
  is; in Terraform JSON the line.
- **Modules.** A finding on a resource a module call declares is reported at
  the call in the repository that reaches it, with the call chain and the
  position in the module in the SARIF `module` property, as a legacy finding in
  that module is. A finding no repository call reaches is not reported.
- **Suppression.** `dd-iac-scan ignore`, `ignore-line`, `ignore-block` and
  `disable` comments apply as for a legacy finding, at the finding's line, and
  at the module call for a module finding. Rule and global path filters apply
  to the file and to the caller.
- **Identity.** A finding has the fingerprint of a legacy finding on the same
  file, resource, rule and call chain; the line is not part of it.

`test/e2e/scoped_legacy_test.go`
(`Test_E2ELegacySARIFUnchangedByResultsRules`) checks that results rules leave
the findings of legacy rules unchanged.

## Fixes

A fix is rendered into an edit of the file that writes the value, and refused,
with the finding still reported, when the edit could be wrong:

- the type of the resource is incomplete in the unit, or has no schema, or the
  path is in or over a sensitive path;
- the path is not in the schema, or a block is set by its attributes;
- `set` or `remove` of a value the configuration does not write exactly: one
  read from other values, written by more than one range, or not written at
  all;
- `remove` of a required attribute, or of an argument or a nested block an
  override file writes;
- `add_block` of a block the configuration already writes, or into a block
  it does not write;
- the file is Terraform JSON, does not parse, or is not in the scan.

The fix of a merged plan finding is its root's. A plan read alone has no fix.

Source: `pkg/terraform/unit/config/fix.go`.

## Plans

A plan is merged with the root module of the scan that declares what the
configuration of the plan declares, decoded with the plan's variables. When two
roots match, the one closest to the plan wins; when they are as close, the plan
is read alone. A merged instance takes the block of its address in the root,
and the references the root traces where the plan's value does not contradict
them. Its finding has the root finding's identity, so the two are reported
once, as the root reports it, from both sources (`TFPLAN_HCL`), with the plan's
change action. A finding that stays on the plan is on the plan's line, named by
module path, name and key.

## Validation

Every `results` rule, and the shared library of the rule source, is validated
before a scan runs it, whatever its source (`ScopedContract`,
`pkg/scan/scoped_validate.go`), with these checks:

- the Regal rules of `pkg/scan/regalrules/datadog`, which check the package,
  the entry point and its result, of a rule only;
- the checks of `pkg/terraform/schemapath`, which follow the rule and the
  functions it calls: the schema paths (`schema_path`), the reads of the
  payload but through the library (`payload_read`,
  `parsed_id`), and the forms over values that may be unknown
  (`unknown_value`, `link_candidates`);

A configuration omits attributes its plan shows. The decoder reads an omitted
Optional attribute as the provider facts say: the facts are data of the rules,
the list `terraform_facts` of the input data of the `terraform_policy`
library, which the scan reads with the library (from the API, an offline
bundle or `--libraries-path`), parses once (`facts.Parse`) and gives the
decoder; no rule can read them. A row gives the value a provider plans for an
omitted attribute, for the provider's majors and, with `when`, the values of
its siblings; a row may say the provider plans it unknown, or, of a field of
the blocks an attribute is written as, that each block must write it. An
omitted attribute no row speaks for is unknown, as the provider may plan a
value the schema does not record: a missing row costs findings, never a wrong one.
What Terraform plans itself, as `terraform_data`, has an omitted attribute
null. A row that does not hold for the embedded schema fails the load of every
results rule.

The facts gate (`schemapath.Unfacted`) checks the default rules against the
facts where they are tested, by the rule harness, not by a scan: an Optional
attribute a configuration may omit is read only when a row speaks for it
(`provider_fact`). A read of a whole value (`value`, `known_but`, `fields`)
reads each attribute and field under it, as one that is unknown makes the
value unknown.

Both checks follow each read statically
(`pkg/terraform/schemapath/schemapath.go`), and fail closed:

- a read is the path of `value`, `absent`, `keys`, `known_but`, `fields`,
  `starts_with` or `ends_with` in `"attrs"`, a ref under `attrs`, or the path `walk` reads
  under `attrs`, of a resource bound from `input.resources` or from
  `instances`, of a literal type, of a type a variable takes, or of any type;
- a path is an array of names and indexes, a variable bound by `:=` to a
  path, `array.concat` of paths, or a ground constant of the rule or of the
  shared library. A constant object indexed by a resource's `type` is each of
  its values, read for the type its key names, and so is each element of
  one a loop iterates, as `some name in names[r.type]`. A loop over a ground
  collection is followed once per element, so a key and its value are read
  together;
- a function, complete rule or partial set rule of the rule or of the shared
  library is checked at each call, with its parameters bound to what the
  caller passes; a problem in it is reported at the call. Alone, the library
  has no caller: the reads it makes of its parameters are checked in the rules
  that call it, so a rule is validated with the library it imports, and its
  proof binds that library;
- a value a function is passed may be read at a field its shape lacks, which
  is then absent: the schema paths do not report it, the facts gate still
  gates the fields the schema has;
- a read whose resource or path the checks cannot follow this way is a
  problem of both, whose message says what to write instead. So is a
  resource, or a value of `attrs` that holds attributes the schema names
  (`attrs` itself, a block, an object), passed to a builtin, which may read
  any of them (`object.filter(r.attrs, ...)`, `json.patch`, `object.union`,
  `object.get(r, ["attrs", ...])`, `json.marshal(r.attrs.versioning)`),
  iterated by its keys (`some k, v in r.attrs`, `some x in r`), or walked
  from the resource (`walk(r, ...)`), or whose keys it asks for
  (`dd.keys(r, "attrs", [])`, `dd.keys` of a block element), which say which
  attributes a configuration writes: only `count`, the type checks and a
  comparison with `null` or an empty collection read none of them. A
  function of `data.datadog.output` reads none, and one of the rule or of the
  shared library is followed. A read of `"computed"` names a key the scanner derives for
  the type (`project.ComputedKeys`): a policy document `<attribute>_doc`,
  `effective_tags`, `filter_expr` or `provisioners`; a key it never derives
  is never set, so its read is a problem (`schema_path`). What is under the
  key, and a space that is not literal, is not checked.

A rule that fails is left out of the scan, with its error in the scan's failed
rules. A scan validates every results rule and the shared library each time
it loads them, from the API, an offline bundle or local rules alike.

Custom rules are validated the same way by `custom validate` and before
`custom evaluate`, which then scans the sample as a scan would.

## Units that fail

A rule whose evaluation fails on a unit has no finding on that unit and an
error. A malformed result is an error of the rule (see
[What a rule returns](#what-a-rule-returns)). A unit that cannot be decoded
has a gap for every type, so every value of it is unknown, and an error of
the scan under `unit <path>`. Each results rule counts once per scan as
executing, and as executed when it failed on no unit and no unit failed.
