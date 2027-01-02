# The scoped contract for Terraform rules

A Terraform rule whose module defines a `results` rule follows the scoped
contract. A module that defines `DatadogPolicy` is a legacy rule and reads
`input.document`. The entry point is the only switch: no flag turns the
contract on, and default, custom and local rules follow it alike. A module
that defines both is a legacy rule: a scan runs it as one, and custom rule
validation reports the mix (`datadog/results-and-policy`).

This page is the reference for what such a rule reads, which functions it calls,
what it returns, and what the scanner does with it. How the scanner does it is
in the godoc of the code each section names.

## What a rule is evaluated on

The scanner evaluates each `results` rule once per **unit**:

- a **root module**: a directory of `.tf` or `.tf.json` files no other scanned
  directory calls as a module, decoded with the modules it calls;
- a **plan**: the JSON of `terraform show -json`, scanned with
  `--x-terraform-plan`.

A plan made from a root module of the same scan is merged with it, and its
findings are reported as the root's (see [Plans](#plans)).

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
  for its type, path and provider major (see [Facts](#facts)), and is unknown
  without one: the provider may plan a default the schema does not record.
  What Terraform plans itself, as `terraform_data`, has it null. An attribute
  or block a fact says the provider plans unknown has, when the configuration
  omits it or writes it null (Terraform reads null as omitted), the value the
  fact says the service applies, if the fact gives one.
- The provider major of a unit is the one `terraform init` would install: the
  version of the root's `.terraform.lock.hcl` when the constraints admit it,
  else the newest release the `required_providers` of the root and of its
  modules admit. A provider with no constraint has the scanner's newest
  embedded major; one whose constraints admit only newer majors has no facts
  (`facts.Select`).
- A path is valid when the schema of at least one embedded major of its
  provider has it, so a rule may read both names of an attribute a major
  renames (`require_ssl` and `ssl_mode`). Of an instance whose major's schema
  lacks the path, the value is absent, as Terraform holds it: `absent` is
  true and `value` undefined. A rule that reads a field one major lacks must
  not take its absence alone as insecure: it reads the other name too.
  A read, or a link path, of a type no embedded major has a schema of is
  rejected (`schema_path`): the unit decodes such a type as incomplete, so
  its values are unknown and the read never decides.
- `computed` holds keys the scanner derives the same way from a plan and from a
  configuration: normalized policy documents, effective tags, `filter_expr`
  and the provisioners of a managed resource. A policy document
  `<attribute>_doc` has one shape however it is written: `Statement`,
  `Action`, `NotAction`, `Resource`, `NotResource` and each value of a
  `Principal` or `NotPrincipal` map are lists (a bare `Principal` `"*"` stays
  the string), the keys of a `Condition` operator are lower-case with lists
  of strings as values, Google Cloud's `bindings` and their `members` are
  lists, and a null is absent (`pkg/terraform/project/policy.go`).
  `filter_expr` is the tree of a CloudWatch Logs JSON filter pattern
  (`pkg/terraform/project`), absent for another kind of pattern and unknown
  when the pattern is unknown.

A rule reads of a resource its `id` and `type` only, and reads a value only
through `data.datadog.scoped`. The rest is the library's: the fields whose
name starts with `_`, and `attrs` and `computed`, which leave out what is
unknown. So these are rejected (`payload_read`):

- a ref to `attrs` or `computed` (`r.attrs.acl`, `some i, _ in r.attrs.ingress`),
  to a `_` field, or to `input.document`;
- `input` read other than as `input.resources.<type>`, by a literal or a
  variable, or through `instances`, and a resource or `input` indexed other
  than by a literal key: `x := input`, `rs := input.resources`,
  `walk(input, ...)`, `walk(r, ...)`, `r[k]`;
- a resource, or the resources of a type, passed to a builtin but `count`, a
  comparison or `print` (`json.marshal(r)`). The functions of
  `data.datadog.scoped` and `data.datadog.output`, and those of the module,
  take a resource.

A rule never parses an `id` (`parsed_id`, see [Validation](#validation)).

Source: `pkg/terraform/project/value.go` (`Value`).

## The library

A rule imports `data.datadog.scoped` (`pkg/engine/rego/scoped.rego`) to read
values and `data.datadog.output` (`pkg/engine/rego/output.rego`) to build its
result. The rule source may also supply a shared library, which rules import as
`data.datadog.policy`. It is written against the same two packages and
validated as a rule is (see [Validation](#validation)), but its content is not
part of this contract. A value is **known**, **unknown** or **absent**:

- unknown when Terraform left it unknown, when its type is incomplete in the
  unit, or when it belongs to a representative (the resource is one, or the
  path is in, at or above a representative block). A module call the unit
  could not expand makes every type incomplete, but the values of the
  instances and declarations the unit has stay known, as a call's `source`
  is by its caller; what a value reads of the call's outputs is unknown;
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
| `some_keys(r, space, path)` | the keys of a map, or the indexes of a list, the payload holds: those of `keys`, and where it is undefined some of them, as the index `0` of a representative block; only the domain of `some k in` or `some k, _ in` |
| `fields(r, space, path, names)` | the object of the fields of `names` at `path` that are present, each its value, when each is known or absent; undefined when one is unknown |
| `starts_with(r, space, path, s)`, `ends_with(...)` | true or false; false, not undefined, when the value is absent or not a string; undefined when the string is unknown, unless its known start or end, of a template, decides |
| `present(t)` | true when the unit has an instance of type `t` that is not a representative; undefined otherwise |
| `instances(t)` | the instances of type `t`, keyed by address as `input.resources[t]` holds them, when the unit has all of them; undefined otherwise. `count(instances(t)) == 0` says the unit has none |
| `links(r, direction, t, path)` | `{certain, possible}`, with `certain` a subset of `possible`; `direction` is `"out"` or `"in"`, `t` is a type or `"*"`, `path` a literal path or a constant. `count(links(...).certain) > 0` says a resource is linked, `count(links(...).possible) == 0` that none is |

`state(r, space, path)`, which answers `"known"`, `"unknown"` or `"absent"`,
is the library's own; a rule never calls it (`payload_read`). The library's
helpers have names that start with `_`, and a rule never reads them
(`payload_read`).

`keys`:

- The set of keys is known when the value is present and not null, the type
  is not incomplete, Terraform did not leave the value unknown at `path` or
  above it, and the path is not at or above a representative block. As
  `value`, `keys` answers for a representative and in a representative
  block, as what they know holds in each thing they stand for. The values
  under the keys may be unknown: a map with an unknown value has that key,
  and a list with an unknown element has its index.
- A key of a map is in the set when its value is `false` or unknown, and not
  when it is `null`, which is absent. A list has every index, of a null
  element too. An empty map or list has the empty set.
- A set is a list in the payload, and its indexes are given as a list's. A
  set with an unknown element has no known length, as two elements may merge,
  but `every` and `some` over its indexes ask what they would of the set.

`some_keys`:

- It is what a rule iterates where it would have iterated a list or a map
  of `attrs`: `some i in dd.some_keys(r, "attrs", ["ingress"])`, then
  `dd.value(r, "attrs", ["ingress", i, "from_port"])`. It holds the keys of
  `keys`, and also where `keys` is undefined: at or above a representative
  block, which is the only element of its list, index `0`, and in a type
  whose values are incomplete, where it holds none. An unknown element keeps
  its index, and `value` is undefined under it. A value under the index of a
  representative block answers as it does in each block it stands for.
- It may lack keys Terraform plans, so it is partial, and a rule uses it
  only as the domain of `some k in` or `some k, _ in`: bound with `:=`,
  counted, the domain of `every`, negated, tested for membership, passed to
  a function or read in a comprehension other than as such a domain, it is
  rejected (`payload_read`).

`instances`:

- It is defined when neither `t` nor every type is incomplete in the unit, and
  no instance of `t` is a representative. It is `{}` for a type the unit has
  no instance of and has all of, and undefined for `"*"`.
- It is a claim over the unit, as `"absent"` of `links` is: no other instance
  of `t` is in the unit. A module call the unit could not expand, and a plan
  that errored, make every type incomplete; a file that does not parse makes
  incomplete the types its block headers may declare, or every type
  (`headerTypes`, `pkg/terraform/unit/config/headers.go`). A resource or
  module call with an unknown `count` or `for_each` has a representative.
- `x in dd.instances(t)` tests whether `x` is one of the resources, not one
  of the addresses: use `instances` as a domain of `every` or `some`.

`links`:

- A link is a reference, an equal value of a join key the scanner lists
  (`joins`, `pkg/terraform/project/joins.go`, whose comments give each join
  and its conditions), or a known string equal to one that names an instance
  (`schema.Names`: its id, an attribute that identifies it, or its own name),
  which is a possible link, not a certain one. A condition of a join that
  fails is no link; one that is unknown, on either side, opens the path as an
  unknown value does.

  The link is certain when every value of both sides is known and equal; a
  value written as a reference to the target is equal too. A value that is
  missing or null on either side equals nothing. Equal values in a
  representative block make a candidate. When a value is unknown on either
  side and the known values do not already differ, the path is open, and so
  are the links to every instance of the second type from the first at that
  path, never `"absent"`: `"absent"` from a join key claims that no instance
  of the unit may hold an equal value.
- `certain` is the ids of the resources the values under `path` certainly
  refer to (`"out"`), or that certainly refer to `r` (`"in"`).
- `possible` is every resource that may be linked, so it holds those of
  `certain`. It is defined only when the links are closed: no value under
  `path` may refer to a resource no edge names, and no type the links read is
  incomplete.
- A resource is linked when `count(certain) > 0`; none is when
  `count(possible) == 0`, which is undefined when the links are open. That a
  resource is not in `certain` says nothing: it may still be linked.

## What a rule must not conclude from

A value may be unknown, and the library leaves an unknown undefined. A form
that is true when its operand is undefined, empty or lacks members would raise
a finding on a value that may be set. The validator
(`pkg/terraform/schemapath/forms.go`) gives each term that reads resources one
of two kinds:

- **certain**: undefined unless all it reads is known, and exact when
  defined: `value`, `absent`, `keys`, `fields`, `instances`, `present`,
  `starts_with`, `ends_with`, the `possible` of `links`, a resource of
  `instances` and its `id` and `type`, a builtin over certain terms, and a
  collection or comprehension of certain terms bound outside it;
- **partial**: it may be defined while it lacks unknown members:
  `input.resources.<type>`, `some_keys`, the `certain` of `links`, and a
  comprehension, a partial set rule or the value of a rule whose body reads a
  resource itself, which drops a member when what it reads is unknown. A
  field of an object comprehension whose body reads a resource is left out
  when what it reads is unknown, which OPA does not evaluate first under
  `not ... == ...`: such a comparison is rejected.

A positive use of either is sound: it is undefined, so false, when what it
reads is unknown. The validator rejects a partial operand in the forms that
are true when an operand is undefined or lacks members
(`unknown_value`), and accepts a certain one, since OPA evaluates the
operands of a call, a comparison or a membership before the expression, so the
expression is undefined when an operand is:

- `not` of a partial term, of a call of a function of `data.datadog.scoped`,
  or of a function or rule that reads resources itself or is passed a
  partial term (`not v in {...}` for `v := dd.value(...)` passes);
- a rule's `else` or `default` used other than positively (compared to its
  constant or other than with `==`, tested for membership, passed to a
  builtin, or alone when it is not `false`), and an `else` whose value is not
  a constant anywhere but positively;
- `count` of a partial collection compared other than as a lower bound
  (`count(x) > 0`, `count(x) >= 1`, `count(x) != 0`), or in arithmetic or a
  builtin;
- a set difference `A - B` with `B` partial, which negates `B`;
- `every` over a domain that is not certain, which is true over an empty one;
- over a partial term: `!=`; `x == null`, `[]`, `{}` or `set()`; `==`, `<`,
  `<=`, `>`, `>=` unless the other side is a scalar; `object.get`,
  `object.union` with a right operand, and a builtin whose parameter is not a
  string, a number or a boolean (`sum`, `json.marshal`, …);
- a comparison or membership over a partial term compared to a value
  (`x == false`, `true = count(y) == 0`), held in a variable, a rule or an
  argument and used alone or negated (`none := count(s) == 0; none`), or over
  resources used as a value (an element, a key, a builtin argument), where it
  is `false`, not undefined.

`testdata/forms/unknown_value` (`pkg/terraform/schemapath`) has a case of
each.

A function or a rule of the module, or of the shared library, is checked at
each call, with its parameters what the caller passes: a negation in the
library is rejected in the rule that passes it a partial term, and accepted
in one that passes a certain one. Alone, the library has no caller.

So write "the value is not one of these" as `v := dd.value(...)` then
`not v in {...}`, and "x is none of the targets that may be linked" as
`not x in dd.links(...).possible`. "Not P" written as
`count({true} - {true | P}) > 0` is a negation of `P` and is rejected.

A rule never iterates `possible`, by `some`, a ref step or `walk`
(`link_possible`): a possible link may not be one. It reads the
answer of `links` only by a field at a literal step (`.possible`,
`.certain`), and may bind it to a variable or pass it to a function
of the module. The path of `links` is a literal array or a constant, a
`concat` of constant strings included (`concat("", [stem, "et"])` with `stem`
a literal the caller passes). A path built from a value, or with `sprintf`,
is rejected (`link_possible`), as the validator cannot check the links it
reads. It may iterate `instances(t)`, whose instances are certain, and
each of them is a resource as an element of `input.resources[t]` is.

## What a rule returns

`results` is a partial set, `results contains result if { … }`: a complete
`results := {…}` is rejected, as its value is out of the checks of a body.

```rego
results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["acl"]) == "public-read"
	result := dd_output.format(b, ["acl"], dd_output.set("private"))
}
```

`format(resource, path, remediation)` gives `{"id", "path", "remediation"}`:

- `id` names an instance of the unit. A result whose `id` names none, or whose
  `path` is not an array, is dropped and is an error of the rule; the rule's
  other results are still reported.
- `path` is where the finding is, as in `value`: the attribute that is wrong,
  or the one that is missing. It is `[]`, the resource itself, only when no
  single attribute decides the finding.
- `remediation` is a fix, or `null`: `set(value)` writes `value` at `path`,
  `remove` deletes the attribute at `path`, `add_block(body)` adds the block at
  `path` with `body`. A rule gives a fix only when the fix is complete and
  right: `set` with the value the rule documents, or its threshold, and
  `add_block` with every attribute the block requires. Otherwise it gives
  `null`.

A rule reports one finding per resource: the findings of a rule on one
resource share an identity (see [Identity](#where-a-finding-is-reported)),
and the one on the lowest line is kept (`model.FirstFindingPerIdentity`).

## Where a finding is reported

- **File and line.** The finding is on the line of the deepest step of `path`
  the configuration writes, else on the header of the resource's block, so a
  finding on a missing attribute is on its block. A step that names nested
  blocks with no index after it (`["ingress"]`) is on the first block the
  configuration writes. A path into a JSON document an attribute holds,
  written from the attribute (`["policy", "Statement", 2, "Principal"]`), is
  on the line the document writes it when HCL writes the document, and on the
  attribute's line otherwise. A finding on what a rule reads in
  `computed.provisioners` has its path at `["provisioner", ...]`. The details
  are those of `config.Locate` (`pkg/terraform/unit/config/origin.go`); the
  region and the source lines are a legacy finding's
  (`DetectKindLine.LocateLine`).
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

## Fixes

A fix is rendered into an edit of the file that writes the value. It is
refused, with the finding still reported, when the edit could be wrong: an
incomplete type, a path the schema or the configuration does not write
exactly, a Terraform JSON file, and the other cases `config.Fix` lists
(`pkg/terraform/unit/config/fix.go`). The fix of a merged plan finding is its
root's. A plan read alone has no fix.

## Plans

A plan is merged with the root module of the scan that declares what its
configuration declares, the closest to the plan; when two are as close, the
plan is read alone. A merged finding has the root finding's identity, so it
is reported once, as the root reports it, from both sources (`TFPLAN_HCL`),
with the plan's change action. A finding that stays on the plan is on the
plan's line, named by module path, name and key.

A plan does not show the shape of an expression, so in a plan read alone a
link of an unknown value is possible, never certain: a reference, a template
or a function of it list the same references. Nor does it show a dynamic
block, so a fact row gives a plan read alone the value of an omitted
attribute, at the top level or under blocks its configuration writes one
of for each the plan has, never of an omitted block. A plan read alone is
decoded with the provider major its version constraints admit, or else the
one whose schema fits what it writes; merged, the root's major wins. See
`plan.Merge`, `plan.Alone` and `planMajors` (`pkg/terraform/unit/plan`).

## Validation

Every `results` rule, and the shared library of the rule source, is validated
before a scan runs it, whatever its source (`ScopedContract`,
`pkg/scan/scoped_validate.go`), with these checks:

- the Regal rules of `pkg/scan/regalrules/datadog`, which check the package,
  the entry point and its result, of a rule only;
- the checks of `pkg/terraform/schemapath`, which follow the rule and the
  functions it calls: the schema paths (`schema_path`), the reads of the
  payload but through the library (`payload_read`, `parsed_id`), the
  forms over values that may be unknown (`unknown_value`, `link_possible`),
  and the reads of a whole collection where a member may decide
  (`whole_read`);
- `whole_read`: a rule, and the functions of its module, read a block, a
  list, a set, a map or an object whole (`value`, `fields`) only where the
  answer needs every member: found equal to an empty collection or a
  scalar, counted to bound it from above (`count(x) == 0`; a unification
  of two terms that are not variables, `count(x) = 0`, compares as `==`
  does), tested for a member under `not`, or the domain of `every`. Read whole, it is unknown
  when any member is, so one unknown member hides the known member that
  decides: `count(dd.value(r, "attrs", ["tags"])) > 0` is rejected, as a
  known tag answers it; iterate the members (`some_keys`, then `value` of
  each) or read the fields the rule needs (`fields`). The library may read a
  whole collection, where its answer needs every member;
- the builtins a rule calls are those of an allowlist
  (`allowedBuiltins`, `pkg/terraform/schemapath/payload.go`): operators,
  type checks, and the string, number, collection, encoding, network and
  time builtins the rules use. Any other builtin is rejected
  (`unknown_value`), as is a call that binds an output argument
  (`count(x, n)`, `equal(a, b, c)`), which no form check sees. A rule reads
  `data` only through `data.datadog.scoped`, `data.datadog.output` and
  `data.datadog.policy`: `data.datadog.<other>.f(...)` is rejected
  (`payload_read`), as the checks would not follow it;
- `parsed_id`: a rule never parses an `id`. The check follows an `id`, or
  the address a loop over `input.resources.<type>` binds, through variables,
  `sprintf`, `concat` and the other builtins, into a builtin that parses a
  string (`split`, `regex.match`, `substring`, `indexof`, `startswith`, …);
- when the library has facts, `absent(r, "attrs", path)` of an attribute,
  in a rule or in the library, is rejected (`absent_fact`) when an embedded major of its
  provider has the attribute and no row of the facts of that major, of any
  `when`, says the provider plans null for it, or the service applies null:
  the value of an omitted attribute is then the row's value or unknown, and
  `absent` is never true of it. A major that lacks the attribute needs no
  row: there the attribute is absent. Compare the value instead
  (`<type>.<path>: an omitted value is "OFF"; compare the value`). The rule harness reports it as well
  (`provider_fact`). `absent` of a block is rejected only when every
  embedded major that has the block has a row for it and none gives no
  block: with no row, an omitted block is none.

### Facts

A configuration omits attributes its plan shows. The provider facts say what
an omitted Optional attribute is: they are data of the rules, the list
`terraform_facts` of the input data of the `terraform_policy` library, which
the scan reads with the library and gives the decoder; no rule can read them.
A row gives, for some `types`, a `path` (names through blocks, with dots)
and the provider `majors`, the `value` the provider plans when it is omitted,
or that it plans it `unknown` with the value the service `applied`, under a
`when` on the values of its siblings and a `when_set` of siblings that are
set to a value other than their type's zero value (`""`, `0`, `false`,
empty), as the provider's `GetOk` reads them; `unsent`, `updated`, `linked` and `required` refine
it. `facts.Row` (`pkg/terraform/facts/facts.go`) gives each field and the
order rows must follow.

An omitted attribute no row speaks for is unknown: a missing row costs
findings, never a wrong one. A row that does not hold for the embedded
schema fails the load of every results rule. How a plan, read alone or
merged, reads the rows is in the godoc of `facts.Table.Planned`,
`plan.Merge` and `plan.Alone`.

The facts gate (`schemapath.Unfacted`) checks the default rules and the
library against the facts where they are tested, by the rule harness, not by
a scan: the harness gives `scan.ValidateUnfacted` as the facts check of its
validator, which the engine runs where a scan runs `absent_fact`, and skips
the majors no plan of its fixtures proves a row at. An Optional
attribute a configuration may omit is read only when a row speaks for it at
each embedded major whose schema has it (`provider_fact`, with the major), as
a root may select any of them. A read of a whole value (`value`, `fields`)
reads each attribute and field under it, as one that is unknown makes the
value unknown. The schema does not say which nested blocks a provider plans
unknown when they are omitted (Optional and Computed ones): an omitted block
is none unless a row says it is unknown. `schemapath.Blocks` lists the
blocks a rule reads, on the path of a read or under a read of a whole
value, and the rules harness checks them against the plans of its fixtures.

### What the checks follow

The checks follow each read statically through variables, constants,
`array.concat`, and the functions and rules of the module and of the shared
library, at each call with what the caller passes, and fail closed: a read
they cannot follow is a problem whose message says what to write instead.
A resource, or a value of `attrs` that holds attributes the schema names,
passed to a builtin, iterated by its keys, walked, or whose keys are asked
for, is a problem, as it reads attributes the checks cannot see; `count`,
the type checks and a comparison with `null` or an empty collection read
none. A read of `"computed"` names a key the scanner derives for the type
(`project.ComputedKeys`), else it is a problem (`schema_path`).

A rule that fails is left out of the scan, with its error in the scan's failed
rules. A panic of the validator or of the compiler on a rule is that rule's
error. A library the source fails to give, for another reason than having
none, is an error of the scan under `terraform_policy`; the rules still run
without it. A scan validates every results rule and the shared library each time
it loads them, from the API, an offline bundle or local rules alike.

Custom rules are validated the same way by `custom validate` and before
`custom evaluate`, which then scans the sample as a scan would.

`test-rules` and the rules' harness run fixtures with the same code
(`pkg/ruletest`): each fixture group (a subdirectory, the files of a split
fixture, or a file and its plan twin) is written in a root of its own with
the support files and the lock file of `facts.FixtureLock`, so that no
fixture sees the declarations of another. The groups with a configuration are scanned
together; a group of plans only is scanned alone, so that it merges with no
other root. Each scan runs a second time with the documents reversed, and the
findings must not change. A rule with no positive or no negative fixture
fails. The positive fixtures of a results rule expect what a scan reports, one
finding per identity (a plan merged with its root is reported as the root
reports it); those of another rule expect each result. A finding of a negative
fixture fails the rule. A rule that fails validation, compilation or
evaluation fails its tests on that error, not on its findings.

## Units that fail

A rule whose evaluation fails on a unit has no finding on that unit and an
error. A malformed result is an error of the rule (see
[What a rule returns](#what-a-rule-returns)). A unit that cannot be decoded
has a gap for every type, so every value of it is unknown, and an error of
the scan under `unit <path>`. Each results rule counts once per scan as
executing, and as executed when it failed on no unit and no unit failed.
