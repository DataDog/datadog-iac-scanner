/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package facts holds the provider facts the configuration decoder applies:
// the value a provider plans for an attribute a configuration omits, which a
// plan shows and a configuration does not, for each major version of the
// provider it names. A row is what a plan Terraform wrote from a
// configuration that omits the attribute shows; the plan twins of the default
// rules' fixtures check the rows their rules read, since a configuration and
// its plan must give the same findings.
//
// The table is data of the rules: the list under Key in the input data of the
// terraform_policy library, which a scan parses once (Parse) and passes to
// the decoder. An omitted Optional attribute no row speaks for is unknown, as
// a plan may show the provider's value there: a missing table costs coverage,
// never a wrong finding. A row of value null proves null, for an attribute
// the provider computes in some cases too (Nulls). Besides the rows of a
// value, the table holds the rows the facts gate of package schemapath reads
// alone: an attribute the provider plans unknown, and a field each block must
// write, which the schema cannot say.
//
// A row that says the provider plans an attribute or a block unknown, or
// plans a value of an attribute that it does not send, may give the value
// the service applies when the configuration omits it (Applied), with a
// reason that names its source: the decoder of a configuration reads that
// value for an omitted attribute or block, and the merge of a plan with its
// root reads it where the plan leaves unknown, or has the row's value of,
// what the root omits (Planned).
package facts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

// Key is the key of the input data of the terraform_policy library that holds
// the rows. The engine reads it, and no rule can: the input data does not
// reach the evaluation of a rule.
const Key = "terraform_facts"

// Row is one fact: the attribute at Path of each instance of Type, or of each
// element of the blocks and objects on its way, that is omitted has Value,
// with a major version of its provider in Majors, when each sibling
// attribute named in When has the value it gives there. Path names
// attributes, separated by dots.
//
// A row with Unknown set and no Value says the provider plans the attribute
// unknown when it is omitted, for Reason. A row whose Path names a nested
// block says that the block, when no block of it is written, is unknown: the
// provider computes it then, as a provider of the plugin SDK may for a block
// it declares Optional and Computed, which the schema of a block cannot say.
//
// A row with Required set, no Value and no condition, says each element of
// the blocks that write the attribute's object writes the field at Path, as
// its provider requires, for Reason: the field of an object type an attribute
// written as blocks holds, which the schema gives no flags. The decoder does
// not read it; the facts gate does, as a configuration cannot omit it.
//
// A row of a Provider, with no Type, is the row of each type of the provider
// whose top-level attribute Path is Optional and not Computed: its tags, or
// its labels, which no provider plans when a configuration omits them. Its
// Value is null.
//
// A row with Unknown set may give Applied, the value the service applies
// when the configuration omits the attribute, and then its Reason cites the
// provider documentation or schema description that says it. So may a row of
// the Value an attribute is planned with that its provider does not send when
// the configuration omits it, as a provider of the plugin SDK may not send a
// zero value: its Reason cites the provider's source that leaves it out, and
// the service's documentation of what it applies then. Applied is a
// value of the attribute's type, or, for a block, [] for no block or a list of one
// block, whose fields the list does not give are unknown. An attribute the
// configuration writes as null is omitted, as Terraform reads it. A row of
// Applied null proves null, as a row of the value null does.
//
// A row of Applied, or of a value, may give Unsent, a value of the attribute
// that its provider sends nothing for, as a provider of the plugin SDK does
// not send a zero value it reads with GetOk, or an empty set it tests with
// IsEmptyValue: the attribute written as Unsent is read as omitted, so the
// row's Applied, or its value, is its value, as of an omitted one, in the
// configuration and in a plan. Its Reason cites the provider's source that
// leaves it out.
//
// A row of the value null and of Applied may set Updated, when its provider
// sends Applied for the omitted attribute on an update too, as its Reason
// cites: a plan that updates the resource sets the attribute to Applied
// whatever its state has (Table.Planned).
//
// A row of a value that has a condition proves nothing where its conditions
// do not hold and no other row of its path does: there the attribute is
// unknown, in a plan as in its configuration, as the provider may make
// another call there whose value the service decides, for example from the
// snapshot a resource is restored from.
//
// A row of Applied of an attribute or block may give Linked, a
// condition on the instance an attribute of its type links to: Applied is
// the value only when the reference at the link's Path, a path of
// attributes and blocks, is a certain edge to an instance of one of its Types, not one
// that may not exist, whose value satisfies the link's When, read as decoded,
// with its own rows applied; a name of its When is a path, through blocks of
// which the target writes one. In every other case the attribute stays
// unknown. The decoder of a configuration leaves it unknown and the unit
// resolves it once its edges are known (Linked).
//
// A name of When may be a field of a sibling block, written with dots
// (launch_template.version). A When of the value null holds where the sibling
// is null. A name of WhenSet holds where the sibling is known, not null and
// not the zero value of its type ("", 0, false, empty), as the provider
// reads it with GetOk: for a value it sends only when the configuration sets
// another.
// A name through a block the configuration writes no block of reads
// null, as an omitted block is none unless a row before it says it is
// unknown (a row after it fails the parse, checkOrder); through an unknown
// block, or several, it is unknown. A Linked row of a nested path is set in a
// block the configuration writes once.
//
// The list writes the rows that differ by their type alone as one, of the
// list Types, which Parse makes a row of each type, in its place.
type Row struct {
	Type     string                     `json:"-"`
	Types    []string                   `json:"types,omitempty"`
	Provider string                     `json:"provider,omitempty"`
	Path     string                     `json:"path"`
	Value    json.RawMessage            `json:"value,omitempty"`
	Unknown  bool                       `json:"unknown,omitempty"`
	Required bool                       `json:"required,omitempty"`
	Majors   []int                      `json:"majors"`
	When     map[string]json.RawMessage `json:"when,omitempty"`
	WhenSet  []string                   `json:"when_set,omitempty"`
	Reason   string                     `json:"reason,omitempty"`
	Applied  json.RawMessage            `json:"applied,omitempty"`
	Unsent   json.RawMessage            `json:"unsent,omitempty"`
	Updated  bool                       `json:"updated,omitempty"`
	Linked   *Link                      `json:"linked,omitempty"`

	steps []string
	value cty.Value
	when  []condition
	// block is set for a row of a nested block.
	block bool
	// applied is set for a row of Applied, whose value is then value.
	applied bool
	// planned is the Value of a row of a value: the value a plan has of the
	// attribute, which, for a row that gives Applied, the provider does not
	// send.
	planned cty.Value
	// unsent is the value of Unsent, cty.NilVal when the row gives none.
	unsent cty.Value
	// covers holds the answers of covering for the table Parse read the row
	// in, shared by its rows, so that it is freed with them.
	covers *sync.Map // coverKey -> []int
}

// Link is the condition of a row on the instance the attribute at Path of its
// own type links to: one of Types, of which each attribute at a path of When
// has the value it gives there.
type Link struct {
	Path  string                     `json:"path"`
	Types []string                   `json:"types"`
	When  map[string]json.RawMessage `json:"when,omitempty"`

	// when holds the conditions of When for each type of Types.
	when map[string][]condition
}

// jsonNull is the JSON of the null value a row may give.
const jsonNull = "null"

type condition struct {
	name  string
	value cty.Value
	// computed is set when the sibling is Computed and no earlier row gives
	// it a value: omitted, it is unknown.
	computed bool
	// set is a condition of WhenSet: the sibling is not null.
	set bool
}

// Table is the rows of facts, in the order they apply: a condition reads its
// sibling with the rows before it applied.
type Table []Row

// Parse reads the table of data, the input data of the terraform_policy
// library: the list under Key, none when data has no such key. Rows are
// data of the rules, so a row that does not hold fails, with the row it is:
// a field Row does not have, a type the embedded schema does not have, a path
// that is not an attribute a configuration may omit of its type, a value
// that is not of the attribute's type, or a condition that does not name a
// sibling of the type it gives, in the schema of each major the row lists.
func Parse(data []byte) (Table, error) {
	var input map[string]json.RawMessage
	if err := json.Unmarshal(data, &input); err != nil {
		return nil, fmt.Errorf("the input data: %w", err)
	}
	raw, ok := input[Key]
	if !ok {
		return nil, nil
	}
	var rows Table
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		return nil, fmt.Errorf("%s: %w", Key, err)
	}
	t := make(Table, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		if len(r.Types) == 0 {
			t = append(t, *r)
			continue
		}
		for _, typ := range r.Types {
			one := *r
			one.Type, one.Types = typ, nil
			t = append(t, one)
		}
	}
	covers := &sync.Map{}
	for i := range t {
		if err := t[i].parse(); err != nil {
			return nil, fmt.Errorf("%s: %s %s: %w", Key, t[i].Type+t[i].Provider, t[i].Path, err)
		}
		t[i].covers = covers
	}
	if err := t.checkOrder(); err != nil {
		return nil, err
	}
	t.decideComputed()
	return t, nil
}

// decideComputed reads, in a condition of a row, a Computed sibling that an
// earlier row of its type gives a value at each major of the row, with no
// condition, as that value: omitted, it is not unknown then.
func (t Table) decideComputed() {
	for i := range t {
		r := &t[i]
		parent := strings.Join(r.steps[:len(r.steps)-1], ".")
		for k := range r.when {
			c := &r.when[k]
			if !c.computed {
				continue
			}
			sibling := strings.TrimPrefix(parent+"."+c.name, ".")
			c.computed = !slices.ContainsFunc(t[:i], func(o Row) bool {
				return o.Type == r.Type && o.Path == sibling && len(o.when) == 0 && o.Linked == nil &&
					!o.block && (o.applied || !o.Unknown) &&
					!slices.ContainsFunc(r.Majors, func(m int) bool { return !slices.Contains(o.Majors, m) })
			})
		}
	}
}

// checkOrder fails on a row whose condition reads a sibling, or goes through
// a block, that a later row of its type sets: the condition would read the
// sibling before that row applies, and decide nothing. A link condition reads
// the target as decoded, after all its rows, so the order of the types does
// not matter; it fails on one that reads an attribute a linked row sets,
// which the unit resolves in one pass. A condition of any row on an attribute
// a linked row sets reads it unknown, as the decoder has it.
func (t Table) checkOrder() error {
	for i := range t {
		r := &t[i]
		if l := r.Linked; l != nil {
			for name := range l.When {
				if j := slices.IndexFunc(t, func(o Row) bool {
					return o.Linked != nil && o.Path == name && slices.Contains(l.Types, o.Type)
				}); j >= 0 {
					return fmt.Errorf("%s: %s %s: its link condition reads %s %s, which a linked row sets", Key, r.Type, r.Path, t[j].Type, name)
				}
			}
		}
		parent := strings.Join(r.steps[:len(r.steps)-1], ".")
		for _, c := range r.when {
			sibling := strings.TrimPrefix(parent+"."+c.name, ".")
			// A row of a block the condition's name goes through decides
			// whether the field is null, of no block, or unknown.
			through := strings.TrimSuffix(sibling, c.name)
			for j := i + 1; j < len(t); j++ {
				if t[j].Type == r.Type && (t[j].Path == sibling ||
					strings.HasPrefix(sibling, t[j].Path+".") && len(t[j].Path) >= len(through)) {
					return fmt.Errorf("%s: %s %s: its condition reads %s, whose row comes after it", Key, r.Type, r.Path, sibling)
				}
			}
		}
	}
	return nil
}

func (r *Row) parse() error {
	r.steps = strings.Split(r.Path, ".")
	if r.Provider != "" || len(r.Majors) == 0 {
		return r.parseAt(0)
	}
	// The row holds in the schema of each of its majors. Its value is read
	// last at the pinned major, when it lists it, as the decoder types the
	// attributes of a unit with no major the scanner embeds.
	majors := slices.Clone(r.Majors)
	pinned := EmbeddedMajor(schema.ProviderAddress(r.Type))
	slices.SortStableFunc(majors, func(a, b int) int {
		return cmpBool(a == pinned, b == pinned)
	})
	for i, m := range majors {
		was := r.block
		if err := r.parseAt(m); err != nil {
			return fmt.Errorf("major %d: %w", m, err)
		}
		if i > 0 && r.block != was {
			return fmt.Errorf("a block at one of its majors and an attribute at another: write a row for each")
		}
	}
	return nil
}

// cmpBool orders false before true.
func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// parseAt is parse in the schema of major (schema.LookupType).
func (r *Row) parseAt(major int) error {
	if len(r.Applied) > 0 && (r.Provider != "" || !r.Unknown && r.Reason == "") {
		return fmt.Errorf("applied: on a row of an attribute, with a reason when the row gives the value the provider plans and does not send")
	}
	if r.Linked != nil && (len(r.Applied) == 0 || !r.Unknown) {
		return fmt.Errorf("linked: the condition of applied, which the row does not give, of an unknown row")
	}
	if err := r.parseKind(); err != nil {
		return err
	}
	switch {
	case r.Provider != "":
		return r.parseProvider()
	case schema.ProviderAddress(r.Type) == schema.BuiltinSource:
		return fmt.Errorf("a type Terraform plans itself, whose omitted attributes are null")
	case r.Required:
		return r.parseRequired(major)
	}
	if err := r.parseValue(major); err != nil {
		return err
	}
	if err := r.parseWhen(major); err != nil {
		return err
	}
	if err := r.parseSends(major); err != nil {
		return err
	}
	return r.parseLinked(major)
}

// parseSends reads what r says its provider sends: its Unsent (parseUnsent)
// and Updated, of a row of the value null and of Applied, with a reason.
func (r *Row) parseSends(major int) error {
	if err := r.parseUnsent(major); err != nil {
		return err
	}
	if r.Updated && (!r.applied || r.planned == cty.NilVal || !r.planned.IsNull() || r.Reason == "") {
		return fmt.Errorf("updated: of a row of the value null and of applied, with a reason")
	}
	return nil
}

// parseUnsent reads the Unsent of r, a row of Applied or of a value: a value
// of its attribute other than null, which Terraform reads as omitted already,
// with the reason that proves it.
func (r *Row) parseUnsent(major int) error {
	r.unsent = cty.NilVal
	if len(r.Unsent) == 0 {
		return nil
	}
	if r.block || r.Reason == "" || r.Unknown && len(r.Applied) == 0 || r.Linked != nil {
		return fmt.Errorf("unsent: of an attribute, with a reason, applied or a value, and no link condition")
	}
	typ, _, err := AttributeAt(r.Type, major, r.steps)
	if err != nil {
		return err
	}
	if r.unsent, err = ctyjson.Unmarshal(r.Unsent, typ); err != nil {
		return fmt.Errorf("unsent: %w", err)
	}
	if r.unsent.IsNull() {
		return fmt.Errorf("unsent: null, which Terraform reads as omitted")
	}
	return nil
}

// parseLinked reads the link condition of r: of a row of an attribute or
// block that is unknown and gives Applied, not null, on an
// attribute of its type, to types whose schema has each attribute of its
// condition, a path of attributes and blocks.
func (r *Row) parseLinked(major int) error {
	l := r.Linked
	if l == nil {
		return nil
	}
	switch {
	case !r.applied:
		return fmt.Errorf("linked: a row of an attribute or block, unknown, that gives applied")
	case r.value.IsNull():
		return fmt.Errorf("linked: applied null proves null whatever the link")
	case len(l.Types) == 0:
		return fmt.Errorf("linked: no type")
	}
	if _, _, err := AttributeAt(r.Type, major, strings.Split(l.Path, ".")); err != nil {
		return fmt.Errorf("linked: path %s: an attribute of %s", l.Path, r.Type)
	}
	l.when = map[string][]condition{}
	for _, typ := range l.Types {
		var conds []condition
		for name, raw := range l.When {
			ct, cattr, err := AttributeAt(typ, major, strings.Split(name, "."))
			if err != nil {
				return fmt.Errorf("linked %s: when: %w", typ, err)
			}
			c := condition{name: name, computed: cattr != nil && cattr.Computed}
			if c.value, err = ctyjson.Unmarshal(raw, ct); err != nil {
				return fmt.Errorf("linked %s: when %s: %w", typ, name, err)
			}
			conds = append(conds, c)
		}
		slices.SortFunc(conds, func(a, b condition) int { return strings.Compare(a.name, b.name) })
		l.when[typ] = conds
	}
	return nil
}

// parseKind checks the fields every row has, by its kind: value, unknown or
// required.
func (r *Row) parseKind() error {
	switch {
	case len(r.Majors) == 0:
		return fmt.Errorf("no major version")
	case (r.Type == "") == (r.Provider == ""):
		return fmt.Errorf("a row has types or a provider")
	case r.Unknown && r.Required:
		return fmt.Errorf("unknown and required")
	case (r.Unknown || r.Required) && len(r.Value) > 0:
		return fmt.Errorf("an unknown or required row has no value")
	case (r.Unknown || r.Required) && r.Reason == "":
		return fmt.Errorf("an unknown or required row gives its reason")
	case !r.Unknown && !r.Required && len(r.Value) == 0:
		return fmt.Errorf("no value")
	}
	return nil
}

// parseProvider reads a row of a provider, which sets a top-level attribute
// of each of its types to null.
func (r *Row) parseProvider() error {
	if schema.ProviderVersion(r.Provider) == "" {
		return fmt.Errorf("no schema of the provider")
	}
	if len(r.steps) != 1 || r.Unknown || r.Required || len(r.When)+len(r.WhenSet) > 0 || string(r.Value) != jsonNull {
		return fmt.Errorf("a row of a provider sets a top-level attribute to null, with no type nor condition")
	}
	r.value = cty.NullVal(cty.DynamicPseudoType)
	return nil
}

// parseRequired checks a required row, which only a field of an object an
// attribute's type holds is.
func (r *Row) parseRequired(major int) error {
	_, attr, err := AttributeAt(r.Type, major, r.steps)
	switch {
	case err != nil:
		return err
	case attr != nil || len(r.steps) < 2:
		return fmt.Errorf("required, which only a field of an object an attribute's type holds is: an attribute's own flags say it")
	case len(r.When)+len(r.WhenSet) > 0:
		return fmt.Errorf("a required row has no condition")
	}
	return nil
}

// parseWhen reads the conditions of r, on the siblings of its attribute.
func (r *Row) parseWhen(major int) error {
	parent := r.steps[:len(r.steps)-1]
	r.when = nil
	for name, raw := range r.When {
		ct, cattr, err := AttributeAt(r.Type, major, append(slices.Clone(parent), strings.Split(name, ".")...))
		if err != nil {
			return fmt.Errorf("when: %w", err)
		}
		c := condition{name: name, computed: cattr != nil && cattr.Computed}
		if c.value, err = ctyjson.Unmarshal(raw, ct); err != nil {
			return fmt.Errorf("when %s: %w", name, err)
		}
		r.when = append(r.when, c)
	}
	for _, name := range r.WhenSet {
		if _, ok := r.When[name]; ok {
			return fmt.Errorf("when_set %s: also in when", name)
		}
		_, cattr, err := AttributeAt(r.Type, major, append(slices.Clone(parent), strings.Split(name, ".")...))
		if err != nil {
			return fmt.Errorf("when_set: %w", err)
		}
		r.when = append(r.when, condition{name: name, computed: cattr != nil && cattr.Computed, set: true})
	}
	slices.SortFunc(r.when, func(a, b condition) int { return strings.Compare(a.name, b.name) })
	return nil
}

// parseValue reads the value of r, an attribute's or a block's: unknown, of
// its type, when r is Unknown, but Applied when it gives one.
func (r *Row) parseValue(major int) error {
	r.applied = len(r.Applied) > 0
	if nb := nestedBlock(r.Type, major, r.steps); nb != nil {
		if !r.Unknown {
			return fmt.Errorf("a block, whose row is unknown, with no value")
		}
		r.block, r.value = true, cty.DynamicVal
		if r.applied {
			v, err := appliedBlock(r.Applied, nb)
			if err != nil {
				return fmt.Errorf("applied: %w", err)
			}
			r.value = v
		}
		return nil
	}
	typ, attr, err := AttributeAt(r.Type, major, r.steps)
	switch {
	case err != nil:
		return err
	case attr != nil && (attr.Required || !attr.Optional):
		return fmt.Errorf("not an attribute a configuration may omit")
	case r.applied:
		return r.parseApplied(typ)
	case r.Unknown:
		r.value = cty.UnknownVal(typ)
	default:
		if r.value, err = ctyjson.Unmarshal(r.Value, typ); err != nil {
			return fmt.Errorf("value: %w", err)
		}
		r.planned = r.value
	}
	return nil
}

// nestingSet is the nesting of a set of blocks.
const nestingSet = "set"

// parseApplied reads the Applied of a row of an attribute of type typ and,
// for a row of a value, the Value the provider plans and does not send: a
// value other than Applied, not null.
func (r *Row) parseApplied(typ cty.Type) error {
	var err error
	if r.value, err = ctyjson.Unmarshal(r.Applied, typ); err != nil {
		return fmt.Errorf("applied: %w", err)
	}
	if r.Unknown {
		return nil
	}
	if r.planned, err = ctyjson.Unmarshal(r.Value, typ); err != nil {
		return fmt.Errorf("value: %w", err)
	}
	if r.planned.Equals(r.value).True() {
		return fmt.Errorf("applied: a value other than the row's value")
	}
	return nil
}

// appliedBlock reads raw, the Applied of a row of the blocks nb: [] for no
// block, or a list of one block, whose fields raw does not give are unknown.
func appliedBlock(raw json.RawMessage, nb *schema.NestedBlock) (cty.Value, error) {
	if nb.Nesting != "list" && nb.Nesting != nestingSet {
		return cty.NilVal, fmt.Errorf("a block of nesting %s: only a list or a set of blocks has one", nb.Nesting)
	}
	var elems []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || elems == nil || len(elems) > 1 {
		return cty.NilVal, fmt.Errorf("[] for no block, or a list of one block")
	}
	ety := nb.Block.ImpliedType()
	if len(elems) == 0 {
		if nb.Nesting == nestingSet {
			return cty.SetValEmpty(ety), nil
		}
		return cty.ListValEmpty(ety), nil
	}
	fields := ety.AttributeTypes()
	attrs := make(map[string]cty.Value, len(fields))
	for name, ft := range fields {
		attrs[name] = cty.UnknownVal(ft)
	}
	for name, fraw := range elems[0] {
		ft, ok := fields[name]
		if !ok {
			return cty.NilVal, fmt.Errorf("no field %s", name)
		}
		v, err := ctyjson.Unmarshal(fraw, ft)
		if err != nil {
			return cty.NilVal, fmt.Errorf("%s: %w", name, err)
		}
		attrs[name] = v
	}
	if nb.Nesting == nestingSet {
		return cty.SetVal([]cty.Value{cty.ObjectVal(attrs)}), nil
	}
	return cty.ListVal([]cty.Value{cty.ObjectVal(attrs)}), nil
}

// convertTo is v converted to omitted's type, or cty.NilVal when it does not
// convert.
func convertTo(v, omitted cty.Value) cty.Value {
	if omitted.Type() == cty.DynamicPseudoType || v.Type().Equals(omitted.Type()) {
		return v
	}
	nv, err := convert.Convert(v, omitted.Type())
	if err != nil {
		return cty.NilVal
	}
	return nv
}

// Covers reports whether r is a row of typ: r.Type is typ, or r is a row of
// the provider of typ and, in the schema of one of the majors of r, typ has
// the top-level attribute r.Path, Optional and not Computed (coversAt).
func (r *Row) Covers(typ string) bool {
	return slices.ContainsFunc(r.Majors, func(m int) bool { return r.coversAt(typ, m) })
}

// coversAt is Covers in the schema of typ at major (schema.LookupType): a
// type an older major has only, or an attribute a major renames, has the
// rows of its provider at the majors that have it.
func (r *Row) coversAt(typ string, major int) bool {
	if r.Provider == "" {
		return r.Type == typ
	}
	if schema.ProviderAddress(typ) != "registry.terraform.io/"+r.Provider {
		return false
	}
	_, attr, err := AttributeAt(typ, major, r.steps)
	return err == nil && attr != nil && attr.Optional && !attr.Computed && !attr.Required
}

// valueFor is the value r sets for an omitted attribute of typ at major: of
// a row of a provider, null of the attribute's type there, or in the first
// major of r that covers typ when major does not.
func (r *Row) valueFor(typ string, major int) cty.Value {
	if r.Provider == "" {
		return r.value
	}
	if !r.coversAt(typ, major) {
		if i := slices.IndexFunc(r.Majors, func(m int) bool { return r.coversAt(typ, m) }); i >= 0 {
			major = r.Majors[i]
		}
	}
	t, _, _ := AttributeAt(typ, major, r.steps)
	return cty.NullVal(t)
}

// nestedBlock returns the nested block at path in the schema of typ at major
// (schema.LookupType), nil when path names none.
func nestedBlock(typ string, major int, path []string) *schema.NestedBlock {
	res, ok := schema.LookupType(typ, major)
	if !ok {
		return nil
	}
	b := res.Block
	for i, name := range path {
		nb, ok := schema.NestedBlockOf(b, name)
		if !ok {
			return nil
		}
		if i == len(path)-1 {
			return nb
		}
		b = nb.Block
	}
	return nil
}

// AttributeAt returns the type of the attribute at path in the schema of typ
// at major (schema.LookupType), and its schema, which is nil for an attribute
// of an object an attribute's type holds, which has no flags of its own.
func AttributeAt(typ string, major int, path []string) (cty.Type, *schema.Attribute, error) {
	res, ok := schema.LookupType(typ, major)
	if !ok {
		return cty.NilType, nil, fmt.Errorf("no schema")
	}
	b := res.Block
	for i, name := range path {
		if nb := b.Blocks[name]; nb != nil && i < len(path)-1 {
			b = nb.Block
			continue
		}
		a := b.Attributes[name]
		switch {
		case a == nil:
			return cty.NilType, nil, fmt.Errorf("no attribute %s", strings.Join(path[:i+1], "."))
		case i == len(path)-1:
			t := a.ImpliedType()
			return t, a, nil
		case a.Nested != nil:
			b = &schema.Block{Attributes: a.Nested.Attributes}
			continue
		}
		t := a.ImpliedType()
		for _, field := range path[i+1:] {
			if t.IsCollectionType() {
				t = t.ElementType()
			}
			if !t.IsObjectType() || !t.HasAttribute(field) {
				return cty.NilType, nil, fmt.Errorf("no attribute %s in %s", field, name)
			}
			t = t.AttributeType(field)
		}
		return t, nil, nil
	}
	return cty.NilType, nil, fmt.Errorf("no attribute %s", strings.Join(path, "."))
}

// Apply returns v, the value at the attribute names at of an instance of typ
// decoded from configuration, before its Computed attributes are made
// unknown, with the rows of t for the attributes under at applied, for the
// given major version of its provider, 0 when unknown. An omitted attribute
// that a row of another major has, whose condition is unknown, or whose
// conditions hold for no row of its path, is unknown. An omitted block is
// null, or a list or set with no element. An attribute written as the Unsent
// of a row is read as omitted by that row.
func (t Table) Apply(typ string, major int, at []string, v cty.Value) cty.Value {
	for _, i := range t.covering(typ) {
		if set := t.setter(i, typ, major, at); set != nil {
			v = fill(v, t[i].steps[len(at):], t[i].omits, set)
		}
	}
	return v
}

// ApplyAttrs is Apply on an object of typ by its attributes, attrs, which it
// changes in place: a caller that rebuilds the object anyway rebuilds it once.
func (t Table) ApplyAttrs(typ string, major int, attrs map[string]cty.Value) {
	for _, i := range t.covering(typ) {
		set := t.setter(i, typ, major, nil)
		if set == nil {
			continue
		}
		steps := t[i].steps
		a, ok := attrs[steps[0]]
		switch {
		case !ok:
		case len(steps) > 1:
			attrs[steps[0]] = fill(a, steps[1:], t[i].omits, set)
		case t[i].omits(a):
			// Only the conditions of a row read the object that holds it.
			obj := cty.NilVal
			if len(t[i].when) > 0 {
				obj = cty.ObjectVal(attrs)
			}
			if nv := set(obj, a); nv != cty.NilVal {
				attrs[steps[0]] = nv
			}
		}
	}
}

// coverKey is a table, by its first row and its length, and a type.
type coverKey struct {
	first *Row
	n     int
	typ   string
}

// covering returns the indexes of the rows of t that cover typ (Row.Covers)
// and the decoder applies: all but the required ones. It keeps its answers in
// the rows' cache (Row.covers): a table is not changed once parsed, and a row
// of a provider covers a type by its schema, which is read for each instance
// otherwise.
func (t Table) covering(typ string) []int {
	if len(t) == 0 {
		return nil
	}
	covers := t[0].covers
	k := coverKey{first: &t[0], n: len(t), typ: typ}
	if covers != nil {
		if got, ok := covers.Load(k); ok {
			return got.([]int)
		}
	}
	var rows []int
	for i := range t {
		if !t[i].Required && t[i].Covers(typ) {
			rows = append(rows, i)
		}
	}
	if covers == nil {
		return rows
	}
	got, _ := covers.LoadOrStore(k, rows)
	return got.([]int)
}

// omittedUnknown leaves unknown a value the configuration omits, and keeps a
// written one: the Unsent of a row says nothing of another major.
func omittedUnknown(block bool, unknown func(cty.Value) cty.Value) func(_, original cty.Value) cty.Value {
	return func(_, original cty.Value) cty.Value {
		if !omitted(original, block) {
			return cty.NilVal
		}
		return unknown(original)
	}
}

// setter returns what row i, a row that covers typ, sets an omitted
// attribute or block under the attribute names at of an instance of typ to,
// for the object that holds it and the omitted value, or nil when the row is
// not under at.
func (t Table) setter(i int, typ string, major int, at []string) func(obj, omitted cty.Value) cty.Value {
	r := &t[i]
	if len(r.steps) <= len(at) || !slices.Equal(r.steps[:len(at)], at) {
		return nil
	}
	value := r.valueFor(typ, major)
	// unknown is the omitted value's type unknown: the schema of the
	// instance's major types it, which another major of r may not.
	unknown := func(omitted cty.Value) cty.Value {
		if r.block || omitted.Type() != cty.DynamicPseudoType {
			return cty.UnknownVal(omitted.Type())
		}
		return cty.UnknownVal(value.Type())
	}
	if !slices.Contains(r.Majors, major) || !r.coversAt(typ, major) {
		if t.Has(typ, r.Path, major) {
			return nil
		}
		return omittedUnknown(r.block, unknown)
	}
	return func(obj, omitted cty.Value) cty.Value {
		switch r.holdsAtDecode(obj) {
		case unknownCondition:
			return unknown(omitted)
		case notHolding:
			// Another row of the path decides it, or none proves it.
			if t.decides(typ, r.Path, major, obj) {
				return cty.NilVal
			}
			return unknown(omitted)
		}
		switch {
		case r.applied:
			if nv := convertTo(r.value, omitted); nv != cty.NilVal {
				return nv
			}
			return unknown(omitted)
		case r.block:
			return unknown(omitted)
		}
		if nv := convertTo(value, omitted); nv != cty.NilVal {
			return nv
		}
		return unknown(omitted)
	}
}

// Proven reports, for a row's path and value, whether the configuration omits
// it where holds, the row's conditions on an object that holds its attribute,
// gives true; holds' second result is false when a condition is unknown.
type Proven func(path []string, applied cty.Value, holds func(obj cty.Value) (bool, bool)) bool

// Planned returns v, the value a plan has of an instance of typ, with the
// major version major of its provider, with each attribute or block of a row
// of Applied, or of a row that gives Unsent, that the plan has unknown, or
// has the row's Value or Unsent of, set to the row's Applied, or its Value,
// where the row's conditions hold on the plan's object, when proven reports,
// for the row's path and value, that the configuration omits it where holds,
// the row's conditions on an object that holds its attribute, is true. A plan
// does not tell an omitted attribute from an unknown one, nor a dynamic
// block, which its configuration does not show, from none: proven reads the
// configuration. The plan's Unsent needs no proof: the provider sends it
// nothing, however the configuration writes it. A row with a link condition
// is left to Linked, which reads the plan's own target.
//
// Prior is cty.NilVal for an instance the plan creates or replaces, and
// for a data source. Of a resource the plan updates or leaves, prior is the
// value of its state, and only a row of the value null is read, where the
// plan has the attribute null: a value the plan has of it otherwise is the
// state's, read from the service, or one the provider's update sends, and an
// unknown one may keep the state's. The row's value is set where the row is
// Updated, since the provider's update sends it, or where prior has it
// already, since the update then sends it or leaves it; elsewhere the
// attribute is unknown, since an update that sends nothing for it leaves the
// state's.
func (t Table) Planned(typ string, major int, v cty.Value, proven Proven, prior cty.Value) cty.Value {
	fresh := prior == cty.NilVal
	if !fresh {
		prior, _ = prior.UnmarkDeep()
	}
	for _, i := range t.covering(typ) {
		r := &t[i]
		if !r.readsPlan(major, fresh) {
			continue
		}
		in := r.planOmits(fresh, proven(r.steps, r.value, r.HoldsOn))
		if in == nil {
			continue
		}
		name := r.steps[len(r.steps)-1]
		v = fillAt(v, r.steps, in, func(p cty.Path, obj, omitted cty.Value) cty.Value {
			// As the configuration's decoder reads it (setter): where the
			// conditions are unknown, or hold for no row of the path, the
			// plan's value is only what the provider planned.
			switch r.holds(obj) {
			case unknownCondition:
				return cty.UnknownVal(omitted.Type())
			case notHolding:
				if t.decides(typ, r.Path, major, obj) {
					return cty.NilVal
				}
				return cty.UnknownVal(omitted.Type())
			}
			if !fresh && !r.Updated {
				if a, err := p.GetAttr(name).Apply(prior); err != nil || !equal(r.value, a) {
					return cty.UnknownVal(omitted.Type())
				}
			}
			return convertTo(r.value, omitted)
		})
	}
	if !fresh {
		return v
	}
	return t.undecided(typ, major, v, proven)
}

// undecided returns v, a plan's value of an instance of typ, with each
// attribute that has the value of a row with a condition made unknown where
// the condition is unknown, or does not hold and no other row of its path
// decides it, and proven reports that the configuration has it unknown
// there, as its decoder reads it: the plan's value is only what the provider
// planned, not what the service applies.
func (t Table) undecided(typ string, major int, v cty.Value, proven Proven) cty.Value {
	for _, i := range t.covering(typ) {
		r := &t[i]
		if r.planned == cty.NilVal || len(r.when) == 0 || r.Linked != nil || !slices.Contains(r.Majors, major) ||
			!proven(r.steps, cty.DynamicVal, r.undecidedOn) {
			continue
		}
		v = fill(v, r.steps, r.inPlan, func(obj, omitted cty.Value) cty.Value {
			switch h := r.holds(obj); {
			case h == holding, h == notHolding && t.decides(typ, r.Path, major, obj):
				return cty.NilVal
			}
			return cty.UnknownVal(omitted.Type())
		})
	}
	return v
}

// readsPlan reports whether Planned reads r in a plan's instance with the
// major version major of its provider, fresh when Planned has no prior.
func (r *Row) readsPlan(major int, fresh bool) bool {
	return (r.applied || r.unsent != cty.NilVal) && r.Linked == nil && slices.Contains(r.Majors, major) &&
		(fresh || r.planned != cty.NilVal && r.planned.IsNull())
}

// planOmits returns what Planned reads as omitted in a plan's value of the
// attribute of r, fresh when Planned has no prior and proved when the configuration
// omits it (Proven): the plan's Unsent of an instance it creates, and, when
// proved, what the provider planned for an omitted one (inPlan), only null
// of an instance it updates. It is nil when nothing is.
func (r *Row) planOmits(fresh, proved bool) func(cty.Value) bool {
	unsent := fresh && r.unsent != cty.NilVal
	switch {
	case !proved && !unsent:
		return nil
	case !fresh:
		return func(a cty.Value) bool { return a.IsKnown() && a.IsNull() }
	}
	return func(a cty.Value) bool { return unsent && equal(r.unsent, a) || proved && r.inPlan(a) }
}

// inPlan reports whether a, the value a plan has of the attribute or block of
// r, is what the provider planned for an omitted one: unknown, or the Value
// of a row of a value, or the row's Unsent.
func (r *Row) inPlan(a cty.Value) bool {
	if !a.IsKnown() {
		return true
	}
	return equal(r.planned, a) || equal(r.unsent, a)
}

// omits reports whether a, the value a configuration has of the attribute or
// block of r, is one it omits (omitted), or the row's Unsent, which its
// provider sends nothing for.
func (r *Row) omits(a cty.Value) bool {
	return omitted(a, r.block) || equal(r.unsent, a)
}

// equal reports whether want, cty.NilVal for none, is a, a value of the
// attribute's type, wholly known.
func equal(want, a cty.Value) bool {
	if want == cty.NilVal || !a.IsWhollyKnown() {
		return false
	}
	a, _ = a.UnmarkDeep()
	p := convertTo(want, a)
	return p != cty.NilVal && p.Equals(a).True()
}

// omitted reports whether a, a known value, is what the configuration gives
// an attribute it omits, null, or a block, when block is set, no block of
// which it writes.
func omitted(a cty.Value, block bool) bool {
	switch {
	case !a.IsKnown():
		return false
	case a.IsNull():
		return true
	}
	return block && a.CanIterateElements() && a.LengthInt() == 0
}

// Nulls returns what tells the decoder that a row of t proves the provider
// plans null for an omitted attribute of an instance of typ, with the major
// version major of its provider: the attribute names at, in the object that
// holds it with the rows applied, which obj returns, called only for a row of
// at with a condition. Apply leaves such an attribute null, as it found it,
// and the decoder would make it unknown, as it makes an omitted attribute no
// row speaks for. It returns nil when t has no such row for typ and major, as
// most types have none.
func (t Table) Nulls(typ string, major int) func(at []string, obj func() cty.Value) bool {
	var rows []*Row
	for _, i := range t.covering(typ) {
		if r := &t[i]; r.value.IsKnown() && r.value.IsNull() && slices.Contains(r.Majors, major) {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return func(at []string, obj func() cty.Value) bool {
		return slices.ContainsFunc(rows, func(r *Row) bool {
			return slices.Equal(r.steps, at) && (len(r.when) == 0 || r.holds(obj()) == holding)
		})
	}
}

// Whether the conditions of a row hold for the object that holds its
// attribute.
const (
	holding = iota
	notHolding
	unknownCondition
)

// holdsAtDecode is holds for the decoder of a configuration: unknown where
// they hold for a row of a link condition, which the unit resolves once its
// edges are known (Linked).
func (r *Row) holdsAtDecode(obj cty.Value) int {
	h := r.holds(obj)
	if h == holding && r.Linked != nil {
		return unknownCondition
	}
	return h
}

// holds reports whether the conditions of r hold for obj (holdsAll), where a
// field of a block obj writes none of is null: an omitted block is none.
func (r *Row) holds(obj cty.Value) int { return holdsAll(r.when, obj, true) }

// HoldsOn reports whether the conditions of r hold for obj, the object of
// the siblings of its attribute, and false second when one is unknown.
func (r *Row) HoldsOn(obj cty.Value) (held, known bool) {
	h := r.holds(obj)
	return h == holding, h != unknownCondition
}

// undecidedOn is HoldsOn for where the conditions do not hold or are
// unknown, which it knows: the decoder has the attribute unknown at both.
func (r *Row) undecidedOn(obj cty.Value) (held, known bool) {
	return r.holds(obj) != holding, true
}

// holdsAll reports whether conds hold for obj: unknown when a sibling is
// unknown or holds an unknown value, or is Computed and omitted. A condition
// of the value null holds for an attribute that is null; one of WhenSet for
// an attribute that is neither null nor the zero value of its type. The name of a
// condition of a link is a path, through blocks of which obj writes one. When
// none is set, a name through a block obj writes none of is null, whatever
// the field's flags.
func holdsAll(conds []condition, obj cty.Value, none bool) int {
	for _, c := range conds {
		s, empty := attrAt(obj, strings.Split(c.name, "."))
		noBlock := none && empty
		if noBlock {
			s = cty.NullVal(cty.DynamicPseudoType)
		}
		switch {
		case !s.IsKnown() || !c.set && !s.IsWhollyKnown() || s.IsNull() && c.computed && !noBlock:
			return unknownCondition
		case c.set:
			if !isSet(s) {
				return notHolding
			}
		case c.value.IsNull() != s.IsNull():
			return notHolding
		case !s.IsNull() && s.Equals(c.value).False():
			return notHolding
		}
	}
	return holding
}

// isSet reports whether s, known, is set as the provider's GetOk reads it:
// neither null nor the zero value of its type.
func isSet(s cty.Value) bool {
	s, _ = s.Unmark()
	t := s.Type()
	switch {
	case s.IsNull():
		return false
	case t == cty.String:
		return s.AsString() != ""
	case t == cty.Number:
		return s.AsBigFloat().Sign() != 0
	case t == cty.Bool:
		return s.True()
	case t.IsCollectionType(), t.IsTupleType():
		return s.LengthInt() != 0
	}
	return true
}

// AttrAt is the attribute at path in obj, unmarked, through the one block of each
// block on its way: unknown when obj does not have it, or a block on the way
// is unknown, or not one block.
func AttrAt(obj cty.Value, path []string) cty.Value {
	v, _ := attrAt(obj, path)
	return v
}

// attrAt is AttrAt, and whether a collection on the way is known and empty:
// obj writes no block there.
func attrAt(obj cty.Value, path []string) (cty.Value, bool) {
	obj, _ = obj.UnmarkDeep()
	for i, name := range path {
		if i > 0 && obj.Type().IsCollectionType() {
			if !obj.IsKnown() || obj.IsNull() || obj.LengthInt() != 1 {
				return cty.DynamicVal, obj.IsKnown() && !obj.IsNull() && obj.LengthInt() == 0
			}
			obj = obj.AsValueSlice()[0]
		}
		if !obj.IsKnown() || obj.IsNull() || !obj.Type().IsObjectType() || !obj.Type().HasAttribute(name) {
			return cty.DynamicVal, false
		}
		obj = obj.GetAttr(name)
	}
	return obj, false
}

// BlockAt reports whether path names a nested block of typ at major.
func BlockAt(typ string, major int, path []string) bool {
	return nestedBlock(typ, major, path) != nil
}

// Linked returns v, the value of an instance of typ decoded from
// configuration, with the major version major of its provider, with each
// attribute or block a row of a link condition left unknown, that omitted
// proves the configuration omits, set to the row's Applied where the row's
// own conditions hold on the object that holds it and target, for the row's
// link path, returns the type and the value of the one instance the
// reference there certainly links to, which satisfies the link's conditions.
// It returns v when no row of typ and major has a link condition, as most
// types have none.
func (t Table) Linked(typ string, major int, v cty.Value, omitted Proven,
	target func(path string) (string, cty.Value, bool)) cty.Value {
	if !v.Type().IsObjectType() || !v.IsKnown() || v.IsNull() {
		return v
	}
	plain, marks := cty.NilVal, []cty.PathValueMarks(nil)
	for _, i := range t.covering(typ) {
		r := &t[i]
		if r.Linked == nil || !slices.Contains(r.Majors, major) || !omitted(r.steps, r.value, r.HoldsOn) ||
			!r.linkHolds(target) {
			continue
		}
		if plain == cty.NilVal {
			plain, marks = v.UnmarkDeepWithPaths()
		}
		plain = fill(plain, r.steps, func(a cty.Value) bool { return !a.IsKnown() }, func(obj, a cty.Value) cty.Value {
			if r.holds(obj) != holding {
				return cty.NilVal
			}
			return convertTo(r.value, a)
		})
	}
	if plain == cty.NilVal {
		return v
	}
	return plain.MarkWithPaths(marks)
}

// linkHolds reports whether the reference at the link path of r, a row of a
// link condition, certainly links to an instance that satisfies the link's
// conditions (Linked).
func (r *Row) linkHolds(target func(path string) (string, cty.Value, bool)) bool {
	ttyp, tv, ok := target(r.Linked.Path)
	if !ok {
		return false
	}
	conds, ok := r.Linked.when[ttyp]
	if !ok || !tv.Type().IsObjectType() || !tv.IsKnown() || tv.IsNull() {
		return false
	}
	tv, _ = tv.UnmarkDeep()
	return holdsAll(conds, tv, false) == holding
}

// decides reports whether a row of t for the major sets the attribute at
// path of typ in obj, or may: a row whose conditions hold or are unknown.
// When none does, no row proves the value the provider plans there.
func (t Table) decides(typ, path string, major int, obj cty.Value) bool {
	return slices.ContainsFunc(t.covering(typ), func(i int) bool {
		r := &t[i]
		return r.Path == path && slices.Contains(r.Majors, major) && r.holds(obj) != notHolding
	})
}

// Has reports whether a row of t for the major speaks for the attribute at
// path of typ: a row of its value, or of an unknown one, or a required row.
// It is what the facts gate asks.
func (t Table) Has(typ, path string, major int) bool {
	return slices.ContainsFunc(t, func(r Row) bool {
		return r.Path == path && slices.Contains(r.Majors, major) && r.coversAt(typ, major)
	})
}

// fill sets each attribute or block at path of v, or of each element of the
// collections on its way, that take accepts, to what set returns for the
// object holding it, and leaves it when that is cty.NilVal. An unknown value
// on the way is left. take is Row.omits for a configuration: an omitted
// attribute or block; and Row.inPlan for a plan: one the provider plans
// unknown, or a value it plans and does not send; any other known value of a
// plan, null or no block included, is what it planned, as a refreshed state
// keeps it on an update.
func fill(v cty.Value, path []string, take func(a cty.Value) bool, set func(obj, omitted cty.Value) cty.Value) cty.Value {
	return fillAt(v, path, take, func(_ cty.Path, obj, omitted cty.Value) cty.Value { return set(obj, omitted) })
}

// fillAt is fill with set given the path of obj in v.
func fillAt(v cty.Value, path []string, take func(a cty.Value) bool, set func(p cty.Path, obj, omitted cty.Value) cty.Value) cty.Value {
	parent, name := path[:len(path)-1], path[len(path)-1]
	out, _ := cty.TransformWithTransformer(v, filler(func(p cty.Path, obj cty.Value) (cty.Value, error) {
		t := obj.Type()
		if !obj.IsKnown() || obj.IsNull() || !t.IsObjectType() || !t.HasAttribute(name) || !attrNamesAre(p, parent) {
			return obj, nil
		}
		a := obj.GetAttr(name)
		if !take(a) {
			return obj, nil
		}
		nv := set(p, obj, a)
		if nv == cty.NilVal {
			return obj, nil
		}
		attrs := obj.AsValueMap()
		attrs[name] = nv.WithMarks(a.Marks())
		return cty.ObjectVal(attrs), nil
	}))
	return out
}

// filler is a cty.Transformer that changes each value on its way out.
type filler func(cty.Path, cty.Value) (cty.Value, error)

func (filler) Enter(_ cty.Path, v cty.Value) (cty.Value, error) { return v, nil }

func (f filler) Exit(p cty.Path, v cty.Value) (cty.Value, error) { return f(p, v) }

// attrNamesAre reports whether the attribute steps of p, its index steps left
// out, are names.
func attrNamesAre(p cty.Path, names []string) bool {
	i := 0
	for _, s := range p {
		a, ok := s.(cty.GetAttrStep)
		if !ok {
			continue
		}
		if i == len(names) || a.Name != names[i] {
			return false
		}
		i++
	}
	return i == len(names)
}
