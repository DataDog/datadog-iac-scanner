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
package facts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"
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
	Reason   string                     `json:"reason,omitempty"`

	steps []string
	value cty.Value
	when  []condition
	// block is set for a row of a nested block.
	block bool
}

// jsonNull is the JSON of the null value a row may give.
const jsonNull = "null"

type condition struct {
	name  string
	value cty.Value
	// computed is set when the sibling is Computed: omitted, it is unknown.
	computed bool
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
// sibling of the type it gives.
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
	for i := range t {
		if err := t[i].parse(); err != nil {
			return nil, fmt.Errorf("%s: %s %s: %w", Key, t[i].Type+t[i].Provider, t[i].Path, err)
		}
	}
	return t, nil
}

func (r *Row) parse() error {
	r.steps = strings.Split(r.Path, ".")
	if err := r.parseKind(); err != nil {
		return err
	}
	switch {
	case r.Provider != "":
		return r.parseProvider()
	case schema.ProviderAddress(r.Type) == schema.BuiltinSource:
		return fmt.Errorf("a type Terraform plans itself, whose omitted attributes are null")
	case r.Required:
		return r.parseRequired()
	}
	if err := r.parseValue(); err != nil {
		return err
	}
	return r.parseWhen()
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
	if len(r.steps) != 1 || r.Unknown || r.Required || len(r.When) > 0 || string(r.Value) != jsonNull {
		return fmt.Errorf("a row of a provider sets a top-level attribute to null, with no type nor condition")
	}
	r.value = cty.NullVal(cty.DynamicPseudoType)
	return nil
}

// parseRequired checks a required row, which only a field of an object an
// attribute's type holds is.
func (r *Row) parseRequired() error {
	_, attr, err := Attribute(r.Type, r.steps)
	switch {
	case err != nil:
		return err
	case attr != nil || len(r.steps) < 2:
		return fmt.Errorf("required, which only a field of an object an attribute's type holds is: an attribute's own flags say it")
	case len(r.When) > 0:
		return fmt.Errorf("a required row has no condition")
	}
	return nil
}

// parseWhen reads the conditions of r, on the siblings of its attribute.
func (r *Row) parseWhen() error {
	parent := r.steps[:len(r.steps)-1]
	for name, raw := range r.When {
		ct, cattr, err := Attribute(r.Type, append(slices.Clone(parent), name))
		if err != nil {
			return fmt.Errorf("when: %w", err)
		}
		c := condition{name: name, computed: cattr != nil && cattr.Computed}
		if c.value, err = ctyjson.Unmarshal(raw, ct); err != nil {
			return fmt.Errorf("when %s: %w", name, err)
		}
		r.when = append(r.when, c)
	}
	slices.SortFunc(r.when, func(a, b condition) int { return strings.Compare(a.name, b.name) })
	return nil
}

// parseValue reads the value of r, an attribute's or a block's: unknown, of
// its type, when r is Unknown.
func (r *Row) parseValue() error {
	if nb := nestedBlock(r.Type, r.steps); nb != nil {
		if !r.Unknown {
			return fmt.Errorf("a block, whose row is unknown, with no value")
		}
		r.block, r.value = true, cty.DynamicVal
		return nil
	}
	typ, attr, err := Attribute(r.Type, r.steps)
	switch {
	case err != nil:
		return err
	case attr != nil && (attr.Required || !attr.Optional):
		return fmt.Errorf("not an attribute a configuration may omit")
	case r.Unknown:
		r.value = cty.UnknownVal(typ)
	default:
		if r.value, err = ctyjson.Unmarshal(r.Value, typ); err != nil {
			return fmt.Errorf("value: %w", err)
		}
	}
	return nil
}

// Covers reports whether r is a row of typ: r.Type is typ, or r is a row of
// the provider of typ and typ has the top-level attribute r.Path, Optional and
// not Computed.
func (r *Row) Covers(typ string) bool {
	if r.Provider == "" {
		return r.Type == typ
	}
	if schema.ProviderAddress(typ) != "registry.terraform.io/"+r.Provider {
		return false
	}
	_, attr, err := Attribute(typ, r.steps)
	return err == nil && attr != nil && attr.Optional && !attr.Computed && !attr.Required
}

// valueFor is the value r sets for an omitted attribute of typ.
func (r *Row) valueFor(typ string) cty.Value {
	if r.Provider == "" {
		return r.value
	}
	t, _, _ := Attribute(typ, r.steps)
	return cty.NullVal(t)
}

// nestedBlock returns the nested block at path in the schema of typ, nil when
// path names none.
func nestedBlock(typ string, path []string) *schema.NestedBlock {
	res, ok := schema.LookupType(typ, 0)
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

// Attribute returns the type of the attribute at path in the schema of typ,
// and its schema, which is nil for an attribute of an object an attribute's
// type holds, which has no flags of its own.
func Attribute(typ string, path []string) (cty.Type, *schema.Attribute, error) {
	res, ok := schema.LookupType(typ, 0)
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
// null, or a list or set with no element.
func (t Table) Apply(typ string, major int, at []string, v cty.Value) cty.Value {
	for _, i := range t.covering(typ) {
		if set := t.setter(i, typ, major, at); set != nil {
			v = fill(v, t[i].steps[len(at):], t[i].block, set)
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
			attrs[steps[0]] = fill(a, steps[1:], t[i].block, set)
		case omitted(a, t[i].block):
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

// covers holds covering's answers: a table is not changed once parsed, and
// a row of a provider covers a type by its schema, which is read for each
// instance otherwise.
var covers sync.Map // coverKey -> []int

// covering returns the indexes of the rows of t that cover typ (Row.Covers)
// and the decoder applies: all but the required ones.
func (t Table) covering(typ string) []int {
	if len(t) == 0 {
		return nil
	}
	k := coverKey{first: &t[0], n: len(t), typ: typ}
	if got, ok := covers.Load(k); ok {
		return got.([]int)
	}
	var rows []int
	for i := range t {
		if !t[i].Required && t[i].Covers(typ) {
			rows = append(rows, i)
		}
	}
	got, _ := covers.LoadOrStore(k, rows)
	return got.([]int)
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
	value := r.valueFor(typ)
	// unknown is the attribute's type unknown, or the block's.
	unknown := func(omitted cty.Value) cty.Value {
		if r.block {
			return cty.UnknownVal(omitted.Type())
		}
		return cty.UnknownVal(value.Type())
	}
	if !slices.Contains(r.Majors, major) {
		if t.Has(typ, r.Path, major) {
			return nil
		}
		return func(_, omitted cty.Value) cty.Value { return unknown(omitted) }
	}
	return func(obj, omitted cty.Value) cty.Value {
		switch r.holds(obj) {
		case unknownCondition:
			return unknown(omitted)
		case notHolding:
			// Another row of the path decides it, or none proves it.
			if t.decides(typ, r.Path, major, obj) {
				return cty.NilVal
			}
			return unknown(omitted)
		}
		if r.block {
			return unknown(omitted)
		}
		return value
	}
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

// holds reports whether the conditions of r hold for obj: unknown when a
// sibling is unknown or holds an unknown value, or is Computed and omitted.
func (r *Row) holds(obj cty.Value) int {
	for _, c := range r.when {
		s := cty.DynamicVal
		if obj.Type().HasAttribute(c.name) {
			s = obj.GetAttr(c.name)
		}
		switch {
		case !s.IsWhollyKnown() || s.IsNull() && c.computed:
			return unknownCondition
		case s.IsNull() || s.Equals(c.value).False():
			return notHolding
		}
	}
	return holding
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
	return slices.ContainsFunc(t, func(r Row) bool { return r.Path == path && slices.Contains(r.Majors, major) && r.Covers(typ) })
}

// fill sets each omitted attribute at path of v, or block when block is set,
// or of each element of the collections on its way, to what set returns for
// the object holding it, and leaves it when that is cty.NilVal. An unknown
// value on the way is left.
func fill(v cty.Value, path []string, block bool, set func(obj, omitted cty.Value) cty.Value) cty.Value {
	parent, name := path[:len(path)-1], path[len(path)-1]
	out, _ := cty.TransformWithTransformer(v, filler(func(p cty.Path, obj cty.Value) (cty.Value, error) {
		t := obj.Type()
		if !obj.IsKnown() || obj.IsNull() || !t.IsObjectType() || !t.HasAttribute(name) || !attrNamesAre(p, parent) {
			return obj, nil
		}
		a := obj.GetAttr(name)
		if !omitted(a, block) {
			return obj, nil
		}
		nv := set(obj, a)
		if nv == cty.NilVal {
			return obj, nil
		}
		attrs := obj.AsValueMap()
		attrs[name] = nv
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
