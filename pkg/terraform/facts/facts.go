/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package facts holds the provider facts the configuration decoder applies:
// the value a provider plans for an attribute a configuration omits, which a
// plan shows and a configuration does not. Each row of facts.json is proven
// by a plan Terraform wrote from a configuration that omits it (O3, in the
// config package's tests), for each major version of the provider it names.
//
// An attribute that is Optional and Computed needs no row to be sound:
// omitted, it is unknown, as the schema says, unless a row proves its value,
// null included: a provider may plan null for one it computes only in some
// cases (Nulls). The facts gate of package schemapath still asks a rule that
// reads one for a row or a listed exception, since a provider may plan a
// known value for it.
package facts

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
)

//go:embed facts.json
var factsJSON []byte

// Digest returns the SHA-256 of the embedded facts.
func Digest() [sha256.Size]byte { return sha256.Sum256(factsJSON) }

// Row is one fact: the attribute at Path of each instance of Type, or of each
// element of the blocks and objects on its way, that is omitted has Value,
// with a major version of its provider in Majors, when each sibling
// attribute named in When has the value it gives there. Path names
// attributes, separated by dots.
//
// A row whose Path names a nested block says that the block, when no block of
// it is written, is Unknown: the provider computes it then, as a provider of
// the plugin SDK may for a block it declares Optional and Computed, which the
// schema of a block cannot say. Such a row has Unknown set and no Value.
//
// A row of a Provider, with no Type, is the row of each type of the provider
// whose top-level attribute Path is Optional and not Computed: its tags, or
// its labels, which no provider plans when a configuration omits them. Its
// Value is null.
//
// facts.json writes the rows that differ by their type alone as one, of the
// list Types, which Parse makes a row of each type, in its place.
type Row struct {
	Type     string                     `json:"type,omitempty"`
	Types    []string                   `json:"types,omitempty"`
	Provider string                     `json:"provider,omitempty"`
	Path     string                     `json:"path"`
	Value    json.RawMessage            `json:"value"`
	Unknown  bool                       `json:"unknown,omitempty"`
	Majors   []int                      `json:"majors"`
	When     map[string]json.RawMessage `json:"when,omitempty"`

	steps []string
	value cty.Value
	when  []condition
	// computed is set when the attribute is Computed: omitted, the decoder
	// makes it unknown unless a row proves its value.
	computed bool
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

var (
	defaultOnce  sync.Once
	defaultTable Table
)

// Default is the table of facts.json. Its tests parse it, so a row that does
// not parse is a broken build, not a runtime condition.
func Default() Table {
	defaultOnce.Do(func() {
		t, err := Parse(factsJSON)
		if err != nil {
			panic("facts: facts.json: " + err.Error())
		}
		defaultTable = t
	})
	return defaultTable
}

// Parse reads a table and checks each row against the embedded schema: its
// type has a schema, its path is an attribute a configuration may omit, not
// Required nor only Computed, and its value has the attribute's type, or its
// path is a nested block and it is Unknown, and its conditions name siblings
// of their types.
func Parse(data []byte) (Table, error) {
	var rows Table
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	t := make(Table, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		if len(r.Types) == 0 {
			t = append(t, *r)
			continue
		}
		if r.Type != "" {
			return nil, fmt.Errorf("%s %s: a row with a type and types", r.Type, r.Path)
		}
		for _, typ := range r.Types {
			one := *r
			one.Type, one.Types = typ, nil
			t = append(t, one)
		}
	}
	for i := range t {
		if err := t[i].parse(); err != nil {
			return nil, fmt.Errorf("%s %s: %w", t[i].Type, t[i].Path, err)
		}
	}
	return t, nil
}

func (r *Row) parse() error {
	if len(r.Majors) == 0 {
		return fmt.Errorf("no major version")
	}
	r.steps = strings.Split(r.Path, ".")
	if r.Provider != "" {
		if r.Type != "" || len(r.steps) != 1 || r.Unknown || len(r.When) > 0 || string(r.Value) != jsonNull {
			return fmt.Errorf("a row of a provider sets a top-level attribute to null, with no type nor condition")
		}
		r.value = cty.NullVal(cty.DynamicPseudoType)
		return nil
	}
	if err := r.parseValue(); err != nil {
		return err
	}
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

// parseValue reads the value of r, an attribute's or a block's.
func (r *Row) parseValue() error {
	if nb := nestedBlock(r.Type, r.steps); nb != nil {
		if !r.Unknown || len(r.Value) > 0 && string(r.Value) != jsonNull {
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
		return fmt.Errorf("unknown, which only a row of a block is: an attribute the provider computes is Computed")
	}
	if r.value, err = ctyjson.Unmarshal(r.Value, typ); err != nil {
		return fmt.Errorf("value: %w", err)
	}
	r.computed = attr != nil && attr.Computed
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
	res, ok := schema.LookupType(typ)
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
	res, ok := schema.LookupType(typ)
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
// null, or a list or set with no element. fired, when not nil, receives the
// index of each row that set a value.
func (t Table) Apply(typ string, major int, at []string, v cty.Value, fired func(row int)) cty.Value {
	for i := range t {
		if set := t.setter(i, typ, major, at, fired); set != nil {
			v, _ = fill(v, t[i].steps[len(at):], t[i].block, set)
		}
	}
	return v
}

// ApplyAttrs is Apply on an object of typ by its attributes, attrs, which it
// changes in place: a caller that rebuilds the object anyway rebuilds it once.
func (t Table) ApplyAttrs(typ string, major int, attrs map[string]cty.Value, fired func(row int)) {
	for i := range t {
		set := t.setter(i, typ, major, nil, fired)
		if set == nil {
			continue
		}
		steps := t[i].steps
		a, ok := attrs[steps[0]]
		switch {
		case !ok:
		case len(steps) > 1:
			attrs[steps[0]], _ = fill(a, steps[1:], t[i].block, set)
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

// setter returns what row i sets an omitted attribute or block under the
// attribute names at of an instance of typ to, for the object that holds it
// and the omitted value, or nil when the row is not for typ under at.
func (t Table) setter(i int, typ string, major int, at []string, fired func(row int)) func(obj, omitted cty.Value) cty.Value {
	r := &t[i]
	if len(r.steps) <= len(at) || !slices.Equal(r.steps[:len(at)], at) || !r.Covers(typ) {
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
		if t.has(typ, r.Path, major) {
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
		if fired != nil {
			fired(i)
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
// plans null for an omitted Computed attribute of an instance of typ, with
// the major version major of its provider: the attribute names at, in obj,
// the object that holds it, with the rows applied. Apply leaves such an
// attribute null, as it found it, and the decoder would make it unknown, as
// it makes an omitted Computed attribute. It is nil when t has no such row
// for typ and major, as most types have none.
func (t Table) Nulls(typ string, major int) func(at []string, obj cty.Value) bool {
	var rows []*Row
	for i := range t {
		if r := &t[i]; r.Type == typ && r.computed && r.value.IsNull() && slices.Contains(r.Majors, major) {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return func(at []string, obj cty.Value) bool {
		return slices.ContainsFunc(rows, func(r *Row) bool { return slices.Equal(r.steps, at) && r.holds(obj) == holding })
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
// sibling is unknown, or Computed and omitted.
func (r *Row) holds(obj cty.Value) int {
	for _, c := range r.when {
		s := cty.DynamicVal
		if obj.Type().HasAttribute(c.name) {
			s = obj.GetAttr(c.name)
		}
		switch {
		case !s.IsKnown() || s.IsNull() && c.computed:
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
	return slices.ContainsFunc(t, func(r Row) bool {
		return r.Path == path && slices.Contains(r.Majors, major) && r.Covers(typ) && r.holds(obj) != notHolding
	})
}

// has reports whether a row of t for the major sets the attribute at path of
// typ.
func (t Table) has(typ, path string, major int) bool {
	return slices.ContainsFunc(t, func(r Row) bool { return r.Path == path && slices.Contains(r.Majors, major) && r.Covers(typ) })
}

// fill sets each omitted attribute at path of v, or block when block is set,
// or of each element of the collections on its way, to what set returns for
// the object holding it, and leaves it when that is cty.NilVal. An unknown value on the way is left. It
// reports whether it changed v, which it does not rebuild otherwise.
func fill(v cty.Value, path []string, block bool, set func(obj, omitted cty.Value) cty.Value) (cty.Value, bool) {
	t := v.Type()
	switch {
	case !v.IsKnown() || v.IsNull():
		return v, false
	case t.IsCollectionType() || t.IsTupleType():
		return fillElements(v, path, block, set)
	case !t.IsObjectType() || !t.HasAttribute(path[0]):
		return v, false
	}
	a, changed := v.GetAttr(path[0]), false
	switch {
	case len(path) > 1:
		a, changed = fill(a, path[1:], block, set)
	case omitted(a, block):
		if nv := set(v, a); nv != cty.NilVal {
			a, changed = nv, true
		}
	}
	if !changed {
		return v, false
	}
	attrs := v.AsValueMap()
	attrs[path[0]] = a
	return cty.ObjectVal(attrs), true
}

// fillElements applies fill to each element of v, a known list, set, map or
// tuple, and rebuilds it when an element changed.
func fillElements(v cty.Value, path []string, block bool, set func(obj, omitted cty.Value) cty.Value) (cty.Value, bool) {
	if v.LengthInt() == 0 {
		return v, false
	}
	t := v.Type()
	byKey := map[string]cty.Value{}
	var elems []cty.Value
	changed := false
	for it := v.ElementIterator(); it.Next(); {
		k, e := it.Element()
		e, c := fill(e, path, block, set)
		changed = changed || c
		elems = append(elems, e)
		if t.IsMapType() {
			byKey[k.AsString()] = e
		}
	}
	switch {
	case !changed:
		return v, false
	case t.IsListType():
		return cty.ListVal(elems), true
	case t.IsSetType():
		return cty.SetVal(elems), true
	case t.IsMapType():
		return cty.MapVal(byKey), true
	}
	return cty.TupleVal(elems), true
}
