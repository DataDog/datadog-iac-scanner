/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package unit is the intermediate representation of one Terraform unit: the
// instances a plan or configuration declares, with their values in Terraform's
// own types. The decoders in its subpackages fill it, plan from a plan and
// config from a root module; nothing reads source files through it.
package unit

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
)

// Unit is the content of one root module.
type Unit struct {
	Instances []*Instance
	// Gaps says what the unit could not read.
	Gaps Gaps
}

// Gaps records what a unit could not read. Types["*"] means any type may be
// incomplete; Types[T] means only instances of type T may be. A data source of
// type T is keyed "data.T", the name schema.LookupType reads it by, so it is
// not confused with a managed resource of type T.
//
// Settled holds the types whose instances the unit has read wholly although
// Types["*"] is set: the gap may miss instances of them, not values of those
// it has, as a module call that could not be fetched may declare more
// instances and module calls, but does not change what the unit's blocks
// write.
type Gaps struct {
	Types   map[string]bool
	Settled map[string]bool
}

// ValuesIncomplete reports whether the values of the instances of typ may be
// incomplete: typ is a gap, or "*" is and typ is not settled. The payload
// records the gaps of a unit as the entry of each type that has one, a
// settled type's false under "*", which IncompleteValues reads alike.
func (g Gaps) ValuesIncomplete(typ string) bool {
	return IncompleteValues(func() (incomplete, ok bool) {
		switch {
		case g.Types[typ]:
			return true, true
		case g.Types["*"] && g.Settled[typ]:
			return false, true
		}
		return false, false
	}, func() bool { return g.Types["*"] })
}

// IncompleteValues reports whether the values of the instances of a type may
// be incomplete, by a record of gaps: own gives the entry of the type, ok
// being false when it has none, and star the entry of "*", which decides for
// a type with no entry of its own.
func IncompleteValues(own func() (incomplete, ok bool), star func() bool) bool {
	if incomplete, ok := own(); ok {
		return incomplete
	}
	return star()
}

// DeclarationTypes are the pseudo types of the declarations of a module.
var DeclarationTypes = []string{"terraform.module", "terraform.output", "terraform.variable"}

// Instance is one resource instance, data source or root output.
type Instance struct {
	Addr Addr
	// Provider is the provider's source address, for example
	// "registry.terraform.io/hashicorp/aws".
	Provider string
	// Major is the major of the provider whose schema Value has the type of
	// (schema.LookupType): the one the unit selects for it (facts.Select),
	// 0 for the version the scanner pins, as in a plan, which does not say.
	Major int
	// ProviderConfig is the configuration of the provider block the
	// instance is planned with, an object of its arguments and blocks, or
	// unknown when the unit cannot tell which block that is. A plan has its
	// values planned with it, so a plan's instances have cty.NilVal.
	ProviderConfig cty.Value
	// PlanProvider is, in a plan, the key of the provider configuration the
	// instance is planned with in the plan's configuration
	// (provider_config_key), "" when the plan does not say.
	PlanProvider string
	// PlanRegion is, in a plan, the region that configuration sets: a known
	// string, null when it sets none, and unknown when it is no constant.
	PlanRegion cty.Value
	// Value has the schema's type. Unknown values are cty unknowns, and
	// write-only attributes are unknown.
	Value cty.Value
	// Sensitive lists the paths of Value that Terraform marks sensitive. The
	// empty path marks the whole value.
	Sensitive []cty.Path
	// Encoded holds, for an attribute of Value that is an unknown string
	// written as jsonencode of a value, that value, partly unknown: the JSON
	// document the attribute will hold encodes it, or written as a template
	// of a JSON object that interpolates unknown values, the document, with
	// each string an interpolation is in unknown. A data source whose
	// provider renders a JSON document from its configuration alone, such as
	// the json of an aws_iam_policy_document, has the value of that document
	// for the attribute that holds it. A plan shows no expression, so a
	// plan's instances have none.
	Encoded map[string]cty.Value
	// Partial lists the attributes of Value that are unknown strings with a
	// known start or end, as a template whose literal text is around an
	// unknown value writes them. A plan shows no such string.
	Partial []Partial
	// Provisioners are the provisioner blocks of a managed resource, in
	// order. A plan's values have none, so a plan's come from its
	// configuration.
	Provisioners []Provisioner
	// Origin is where Value is written in the source of the unit.
	Origin Origin
	// Edges are the references from the values of the instance to other
	// instances. Open lists the attribute paths whose values may refer to
	// instances no edge names: a value read from an unknown variable, for
	// example, may hold the id of any of them.
	Edges []Edge
	Open  [][]string
	// Referring lists the paths a plan's configuration writes an expression
	// with references at; a configuration's instances have none.
	Referring [][]string
	// Literals are the known strings of the instance that identify another
	// instance (IdentitiesOf): each may name any instance that has it, so
	// each is a candidate link to all of them (AddLiterals).
	Literals []Literal
}

// Literal is a known string of an instance, at Path, that identifies other
// instances. Referring is true when an expression with references writes
// Path, as a plan's evaluated reference does: an edge via the instance
// (Edge.Via) has the literal's candidates then, and not those of a literal it
// configures.
type Literal struct {
	Path      []string
	Value     string
	Referring bool
}

// Partial is an unknown string attribute that starts with Prefix and ends
// with Suffix, either of which may be empty.
type Partial struct {
	Name, Prefix, Suffix string
}

// Provisioner is a provisioner block: its type, the label of the block, and
// an object of its arguments, each unknown when it reads a value the unit
// does not know, as self, or is sensitive. Its nested blocks are left out.
type Provisioner struct {
	Type  string
	Value cty.Value
}

// Edge is a reference from the value at Path of an instance to To. Path names
// attributes and nested blocks only, with no index: an edge from an element
// of a list is an edge from the list.
type Edge struct {
	Path []string
	To   Addr
	// ToAttr is the attribute of To the value reads, "" for the whole instance.
	ToAttr string
	// Certain is true when the value equals ToAttr of To, an attribute that
	// identifies To, in every plan of the unit in which the instance exists.
	// Otherwise To is a candidate: the value may equal ToAttr of To, or
	// derive from it. An edge to an instance that may not exist (Addr.Maybe)
	// is a candidate whatever Certain says.
	Certain bool
	// Via is true when the value is unknown and derives from what To holds
	// under Through, all of To when Through is empty: its candidates are To
	// and, transitively, the candidates of the edges and literals of To there,
	// but for depends_on. They are resolved when read, so that the edges of a
	// chain of instances grow with its length, not with its square.
	Via     bool
	Through []string
}

// Origin is where the value of an instance is written. For a plan, Pointer is
// the JSON pointer (RFC 6901) of the value in the plan: the values of its
// planned_values or prior_state entry, the after of its change, or the value
// of an output. For a configuration, Range is the range of the block that
// declares the instance, in its file, and Ranges and Representatives say
// where its values are written.
type Origin struct {
	Pointer string
	// Block is, in a plan, the JSON pointer of the block that declares the
	// instance in the plan's configuration, where its provisioners are, and
	// "" when the plan has none.
	Block string
	Range hcl.Range
	// Ranges maps a path of the instance's payload, spelled by PathKey, to
	// the range that writes the value at it: an attribute, an item of an
	// object or an element of a tuple written in it, or a nested block, one a
	// dynamic block generates included, whose range is the dynamic block's.
	// A path the configuration does not write, such as a Computed attribute,
	// is not in it.
	Ranges map[string]Written
	// Representatives are the lists and sets that a dynamic block with an
	// unknown for_each writes.
	Representatives []Representative
	// Documents maps a path of the payload, spelled by PathKey, of an
	// attribute whose value is a JSON document to where the configuration
	// writes the values in it: as jsonencode of a constructor, or as the JSON
	// text of a template.
	Documents map[string]*Document
}

// Document is where the configuration writes a value of a JSON document and
// the values in it. Range is the range of the value, from its key for the
// value of an item. Items holds the values of an object, the last item of
// each key, and Elems the elements of an array, non-nil for an array.
type Document struct {
	Range hcl.Range
	Items map[string]*Document
	Elems []*Document
}

// Written is the range that writes a value of an instance. Exact means the
// range is the only one that writes it, so a fix there changes the value:
// it is not, for a block or what it writes, under a dynamic block, whose
// content writes every block it generates, nor for an element of a set two
// equal blocks write or for a key an object writes twice, the value of only
// one of which the range has.
type Written struct {
	Range hcl.Range
	Exact bool
}

// Representative is a list or set, of blocks or of an attribute of objects
// written as blocks, that a dynamic block with an unknown for_each writes:
// its one element stands for every block the dynamic block may generate, of
// which there may be none.
type Representative struct {
	// Path is its path in the instance's Value.
	Path cty.Path
	// Payload is its path in the instance's payload, as a rule writes it.
	Payload []any
}

// PathKey spells a path of a payload, attribute names and indexes as a rule
// writes them: numbers may be int, float64 or json.Number.
func PathKey(path []any) string {
	var b strings.Builder
	for _, s := range path {
		if name, ok := s.(string); ok {
			b.WriteString("." + strconv.Quote(name))
		} else if i, ok := StepIndex(s); ok {
			b.WriteString("[" + strconv.Itoa(i) + "]")
		}
	}
	return b.String()
}

// StepIndex is the index a step of a payload path names, if it names one:
// an int, or a float64 or json.Number that is an integer.
func StepIndex(step any) (int, bool) {
	switch s := step.(type) {
	case int:
		return s, true
	case float64:
		return int(s), s == float64(int(s))
	case json.Number:
		i, err := s.Int64()
		return int(i), err == nil
	}
	return 0, false
}

// Mode is the kind of an address.
type Mode string

const (
	// Managed is a managed resource.
	Managed Mode = "managed"
	// Data is a data source.
	Data Mode = "data"
	// Output, Variable and Call are the declarations of an output, a variable
	// and a module call, addressed as Terraform's configuration addresses them,
	// through the module calls that declare them without their keys:
	// output.<Name>, var.<Name> and module.<Name>. Their types are
	// terraform.output, terraform.variable and terraform.module.
	Output   Mode = "output"
	Variable Mode = "var"
	Call     Mode = "module"
)

// Step is one module call on the path to an instance. Key is nil for a module
// call without count or for_each, and unknown when the call's instances are
// unknown.
type Step struct {
	Name string
	Key  *cty.Value
}

// Addr is the structured address of an instance. String gives Terraform's
// address text.
type Addr struct {
	Module []Step
	Mode   Mode
	// Type is the resource type, "aws_s3_bucket" for example, or the pseudo
	// type of a declaration.
	Type string
	// Name is the resource name, or the declaration's.
	Name string
	// Key is the instance key of the resource, or nil when it has none. An
	// unknown key is a representative: the instances of the block are
	// unknown, so one instance, addressed x[*], stands for each of them.
	Key *cty.Value
}

// Declaration reports whether the address is that of a declaration (Output,
// Variable or Call) and not of a resource or a data source.
func (a *Addr) Declaration() bool {
	return a.Mode != Managed && a.Mode != Data
}

// Maybe reports whether the instance may not exist: its key or the key of a
// module call on its path is unknown, so it stands for instances whose
// number may be zero. Its known values hold in each instance that exists.
func (a *Addr) Maybe() bool {
	if a.Key != nil && !a.Key.IsKnown() {
		return true
	}
	for _, s := range a.Module {
		if s.Key != nil && !s.Key.IsKnown() {
			return true
		}
	}
	return false
}

// TypeKey is the type of the instance as input.resources keys it: the
// resource type, "data." and the type for a data source.
func (a *Addr) TypeKey() string {
	if a.Mode == Data {
		return "data." + a.Type
	}
	return a.Type
}

// String returns Terraform's address for the instance, for example
// module.m["a.b"].data.aws_ami.x[0].
func (a Addr) String() string {
	var b strings.Builder
	for _, s := range a.Module {
		b.WriteString("module." + s.Name + keyString(s.Key) + ".")
	}
	switch a.Mode {
	case Output, Variable, Call:
		b.WriteString(string(a.Mode) + "." + a.Name)
		return b.String()
	case Data:
		b.WriteString("data.")
	}
	b.WriteString(a.Type + "." + a.Name + keyString(a.Key))
	return b.String()
}

// ModulePath is the address of the module instance a is in, as in
// module.a["x"].module.b, "" for the root module.
func (a *Addr) ModulePath() string {
	steps := make([]string, len(a.Module))
	for i, s := range a.Module {
		steps[i] = "module." + s.Name + keyString(s.Key)
	}
	return strings.Join(steps, ".")
}

// keyString formats an instance key as Terraform does: numbers bare, strings
// quoted as HCL quotes them, with "${" and "%{" escaped as "$${" and "%%{". An
// unknown key is [*].
func keyString(k *cty.Value) string {
	if k == nil {
		return ""
	}
	if !k.IsKnown() {
		return "[*]"
	}
	s, _ := tfaddress.FormatIndexKey(*k)
	return s
}

// LinkTarget returns the type and the value of the one instance of u, by
// address in byAddr, every edge of inst from its top-level attribute path
// certainly links to, none of which may not exist, when no unknown value
// there may link elsewhere and the values of its type are complete.
func (u *Unit) LinkTarget(byAddr map[string]*Instance, inst *Instance, path string) (string, cty.Value, bool) {
	at := []string{path}
	if slices.ContainsFunc(inst.Open, func(p []string) bool { return slices.Equal(p, at) }) {
		return "", cty.NilVal, false
	}
	var to *Instance
	for i := range inst.Edges {
		e := &inst.Edges[i]
		if !slices.Equal(e.Path, at) {
			continue
		}
		t := byAddr[e.To.String()]
		if !e.Certain || e.To.Maybe() || t == nil || to != nil && to != t {
			return "", cty.NilVal, false
		}
		to = t
	}
	if to == nil || u.Gaps.ValuesIncomplete(to.Addr.TypeKey()) {
		return "", cty.NilVal, false
	}
	return to.Addr.TypeKey(), to.Value, true
}
