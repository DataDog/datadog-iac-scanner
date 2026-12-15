/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// The nesting modes of a block in the schema.
const (
	nestingSingle = "single"
	nestingGroup  = "group"
	nestingList   = "list"
	nestingSet    = "set"
)

// Target is a place a finding is on: an instance of a unit Decode built, and a
// path of its payload, attribute names and indexes as a rule writes them.
// Numbers may be int, float64 or json.Number. An output's path starts with
// "value", the attribute of terraform.output its value is at.
type Target struct {
	Instance *unit.Instance
	Path     []any
}

// Lines returns the line of each target in data, the plan the instances were
// decoded from. It is the line of the deepest step of the path the plan writes:
// the key of an attribute, or the start of an element. A step the plan does not
// write, such as an unknown value, and a step past an element of a set or map of
// blocks at any depth, whose order the payload does not keep, give the line of
// the step before. An element of a set in the type of an attribute is the
// element of the plan that has the payload's value: a plan written by a provider
// that typed the set as a list keeps the order of the config, not the payload's.
// An element that matches none, such as one with an unknown value, gives the
// line of the set. The empty path gives the line of the key of the instance's
// value.
func Lines(data []byte, targets []Target) ([]int, error) {
	locs := make([]location, len(targets))
	for i, t := range targets {
		p, set := targetPointer(t)
		locs[i] = location{pointer: p, set: set, base: t.Instance.Value, basePointer: t.Instance.Origin.Pointer}
	}
	// Each round enters one more set on the path of each location.
	var found map[string]int64
	for moved := true; moved; {
		var err error
		if found, err = offsets(data, locs); err != nil {
			return nil, err
		}
		moved = false
		for i := range locs {
			moved = locs[i].enter(data, found) || moved
		}
	}
	// The offset of the first byte of each line of data.
	starts := []int64{0}
	for i, c := range data {
		if c == '\n' {
			starts = append(starts, int64(i)+1)
		}
	}
	lines := make([]int, len(targets))
	for i, l := range locs {
		for p := l.pointer; p != ""; p = p[:strings.LastIndexByte(p, '/')] {
			if off, ok := found[p]; ok {
				lines[i] = sort.Search(len(starts), func(j int) bool { return starts[j] > off })
				break
			}
		}
	}
	return lines, nil
}

// location is where a target is in the plan, found one set at a time.
type location struct {
	// pointer is the JSON pointer of the target, or of the set the path enters
	// next, if set is not nil.
	pointer string
	set     *setStep
	// base is the payload's value at basePointer, the last element entered.
	base        cty.Value
	basePointer string
}

// setStep is a step of a path into an element of a set, as the payload orders
// it, and the path inside the element.
type setStep struct {
	index int
	elem  cty.Type
	rest  []any
}

// offsets reads data once and returns the offset of each value on the pointers
// of locs.
func offsets(data []byte, locs []location) (map[string]int64, error) {
	w := walker{data: data, prefixes: map[string]bool{}, found: map[string]int64{}}
	for _, l := range locs {
		for p := l.pointer; ; p = p[:strings.LastIndexByte(p, '/')] {
			w.prefixes[p] = true
			if p == "" {
				break
			}
		}
	}
	w.dec = json.NewDecoder(bytes.NewReader(data))
	if err := w.value(""); err != nil {
		return nil, err
	}
	return w.found, nil
}

// enter moves l into the element of its set that the plan writes with the
// payload's value of the element, and reports whether it moved. When no element
// of the plan has that value, l stays on the set.
func (l *location) enter(data []byte, found map[string]int64) bool {
	s := l.set
	l.set = nil
	if s == nil {
		return false
	}
	off, ok := found[l.pointer]
	if !ok {
		return false
	}
	set, ok := valueAt(l.base, strings.Split(l.pointer[len(l.basePointer):], "/")[1:])
	if !ok || !set.IsKnown() || set.IsNull() || s.index >= set.LengthInt() {
		return false
	}
	elem := set.AsValueSlice()[s.index]
	j := planElement(data[off:], elem)
	if j < 0 {
		return false
	}
	l.base, l.basePointer = elem, l.pointer+"/"+strconv.Itoa(j)
	p, next := typePointer(s.elem, s.rest)
	l.pointer, l.set = l.basePointer+p, next
	return true
}

// planElement returns the index of the element of the plan's array at the start
// of data, the key of an object member or an array element, whose value is v,
// or -1.
func planElement(data []byte, v cty.Value) int {
	if firstByte(data) == '"' {
		dec := json.NewDecoder(bytes.NewReader(data))
		if _, err := dec.Token(); err != nil {
			return -1
		}
		data = bytes.TrimLeft(data[dec.InputOffset():], " \t\r\n:")
	}
	var elems []json.RawMessage
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&elems); err != nil {
		return -1
	}
	for j, raw := range elems {
		pv, err := ctyjson.Unmarshal(raw, v.Type())
		if err != nil {
			continue
		}
		if eq := pv.Equals(v); eq.IsKnown() && eq.True() {
			return j
		}
	}
	return -1
}

// valueAt is the value at the reference tokens steps of v.
func valueAt(v cty.Value, steps []string) (cty.Value, bool) {
	for _, s := range steps {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
		if !v.IsKnown() || v.IsNull() {
			return cty.NilVal, false
		}
		t := v.Type()
		switch {
		case t.IsObjectType() && t.HasAttribute(s):
			v = v.GetAttr(s)
		case t.IsMapType() && v.HasIndex(cty.StringVal(s)).True():
			v = v.Index(cty.StringVal(s))
		case t.IsListType() || t.IsTupleType():
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n >= v.LengthInt() {
				return cty.NilVal, false
			}
			v = v.Index(cty.NumberIntVal(int64(n)))
		default:
			return cty.NilVal, false
		}
	}
	return v, true
}

// targetPointer is the JSON pointer of the path of t in the plan, up to the
// first set in the type of an attribute it enters. The description of a root
// output is in the configuration, not under its planned value.
func targetPointer(t Target) (string, *setStep) {
	inst, path := t.Instance, t.Path
	if inst.Addr.Mode == unit.Output && len(inst.Addr.Module) == 0 && len(path) > 0 && path[0] == "description" {
		return "/configuration/root_module/outputs/" + pointerStep(inst.Addr.Name) + "/description", nil
	}
	if p, ok := provisionerPointer(inst, path); ok {
		return p, nil
	}
	var block *schema.Block
	if r, ok := schema.LookupType(inst.Addr.TypeKey()); ok {
		block = r.Block
	}
	p, set := pathPointer(block, path)
	return inst.Origin.Pointer + p, set
}

// provisionerPointer is the JSON pointer of a path of inst at its provisioners,
// ["provisioner"] or deeper, as the configuration of its block holds them:
// the provisioners, one by its index, and an argument of one by its
// expression. A connection, which the plan does not show, is on the
// provisioner, and a path the plan does not write on the step before.
func provisionerPointer(inst *unit.Instance, path []any) (string, bool) {
	if inst.Origin.Block == "" || len(path) == 0 || path[0] != "provisioner" {
		return "", false
	}
	p := inst.Origin.Block + "/provisioners"
	if len(path) > 1 {
		i, ok := stepString(path[1])
		if !ok {
			return p, true
		}
		p += "/" + i
		if len(path) > 2 {
			if name, ok := path[2].(string); ok && name != "connection" {
				p += "/expressions/" + pointerStep(name)
			}
		}
	}
	return p, true
}

// pathPointer is the JSON pointer, relative to a value of block, of a path of the
// value's payload. The schema says which steps are blocks, at any depth: a single
// block is an object in the plan and an array of one in the payload, so its index
// is not a step of the plan. Past an attribute, its type says where a set is.
func pathPointer(block *schema.Block, path []any) (string, *setStep) {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		step, ok := stepString(path[i])
		if !ok {
			break
		}
		b.WriteString("/" + pointerStep(step))
		if block != nil {
			if a, ok := block.Attributes[step]; ok {
				p, set := typePointer(a.ImpliedType(), path[i+1:])
				return b.String() + p, set
			}
		}
		nb, isBlock := schema.NestedBlockOf(block, step)
		if !isBlock {
			block = nil
			continue
		}
		block = nb.Block
		if i+1 == len(path) {
			break
		}
		switch nb.Nesting {
		case nestingSingle, nestingGroup:
			i++
		case nestingList:
			// The index is a step of the plan too, and the element is of the
			// same block.
			i++
			if step, ok = stepString(path[i]); !ok {
				return b.String(), nil
			}
			b.WriteString("/" + pointerStep(step))
		default:
			// The plan writes a set or map of blocks in an order the payload
			// does not keep.
			return b.String(), nil
		}
	}
	return b.String(), nil
}

// typePointer is the JSON pointer, relative to a value of type t, of a path of
// the value's payload, up to a set at any depth of t, and the step into the set:
// the payload holds a set in cty's order, and a plan written by a provider that
// typed the value as a list holds it in the order of the config.
func typePointer(t cty.Type, path []any) (string, *setStep) {
	var b strings.Builder
	for i, s := range path {
		step, ok := stepString(s)
		if !ok {
			break
		}
		if t.IsSetType() {
			n, err := strconv.Atoi(step)
			if err != nil || n < 0 {
				break
			}
			return b.String(), &setStep{index: n, elem: t.ElementType(), rest: path[i+1:]}
		}
		b.WriteString("/" + pointerStep(step))
		switch {
		case t.IsObjectType():
			at, ok := t.AttributeTypes()[step]
			if !ok {
				at = cty.DynamicPseudoType
			}
			t = at
		case t.IsTupleType():
			et := cty.DynamicPseudoType
			if n, err := strconv.Atoi(step); err == nil && n >= 0 {
				et = elementType(t, n)
			}
			t = et
		case t.IsListType() || t.IsMapType():
			t = t.ElementType()
		}
	}
	return b.String(), nil
}

// stepString is a step of a path as a reference token: an attribute name, a map
// key or a list index.
func stepString(s any) (string, bool) {
	switch s := s.(type) {
	case string:
		return s, true
	case json.Number:
		return s.String(), true
	case int:
		return strconv.Itoa(s), true
	case float64:
		return strconv.Itoa(int(s)), true
	}
	return "", false
}

// pointerStep escapes a reference token of a JSON pointer.
func pointerStep(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// walker reads a JSON document once and records the offset of each value whose
// pointer is in prefixes. It descends only into those values.
type walker struct {
	dec      *json.Decoder
	data     []byte
	prefixes map[string]bool
	found    map[string]int64
}

// value reads the value at ptr.
func (w *walker) value(ptr string) error {
	tok, err := w.dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	for i := 0; w.dec.More(); i++ {
		start := w.next()
		step := strconv.Itoa(i)
		if delim == '{' {
			key, err := w.dec.Token()
			if err != nil {
				return err
			}
			s, ok := key.(string)
			if !ok {
				return errors.New("plan: object key is not a string")
			}
			step = pointerStep(s)
		}
		// The member at its pointer, which starts at start: recorded and its
		// value read where a target is.
		member := ptr + "/" + step
		if !w.prefixes[member] {
			var skip json.RawMessage
			if err := w.dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		w.found[member] = start
		if err := w.value(member); err != nil {
			return err
		}
	}
	_, err = w.dec.Token()
	return err
}

// next is the offset of the next token, past the separators the decoder has not
// read yet.
func (w *walker) next() int64 {
	off := w.dec.InputOffset()
	for off < int64(len(w.data)) && strings.IndexByte(" \t\r\n,:", w.data[off]) >= 0 {
		off++
	}
	return off
}
