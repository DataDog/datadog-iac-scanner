/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package unknowns is a prototype: rules see unresolved Terraform values as the
// marker {"$unknown": true} (emitted by the parser, see unknownval), and the
// engine drops a finding whose evaluation read one. Rules are not changed. The
// tracker itself (tracker.go) is copied from iac-facts/pe/track, where it is
// tested.
//
// Prototype switch: DD_IAC_UNKNOWNS. It exists only to compare the same binary
// with and without; it is not a product flag.
package unknowns

import (
	"encoding/json"
	"os"
	"runtime/pprof"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// DD_IAC_UNKNOWNS=1: markers and tracking; =markers: markers only (to
// separate what the markers change from what tracking drops).
var (
	Enabled  = os.Getenv("DD_IAC_UNKNOWNS") != "0"
	Tracking = os.Getenv("DD_IAC_UNKNOWNS") != "0" && os.Getenv("DD_IAC_UNKNOWNS") != "markers"
)

// The parser emits unknown values as markers when unknownval.Enabled is set.
// Both switches read DD_IAC_UNKNOWNS, so the markers and their tracking ship
// together.
func init() { unknownval.Enabled.Store(Enabled) }

var profileFile *os.File

// DD_IAC_CPUPROFILE=<file>: CPU profile of the scan, written by StopProfile.
func init() {
	if path := os.Getenv("DD_IAC_CPUPROFILE"); path != "" {
		if f, err := os.Create(path); err == nil && pprof.StartCPUProfile(f) == nil {
			profileFile = f
		}
	}
}

// StopProfile ends the CPU profile, if one is running, and writes the
// allocation profile when DD_IAC_MEMPROFILE=<file> is set.
func StopProfile() {
	if profileFile != nil {
		pprof.StopCPUProfile()
		_ = profileFile.Close()
		profileFile = nil
	}
	if path := os.Getenv("DD_IAC_MEMPROFILE"); path != "" {
		if f, err := os.Create(path); err == nil {
			_ = pprof.Lookup("allocs").WriteTo(f, 0)
			_ = f.Close()
		}
	}
}

var hasMarkerCache sync.Map // ast.Value (payload) -> bool

// ResetCache drops the per-payload cache; called at the end of each scan.
func ResetCache() {
	hasMarkerCache.Clear()
	ResetOpNames()
	ResetExprInfo()
}

// HasMarker reports whether a payload holds a marker anywhere; cached per payload.
func HasMarker(v ast.Value) bool {
	if b, ok := hasMarkerCache.Load(v); ok {
		return b.(bool)
	}
	b := containsMarker(v)
	hasMarkerCache.Store(v, b)
	return b
}

// Tracker follows one evaluation and remembers which findings read a marker.
type Tracker struct{ t *tracker }

// NewTracker tracks an evaluation of the given input.
func NewTracker(input ast.Value) *Tracker {
	t := newTracker(input)
	t.isElse = map[string]bool{}
	return &Tracker{t: t}
}

// Options are the evaluation options of the traced pass. Rule indexing reads
// input values without trace events, so it is off.
func (x *Tracker) Options() []rego.EvalOption {
	return []rego.EvalOption{rego.EvalQueryTracer(x.t), rego.EvalRuleIndexing(false)}
}

// CrossDoc: the evaluation reasoned across documents (a negation, comprehension,
// every or total over them), so a reduced input may have changed its answer.
func (x *Tracker) CrossDoc() bool { return x.t.crossDoc }

// DerivedAll: every item was produced by the traced evaluation.
func (x *Tracker) DerivedAll(items []interface{}) bool {
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return false
		}
		if _, ok := x.t.all[string(b)]; !ok {
			return false
		}
	}
	return true
}

// ReducedPayload keeps only the documents the findings are in (other input
// keys, such as rule arguments, are kept). It returns nil when that keeps all.
func ReducedPayload(payload ast.Value, items []interface{}) ast.Value {
	obj, ok := payload.(ast.Object)
	if !ok {
		return nil
	}
	dt := obj.Get(ast.StringTerm("document"))
	if dt == nil {
		return nil
	}
	docs, ok := dt.Value.(*ast.Array)
	if !ok {
		return nil
	}
	ids := map[string]bool{}
	for _, it := range items {
		if m, ok := it.(map[string]interface{}); ok {
			if id, ok := m["documentId"].(string); ok {
				ids[id] = true
			}
		}
	}
	var keep []*ast.Term
	docs.Foreach(func(d *ast.Term) {
		if o, ok := d.Value.(ast.Object); ok {
			if id := o.Get(ast.StringTerm("id")); id != nil {
				if s, ok := id.Value.(ast.String); ok && ids[string(s)] {
					keep = append(keep, d)
				}
			}
		}
	})
	if len(keep) == docs.Len() {
		return nil
	}
	out := ast.NewObject()
	_ = obj.Iter(func(k, v *ast.Term) error {
		if k.Value.Compare(ast.String("document")) == 0 {
			out.Insert(k, ast.NewTerm(ast.NewArray(keep...)))
		} else {
			out.Insert(k, v)
		}
		return nil
	})
	return out
}

// Filter keeps the findings of the DatadogPolicy rule at rulePath ("" for any
// rule) whose evaluation read no marker. It returns the kept items and how many
// were dropped.
func (x *Tracker) Filter(rulePath string, items []interface{}) ([]interface{}, int) {
	clean := x.t.cleanBy[rulePath]
	if rulePath == "" {
		clean = map[string]bool{}
		for _, m := range x.t.cleanBy {
			for k := range m {
				clean[k] = true
			}
		}
	}
	kept := items[:0:0]
	for _, it := range items {
		b, err := json.Marshal(it)
		if err == nil && clean[string(b)] {
			kept = append(kept, it)
		}
	}
	return kept, len(items) - len(kept)
}
