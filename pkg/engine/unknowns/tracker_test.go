/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package unknowns

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// A probe is one Rego construct and the findings that must survive tracking.
// testdata/probes.json holds every counterexample found by the reviews and on
// real repositories (pe/run_track.py runs the same list).
type probe struct {
	Name  string        `json:"name"`
	Body  string        `json:"body"`
	Input interface{}   `json:"input"`
	Want  []interface{} `json:"want"`
}

func keyOf(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// evalTracked evaluates module on input twice, plain and tracked, and returns
// the plain findings and the tracker.
func evalTracked(t *testing.T, module string, input interface{}) ([]interface{}, *Tracker) {
	t.Helper()
	ctx := context.Background()
	pq, err := rego.New(
		rego.Query("data.datadog.DatadogPolicy"),
		rego.SetRegoVersion(ast.RegoV1),
		rego.Module("probe.rego", module),
	).PrepareForEval(ctx)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	value, err := ast.InterfaceToValue(input)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := pq.Eval(ctx, rego.EvalParsedInput(value))
	if err != nil {
		t.Fatalf("plain eval: %v", err)
	}
	var items []interface{}
	if len(rs) > 0 && len(rs[0].Expressions) > 0 {
		items, _ = rs[0].Expressions[0].Value.([]interface{})
	}
	tr := NewTracker(value)
	if _, err := pq.Eval(ctx, append([]rego.EvalOption{rego.EvalParsedInput(value)}, tr.Options()...)...); err != nil {
		t.Fatalf("tracked eval: %v", err)
	}
	return items, tr
}

func sortedKeys(t *testing.T, xs []interface{}) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, keyOf(t, x))
	}
	sort.Strings(out)
	return out
}

func loadProbes(t *testing.T, file string) []probe {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var probes []probe
	if err := json.Unmarshal(raw, &probes); err != nil {
		t.Fatal(err)
	}
	return probes
}

func checkKept(t *testing.T, kept, items, want []interface{}) {
	t.Helper()
	got, w := sortedKeys(t, kept), sortedKeys(t, want)
	if len(got) != len(w) {
		t.Fatalf("kept %v, want %v (plain %v)", got, w, sortedKeys(t, items))
	}
	for i := range got {
		if got[i] != w[i] {
			t.Fatalf("kept %v, want %v (plain %v)", got, w, sortedKeys(t, items))
		}
	}
}

func runProbes(t *testing.T, file string) {
	for _, p := range loadProbes(t, file) {
		t.Run(p.Name, func(t *testing.T) {
			items, tr := evalTracked(t, "package datadog\n\nimport rego.v1\n\n"+p.Body+"\n", p.Input)
			kept, _ := tr.Filter("", items)
			checkKept(t, kept, items, p.Want)
		})
	}
}

func TestProbes(t *testing.T) { runProbes(t, "testdata/probes.json") }

// TestCandidates: counterexamples from the latest review, not yet fixed or
// confirmed; they move into probes.json once they pass.
func TestCandidates(t *testing.T) { runProbes(t, "testdata/candidates.json") }

// TestCandidatesReduced runs the scanner's path: trace on the findings'
// documents first, fall back to the full input on CrossDoc or a finding not
// derived (as traceFindings does in unknown_findings.go).
func TestCandidatesReduced(t *testing.T) {
	for _, p := range loadProbes(t, "testdata/candidates_reduced.json") {
		t.Run(p.Name, func(t *testing.T) {
			module := "package datadog\n\nimport rego.v1\n\n" + p.Body + "\n"
			items, trFull := evalTracked(t, module, p.Input)
			kept, _ := trFull.Filter("", items)
			full, _ := ast.InterfaceToValue(p.Input)
			if red := ReducedPayload(full, items); red != nil {
				var redInput interface{}
				if err := ast.As(red, &redInput); err != nil {
					t.Fatal(err)
				}
				_, tr := evalTracked(t, module, redInput)
				if !tr.CrossDoc() && tr.DerivedAll(items) {
					kept, _ = tr.Filter("", items)
				}
			}
			checkKept(t, kept, items, p.Want)
		})
	}
}

func TestCrossDoc(t *testing.T) {
	mark := map[string]interface{}{"$unknown": true}
	docs := map[string]interface{}{"document": []interface{}{
		map[string]interface{}{"id": "a", "bucket": "b1", "x": mark},
		map[string]interface{}{"id": "b", "pab": "b1"},
	}}
	cases := []struct {
		name  string
		body  string
		cross bool
	}{
		{"negation over a helper that searches all documents",
			"has_pab(n) if { some d in input.document; d.pab == n }\n\n" +
				"DatadogPolicy contains d.id if { some d in input.document; d.bucket; not has_pab(d.bucket) }", true},
		{"count over all documents",
			"DatadogPolicy contains d.id if { some d in input.document; d.bucket; count(input.document) > 1 }", true},
		{"negation inside one document",
			"DatadogPolicy contains d.id if { some d in input.document; d.bucket; not d.y }", false},
		{"member of a rule value built from documents, used under not",
			"buckets contains {\"id\": d.id, \"r\": d} if { some d in input.document; d.bucket }\n\n" +
				"DatadogPolicy contains b.id if { some b in buckets; not b.r.y }", false},
		{"rule value built from documents, used whole under not",
			"pabs contains d.pab if { some d in input.document; d.pab }\n\n" +
				"DatadogPolicy contains d.id if { some d in input.document; d.bucket; not d.bucket in pabs }", true},
		{"default over documents whose body fails",
			"default guarded := false\n\nguarded if { some d in input.document; d.guard.on == true }\n\n" +
				"DatadogPolicy contains d.id if { some d in input.document; d.bucket; guarded == false }", true},
		{"a document read by position",
			"DatadogPolicy contains d.id if { some d in input.document; d.bucket; input.document[0].mode != \"strict\" }", true},
		{"the iterated document read again through its index",
			"DatadogPolicy contains input.document[i].id if { some i; input.document[i].bucket; not input.document[i].y }", false},
		{"a document read through an index bound to a constant",
			"DatadogPolicy contains d.id if { some d in input.document; d.bucket; i := 0; input.document[i].mode != \"strict\" }", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, tr := evalTracked(t, "package datadog\n\nimport rego.v1\n\n"+c.body+"\n", docs)
			if tr.CrossDoc() != c.cross {
				t.Fatalf("CrossDoc() = %v, want %v (%s)", tr.CrossDoc(), c.cross, tr.t.crossWhy)
			}
		})
	}
}

func TestMarker(t *testing.T) {
	cases := []struct {
		in      string
		marker  bool
		notNull bool
	}{
		{"plain", false, false},
		{"${var.days}", true, false},
		{"${local.tags}", true, false},
		{"${module.vpc.id}", true, false},
		{"${aws_kms_key.k.arn}", true, true},
		{"${data.aws_caller_identity.me.account_id}", true, true},
		{"${each.value.name}", true, true},
		{"${jsonencode(local.policy)}", true, true},
		{"${try(var.a, null)}", true, false},
		{"arn:aws:s3:::${var.bucket}/*", true, true},
		// IAM policy variables and CloudFormation pseudo parameters are literal text.
		{"arn:aws:iam::*:user/${aws:username}", false, false},
		{"${aws:PrincipalTag/team}", false, false},
		{"${AWS::AccountId}", false, false},
		{"arn:aws:s3:::${var.bucket}/${aws:username}", true, true},
	}
	for _, c := range cases {
		m, ok := Marker(c.in)
		if ok != c.marker {
			t.Errorf("Marker(%q) marker = %v, want %v", c.in, ok, c.marker)
			continue
		}
		if ok && notNull(m) != c.notNull {
			t.Errorf("Marker(%q) not_null = %v, want %v", c.in, notNull(m), c.notNull)
		}
	}
}

func TestReducedPayload(t *testing.T) {
	payload, _ := ast.InterfaceToValue(map[string]interface{}{
		"document":  []interface{}{map[string]interface{}{"id": "a"}, map[string]interface{}{"id": "b"}},
		"arguments": map[string]interface{}{"k": "v"},
	})
	items := []interface{}{map[string]interface{}{"documentId": "b"}}
	red := ReducedPayload(payload, items)
	if red == nil {
		t.Fatal("want a reduced payload")
	}
	obj := red.(ast.Object)
	if n := obj.Get(ast.StringTerm("document")).Value.(*ast.Array).Len(); n != 1 {
		t.Fatalf("kept %d documents, want 1", n)
	}
	if obj.Get(ast.StringTerm("arguments")) == nil {
		t.Fatal("rule arguments dropped")
	}
	all := []interface{}{map[string]interface{}{"documentId": "a"}, map[string]interface{}{"documentId": "b"}}
	if ReducedPayload(payload, all) != nil {
		t.Fatal("nothing to reduce: want nil")
	}
}
