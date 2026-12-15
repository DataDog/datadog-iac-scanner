/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// mergeAddr is the address of the managed instance typ.name with key, none
// when nil.
func mergeAddr(typ, name string, key *cty.Value) unit.Addr {
	return unit.Addr{Mode: unit.Managed, Type: typ, Name: name, Key: key}
}

func key(v cty.Value) *cty.Value { return &v }

// policy is an instance of aws_s3_bucket_policy at addr whose bucket is
// bucket, with edges, written in main.tf on line.
func policy(addr unit.Addr, bucket cty.Value, line int, edges ...unit.Edge) *unit.Instance {
	return &unit.Instance{
		Addr:   addr,
		Value:  cty.ObjectVal(map[string]cty.Value{"bucket": bucket}),
		Edges:  edges,
		Origin: unit.Origin{Range: hcl.Range{Filename: "main.tf", Start: hcl.Pos{Line: line}}},
	}
}

func bucketEdge(to unit.Addr, certain bool) unit.Edge {
	return unit.Edge{Path: []string{"bucket"}, To: to, ToAttr: "id", Certain: certain}
}

// edgeStrings spells each edge of inst as path, target and certainty.
func edgeStrings(inst *unit.Instance) []string {
	var out []string
	for _, e := range inst.Edges {
		out = append(out, e.Path[0]+" "+e.To.String()+" "+strconv.FormatBool(e.Certain))
	}
	slices.Sort(out)
	return out
}

// The merge rules on units: the plan's instances take the Origin and the
// edges of their instance in the root, or of its representative, but its
// representative blocks, which the plan shows; an edge the
// root is certain of stays only where the plan's value is unknown or equal to
// the root's; the plan's edges and open paths stay, and an instance of a type
// the root has a gap of takes the Origin of its instance alone.
func TestMergeRules(t *testing.T) {
	a, b := mergeAddr("aws_s3_bucket", "a", nil), mergeAddr("aws_s3_bucket", "b", nil)
	p := mergeAddr("aws_s3_bucket_policy", "p", nil)
	buckets := func() []*unit.Instance {
		return []*unit.Instance{policy(a, cty.StringVal("a"), 1), policy(b, cty.StringVal("b"), 2)}
	}
	for _, tc := range []struct {
		name string
		// plan and root are the policies of the two units, beside buckets a
		// and b.
		plan, root *unit.Instance
		rootGaps   map[string]bool
		wantEdges  []string
		wantLine   int
	}{
		{
			name: "the representative of the block in the root",
			plan: policy(mergeAddr("aws_s3_bucket_policy", "p", key(cty.NumberIntVal(1))), cty.UnknownVal(cty.String), 0),
			root: policy(mergeAddr("aws_s3_bucket_policy", "p", key(cty.UnknownVal(cty.Number))), cty.UnknownVal(cty.String), 9,
				bucketEdge(b, true)),
			wantEdges: []string{"bucket aws_s3_bucket.b true"},
			wantLine:  9,
		},
		{
			name:      "a type the root has a gap of",
			plan:      policy(p, cty.UnknownVal(cty.String), 0, bucketEdge(a, false)),
			root:      policy(p, cty.UnknownVal(cty.String), 9, bucketEdge(b, true)),
			rootGaps:  map[string]bool{"aws_s3_bucket_policy": true},
			wantEdges: []string{"bucket aws_s3_bucket.a false"},
			wantLine:  9,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.plan.Open = [][]string{{"policy"}}
			tc.root.Origin.Representatives = []unit.Representative{{Path: cty.GetAttrPath("policy"), Payload: []any{"policy"}}}
			u := &unit.Unit{Instances: append(buckets(), tc.plan), Gaps: unit.Gaps{Types: map[string]bool{}}}
			root := &unit.Unit{Instances: append(buckets(), tc.root), Gaps: unit.Gaps{Types: tc.rootGaps}}
			Merge(u, root)
			if got := edgeStrings(tc.plan); !slices.Equal(got, tc.wantEdges) {
				t.Errorf("edges: got %q, want %q", got, tc.wantEdges)
			}
			if got := tc.plan.Origin.Range.Start.Line; got != tc.wantLine {
				t.Errorf("line: got %d, want %d", got, tc.wantLine)
			}
			if len(tc.plan.Open) != 1 {
				t.Errorf("open: got %q, want the plan's", tc.plan.Open)
			}
			if len(tc.plan.Origin.Representatives) > 0 {
				t.Errorf("representatives: got %v, want the plan's, none", tc.plan.Origin.Representatives)
			}
		})
	}
}

// ingress is a block of a security group's set, from port to port, with
// cidr the list of its cidr_blocks.
func ingress(port int64, cidr cty.Value) cty.Value {
	return cty.ObjectVal(map[string]cty.Value{"from_port": cty.NumberIntVal(port), "cidr_blocks": cidr})
}

// The ranges of a merged instance under a set follow each element: a set
// sorts its elements by their values, and the plan's may sort otherwise once
// it knows a value the root did not, so each range under an element of the
// root's set is keyed by the index of the element of the plan's set that
// agrees with it, and dropped when none or more than one does, which Locate
// then places on the enclosing step the configuration writes. The documents
// under an element, where a JSON document an attribute of it holds writes its
// keys, follow the element the same way.
func TestMergeSetRanges(t *testing.T) {
	cidrs := func(s string) cty.Value { return cty.ListVal([]cty.Value{cty.StringVal(s)}) }
	unknown := cty.UnknownVal(cty.List(cty.String))
	at := func(path ...any) string { return unit.PathKey(path) }
	for _, tc := range []struct {
		name       string
		root, plan []cty.Value
		// want maps the from_port of each element of the plan to the line
		// Locate gives its to_port, and to the Statement of its doc.
		want, wantDoc map[int64]int
	}{
		{
			name:    "a value the plan knows sorts the elements otherwise",
			root:    []cty.Value{ingress(443, cidrs("192.168.0.0/16")), ingress(8080, unknown)},
			plan:    []cty.Value{ingress(443, cidrs("192.168.0.0/16")), ingress(8080, cidrs("192.168.0.0/16"))},
			want:    map[int64]int{443: 10, 8080: 20},
			wantDoc: map[int64]int{443: 12, 8080: 22},
		},
		{
			name:    "elements of the root that agree with the same element of the plan",
			root:    []cty.Value{ingress(443, unknown), ingress(443, cidrs("10.0.0.0/8"))},
			plan:    []cty.Value{ingress(443, cidrs("10.0.0.0/8")), ingress(443, cidrs("10.1.0.0/16"))},
			want:    map[int64]int{443: 5},
			wantDoc: map[int64]int{443: 5},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := mergeAddr("aws_security_group", "sg", nil)
			rootSet, planSet := cty.SetVal(tc.root), cty.SetVal(tc.plan)
			ranges := map[string]unit.Written{at("ingress"): {Range: hcl.Range{Start: hcl.Pos{Line: 5}}}}
			docs := map[string]*unit.Document{}
			i := 0
			for it := rootSet.ElementIterator(); it.Next(); i++ {
				_, e := it.Element()
				// The block of port 443 is written on line 9, that of 8080 on
				// line 19; their to_port on the next line, then a doc whose
				// Statement is on the line after.
				line := 9
				if v, _ := e.GetAttr("from_port").AsBigFloat().Int64(); v == 8080 {
					line = 19
				}
				ranges[at("ingress", i)] = unit.Written{Range: hcl.Range{Start: hcl.Pos{Line: line}}}
				ranges[at("ingress", i, "to_port")] = unit.Written{Range: hcl.Range{Start: hcl.Pos{Line: line + 1}}}
				docs[at("ingress", i, "doc")] = &unit.Document{
					Range: hcl.Range{Start: hcl.Pos{Line: line + 2}},
					Items: map[string]*unit.Document{"Statement": {Range: hcl.Range{Start: hcl.Pos{Line: line + 3}}}},
				}
			}
			root := &unit.Instance{
				Addr: addr, Value: cty.ObjectVal(map[string]cty.Value{"ingress": rootSet}),
				Origin: unit.Origin{Range: hcl.Range{Start: hcl.Pos{Line: 1}}, Ranges: ranges, Documents: docs},
			}
			plan := &unit.Instance{Addr: addr, Value: cty.ObjectVal(map[string]cty.Value{"ingress": planSet})}
			Merge(&unit.Unit{Instances: []*unit.Instance{plan}}, &unit.Unit{Instances: []*unit.Instance{root}})
			if len(root.Origin.Ranges) != len(ranges) {
				t.Errorf("the root's ranges changed")
			}
			j := 0
			for it := planSet.ElementIterator(); it.Next(); j++ {
				_, e := it.Element()
				port, _ := e.GetAttr("from_port").AsBigFloat().Int64()
				if got := config.Locate(plan, []any{"ingress", j, "to_port"}).Start.Line; got != tc.want[port] {
					t.Errorf("ingress[%d], from_port %d: to_port on line %d, want %d", j, port, got, tc.want[port])
				}
				if got := config.Locate(plan, []any{"ingress", j, "doc", "Statement"}).Start.Line; got != tc.wantDoc[port] {
					t.Errorf("ingress[%d], from_port %d: doc Statement on line %d, want %d", j, port, got, tc.wantDoc[port])
				}
			}
		})
	}
}

// TestMergeCorpus merges the plan of each conformance case with the unit of
// its configuration, decoded with the plan's variables: the plan's values,
// edges and open paths stay; each instance of the plan whose address the
// configuration has takes that instance's Origin; and each certain edge an
// instance takes holds in the plan where the plan knows both ends: the
// target's attribute is a value at the edge's path.
func TestMergeCorpus(t *testing.T) {
	test.RequireConformancePlans(t)
	plans, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	merged := 0
	for _, file := range plans {
		dir := filepath.Dir(file)
		configs, _ := filepath.Glob(filepath.Join(dir, "*.tf"))
		jsonConfigs, _ := filepath.Glob(filepath.Join(dir, "*.tf.json"))
		if len(configs)+len(jsonConfigs) == 0 {
			continue
		}
		t.Run(strings.TrimPrefix(dir, conformanceDir+"/"), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			u, r, err := DecodeRoot(data)
			if err != nil {
				t.Fatal(err)
			}
			var vars map[string]cty.Value
			if r != nil {
				vars = r.Variables
			}
			abs, err := filepath.Abs(dir)
			if err != nil {
				t.Fatal(err)
			}
			root, _, err := config.Decode(context.Background(), vfs.DiskFS{}, abs, vars, nil)
			if err != nil {
				t.Fatal(err)
			}
			type before struct {
				value cty.Value
				edges []unit.Edge
				open  [][]string
			}
			was := map[*unit.Instance]before{}
			for _, inst := range u.Instances {
				was[inst] = before{inst.Value, slices.Clone(inst.Edges), slices.Clone(inst.Open)}
			}
			from := Merge(u, root)
			byAddr := map[string]*unit.Instance{}
			for _, x := range root.Instances {
				byAddr[x.Addr.String()] = x
			}
			planned := map[string]*unit.Instance{}
			for _, inst := range u.Instances {
				planned[inst.Addr.String()] = inst
			}
			for _, inst := range u.Instances {
				b := was[inst]
				if !inst.Value.RawEquals(b.value) {
					t.Errorf("%s: the plan's value changed", inst.Addr)
				}
				if len(inst.Edges) < len(b.edges) || !slices.EqualFunc(inst.Edges[:len(b.edges)], b.edges, func(p, q unit.Edge) bool { return reflect.DeepEqual(p, q) }) {
					t.Errorf("%s: the plan's edges changed:\n%v\nwere\n%v", inst.Addr, inst.Edges, b.edges)
				}
				if !reflect.DeepEqual(inst.Open, b.open) {
					t.Errorf("%s: the plan's open paths changed: %q, were %q", inst.Addr, inst.Open, b.open)
				}
				if x := byAddr[inst.Addr.String()]; x != nil {
					merged++
					if from[inst] != x || !reflect.DeepEqual(inst.Origin.Range, x.Origin.Range) {
						t.Errorf("%s: the Origin is not the configuration's", inst.Addr)
					}
					placedOnAgreeing(t, inst, x)
				}
				for _, e := range inst.Edges[len(b.edges):] {
					to := planned[e.To.String()]
					if !e.Certain || e.ToAttr == "" || to == nil {
						continue
					}
					id := childOf(to.Value, e.ToAttr)
					values, known := leafValues(inst.Value, e.Path)
					if id == cty.NilVal || !id.IsWhollyKnown() || id.IsNull() || !known {
						continue
					}
					if !slices.ContainsFunc(values, func(v cty.Value) bool { return v.RawEquals(id) }) {
						t.Errorf("%s: a certain edge at %v to %s.%s, which the plan's values there do not hold", inst.Addr, e.Path, e.To, e.ToAttr)
					}
				}
			}
		})
	}
	if merged == 0 {
		t.Error("no instance of a plan merged")
	}
}

// placedOnAgreeing checks the ranges inst, an instance of a plan, took from
// x, its instance in the root: each is a range of x, at a path of x whose
// value may be the plan's at the path inst has it (compatible), so a set the plan
// sorts otherwise does not place the range of one element on another; and a
// path of x outside a set keeps its range.
func placedOnAgreeing(t *testing.T, inst, x *unit.Instance) {
	t.Helper()
	at := map[unit.Written][]string{}
	for k, w := range x.Origin.Ranges {
		at[w] = append(at[w], k)
	}
	for k, w := range inst.Origin.Ranges {
		p, ok := payloadAt(inst.Value, k)
		agrees := false
		for _, rk := range at[w] {
			r, rok := payloadAt(x.Value, rk)
			agrees = agrees || !ok || !rok || rk == k && !inSet(x.Value, k) || compatible(r, p)
		}
		if !agrees {
			t.Errorf("%s: the range of %s is not at a value of the root that agrees with the plan's", inst.Addr, k)
		}
	}
	for k, w := range x.Origin.Ranges {
		if !inSet(x.Value, k) && inst.Origin.Ranges[k] != w {
			t.Errorf("%s: the range of %s, in no set, is not the root's", inst.Addr, k)
		}
	}
}

// payloadSteps splits a PathKey into its names and indexes.
func payloadSteps(key string) []any {
	var out []any
	for key != "" {
		if key[0] == '.' {
			n, err := strconv.QuotedPrefix(key[1:])
			if err != nil {
				return nil
			}
			name, _ := strconv.Unquote(n)
			out, key = append(out, name), key[1+len(n):]
			continue
		}
		end := strings.IndexByte(key, ']')
		i, err := strconv.Atoi(key[1:end])
		if err != nil {
			return nil
		}
		out, key = append(out, i), key[end+1:]
	}
	return out
}

// payloadAt is the value of v at key, a PathKey of its payload, whose single
// blocks are one-element lists, and whether v has it, known.
func payloadAt(v cty.Value, key string) (cty.Value, bool) {
	v, _ = v.UnmarkDeep()
	for _, s := range payloadSteps(key) {
		if !v.IsKnown() || v.IsNull() {
			return cty.NilVal, false
		}
		t := v.Type()
		switch s := s.(type) {
		case string:
			switch {
			case t.IsObjectType() && t.HasAttribute(s):
				v = v.GetAttr(s)
			case t.IsMapType() && v.HasIndex(cty.StringVal(s)).True():
				v = v.Index(cty.StringVal(s))
			default:
				return cty.NilVal, false
			}
		case int:
			switch {
			case t.IsObjectType() && s == 0:
			case (t.IsListType() || t.IsSetType() || t.IsTupleType()) && s < v.LengthInt():
				v = v.AsValueSlice()[s]
			default:
				return cty.NilVal, false
			}
		}
	}
	return v, v.IsKnown()
}

// inSet reports whether key, a PathKey of the payload of v, is under an
// element of a set of v.
func inSet(v cty.Value, key string) bool {
	steps := payloadSteps(key)
	for n := 1; n <= len(steps); n++ {
		parent, ok := payloadAt(v, unit.PathKey(steps[:n-1]))
		if _, isIndex := steps[n-1].(int); ok && isIndex && parent.Type().IsSetType() {
			return true
		}
	}
	return false
}

// leafValues lists the primitive values at path, attribute and block names,
// in v, through the elements of its collections, and whether v knows each.
func leafValues(v cty.Value, path []string) ([]cty.Value, bool) {
	if !v.IsKnown() {
		return nil, false
	}
	if v.IsNull() {
		return nil, true
	}
	t := v.Type()
	switch {
	case len(path) > 0 && t.IsObjectType():
		if !t.HasAttribute(path[0]) {
			return nil, true
		}
		return leafValues(v.GetAttr(path[0]), path[1:])
	case t.IsPrimitiveType():
		return []cty.Value{v}, len(path) == 0
	}
	var out []cty.Value
	known := true
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		vs, k := leafValues(e, path)
		out, known = append(out, vs...), known && k
	}
	return out, known
}
