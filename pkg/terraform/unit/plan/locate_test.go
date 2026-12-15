/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema/wire"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// pointerRows are paths inside list blocks of nesting modes no embedded provider
// writes there, and of attribute types with a set inside, and their pointer in the
// plan. A row without attr gives a a string type.
var pointerRows = []struct {
	name    string
	nesting string
	attr    *schema.Attribute
	path    []any
	pointer string
}{
	{"a single block in a list block", "single", nil, []any{"outer", 1, "inner", 0, "a"}, "/outer/1/inner/a"},
	{"a group block in a list block", "group", nil, []any{"outer", 1, "inner", 0, "a"}, "/outer/1/inner/a"},
	{"a map block in a list block", "map", nil, []any{"outer", 1, "inner", 0, "a"}, "/outer/1/inner"},
	{"a list block in a list block", "list", nil, []any{"outer", 1, "inner", 0, "a"}, "/outer/1/inner/0/a"},
	{"a list attribute", "list", typed(cty.List(cty.String)), []any{"outer", 1, "inner", 0, "a", 2}, "/outer/1/inner/0/a/2"},
	{"a set attribute", "list", typed(cty.Set(cty.String)), []any{"outer", 1, "inner", 0, "a", 2}, "/outer/1/inner/0/a"},
	{"a set in a list attribute", "list", typed(cty.List(cty.Set(cty.String))), []any{"outer", 1, "inner", 0, "a", 1, 0}, "/outer/1/inner/0/a/1"},
	{"a set in a map attribute", "list", typed(cty.Map(cty.Set(cty.String))), []any{"outer", 1, "inner", 0, "a", "k", 0}, "/outer/1/inner/0/a/k"},
	{"a set in an object attribute", "list", typed(cty.Object(map[string]cty.Type{"s": cty.Set(cty.String), "l": cty.List(cty.String)})), []any{"outer", 1, "inner", 0, "a", "s", 0}, "/outer/1/inner/0/a/s"},
	{"a list in an object attribute", "list", typed(cty.Object(map[string]cty.Type{"s": cty.Set(cty.String), "l": cty.List(cty.String)})), []any{"outer", 1, "inner", 0, "a", "l", 0}, "/outer/1/inner/0/a/l/0"},
	{"a set nested attribute", "list", &schema.Attribute{Nested: &wire.Nested{Nesting: "set", Attributes: map[string]*schema.Attribute{"b": typed(cty.String)}}}, []any{"outer", 1, "inner", 0, "a", 0, "b"}, "/outer/1/inner/0/a"},
	{"a list nested attribute", "list", &schema.Attribute{Nested: &wire.Nested{Nesting: "list", Attributes: map[string]*schema.Attribute{"b": typed(cty.Set(cty.String))}}}, []any{"outer", 1, "inner", 0, "a", 0, "b", 0}, "/outer/1/inner/0/a/0/b"},
}

// TestPathPointer checks each row against a block with a list block outer, whose
// block inner has the row's nesting and an attribute a.
func TestPathPointer(t *testing.T) {
	for _, row := range pointerRows {
		attr := row.attr
		if attr == nil {
			attr = typed(cty.String)
		}
		inner := &schema.NestedBlock{Nesting: row.nesting, Block: &schema.Block{Attributes: map[string]*schema.Attribute{"a": attr}}}
		outer := &schema.NestedBlock{Nesting: "list", Block: &schema.Block{Blocks: map[string]*schema.NestedBlock{"inner": inner}}}
		block := &schema.Block{Blocks: map[string]*schema.NestedBlock{"outer": outer}}
		if got, _ := pathPointer(block, row.path); got != row.pointer {
			t.Errorf("%s: %v is at %s, want %s", row.name, row.path, got, row.pointer)
		}
	}
}

func typed(t cty.Type) *schema.Attribute {
	return &schema.Attribute{Type: &t}
}

// jsonNode is a value of a JSON document, read with the tokens of
// encoding/json: the line of its key, or of its start for an element or the
// document, and its members or elements.
type jsonNode struct {
	line    int
	members map[string]*jsonNode
	elems   []*jsonNode
}

// readJSON reads data into its nodes.
func readJSON(t *testing.T, data []byte) *jsonNode {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	lineAt := func(off int64) int { return bytes.Count(data[:off], []byte("\n")) + 1 }
	start := func() int64 {
		off := dec.InputOffset()
		for off < int64(len(data)) && strings.IndexByte(" \t\r\n,:", data[off]) >= 0 {
			off++
		}
		return off
	}
	var read func(line int) *jsonNode
	read = func(line int) *jsonNode {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		n := &jsonNode{line: line}
		switch tok {
		case json.Delim('{'):
			n.members = map[string]*jsonNode{}
			for dec.More() {
				keyLine := lineAt(start())
				key, err := dec.Token()
				if err != nil {
					t.Fatal(err)
				}
				n.members[key.(string)] = read(keyLine)
			}
			_, err = dec.Token()
		case json.Delim('['):
			for dec.More() {
				n.elems = append(n.elems, read(lineAt(start())))
			}
			_, err = dec.Token()
		}
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	return read(1)
}

// childOf is attribute or key name of v, or cty.NilVal.
func childOf(v cty.Value, name string) cty.Value {
	switch {
	case v == cty.NilVal || !v.IsKnown() || v.IsNull():
	case v.Type().IsObjectType() && v.Type().HasAttribute(name):
		return v.GetAttr(name)
	case v.Type().IsMapType() && v.HasIndex(cty.StringVal(name)).True():
		return v.Index(cty.StringVal(name))
	}
	return cty.NilVal
}

// TestLinesOfProvisioners locates the provisioners of 12/PL_provisioners,
// which the plan has in the configuration of the instance's block only: the
// provisioners, one by its index, an argument by its expression, and the
// connection of one, which the plan does not show, on the provisioner.
func TestLinesOfProvisioners(t *testing.T) {
	test.RequireConformancePlans(t)
	data, err := os.ReadFile(filepath.Join(conformanceDir, "12", "PL_provisioners", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	var box *unit.Instance
	for _, inst := range u.Instances {
		if inst.Addr.String() == "terraform_data.box" {
			box = inst
		}
	}
	if box == nil {
		t.Fatal("no terraform_data.box")
	}
	doc := readJSON(t, data)
	block := doc.members["configuration"].members["root_module"].members["resources"].elems[0]
	provisioners := block.members["provisioners"]
	rows := []struct {
		path []any
		want int
	}{
		{[]any{"provisioner"}, provisioners.line},
		{[]any{"provisioner", 1}, provisioners.elems[1].line},
		{[]any{"provisioner", 0, "inline"}, provisioners.elems[0].members["expressions"].members["inline"].line},
		{[]any{"provisioner", 1, "destination"}, provisioners.elems[1].members["expressions"].members["destination"].line},
		{[]any{"provisioner", 0, "connection", 0, "host"}, provisioners.elems[0].line},
	}
	targets := make([]Target, len(rows))
	for i, r := range rows {
		targets[i] = Target{Instance: box, Path: r.path}
	}
	lines, err := Lines(data, targets)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range rows {
		if lines[i] != r.want {
			t.Errorf("%s is on line %d, want %d", unit.PathKey(r.path), lines[i], r.want)
		}
	}
}
