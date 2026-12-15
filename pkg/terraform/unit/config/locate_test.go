/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// elem is a step of a locate row's path into the element of a set whose
// attribute name is value: the payload orders a set as cty does, which a row
// cannot spell.
type elem struct {
	name  string
	value cty.Value
}

// locateRow is a root module, by file name, an address and a payload path of
// its instance, and the file and line Locate must give.
type locateRow struct {
	name  string
	files map[string]string
	addr  string
	path  []any
	want  string
}

const lifecycle = `resource "aws_s3_bucket_lifecycle_configuration" "x" {
  bucket = "b"
  rule {
    id     = "a"
    status = "Enabled"
  }
  rule {
    id = "b"

    status = "Disabled"
  }
}`

// encodedPolicy writes a policy as jsonencode of constructors.
const encodedPolicy = `resource "aws_iam_policy" "x" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Deny"
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Effect = "Allow"
        Action = "s3:*"
        Principal = {
          AWS = "*"
        }
      },
    ]
  })
}`

// provisioned is an instance with a connection and provisioners, which no
// schema has.
const provisioned = `resource "aws_instance" "x" {
  ami           = "ami-1"
  instance_type = "t3.micro"

  connection {
    host = "h"
  }

  provisioner "file" {
    destination = "/tmp/a"
  }

  provisioner "remote-exec" {
    inline = ["echo"]
    connection {
      user = "u"
    }
  }
}`

// locateRows are what TestLocateCorpus does not show: a path past a leaf, a
// key no case writes, keys written twice, the blocks of a set, which its
// source reading cannot tell apart, override files, which no case has, and
// a JSON declaration that does not write the path.
var locateRows = []locateRow{
	{
		name: "a list of blocks named without an index is on the line of its first block",
		files: map[string]string{"main.tf": "resource \"aws_security_group\" \"x\" {\n  name = \"a\"\n  ingress {\n    from_port = 443\n    to_port   = 443\n    protocol  = \"tcp\"\n  }\n" +
			"  ingress {\n    from_port = 80\n    to_port   = 80\n    protocol  = \"tcp\"\n  }\n}"},
		addr: "aws_security_group.x", path: []any{"ingress", "cidr_blocks"}, want: "main.tf:3",
	},
	{
		name:  "the connection of a resource is on the line of its block",
		files: map[string]string{"main.tf": provisioned},
		addr:  "aws_instance.x", path: []any{"connection"}, want: "main.tf:5",
	},
	{
		name:  "a key of a condition, read in lower case, is on the line of its key",
		files: map[string]string{"main.tf": encodedPolicy},
		addr:  "aws_iam_policy.x", path: []any{"policy_doc", "Statement", 0, "Condition", "Bool", "aws:securetransport"}, want: "main.tf:7",
	},
	{
		name: "a statement of a heredoc policy after a directive that strips the white space after it is on its line",
		files: map[string]string{"main.tf": `resource "aws_iam_policy" "x" {
  policy = <<EOF
{"Statement": [
%{for a in ["s3:GetObject", "s3:PutObject"]~}
  {"Effect": "Allow", "Action": "${a}"},
%{endfor~}
  {"Effect": "Deny", "Action": "*"}
]}
EOF
}`},
		addr: "aws_iam_policy.x", path: []any{"policy", "Statement", 2, "Effect"}, want: "main.tf:7",
	},
}

// TestLocateRows decodes the root module of each row and locates its path.
func TestLocateRows(t *testing.T) {
	for _, row := range locateRows {
		t.Run(row.name, func(t *testing.T) {
			_, inst := decodeRowInstance(t, row.files, row.addr)
			var got string
			for i, q := range rowPaths(t, inst, row.path) {
				r := Locate(inst, q)
				if i > 0 {
					got += "|"
				}
				got += fmt.Sprintf("%s:%d", filepath.Base(r.Filename), r.Start.Line)
			}
			if got != row.want {
				t.Errorf("got %s, want %s", got, row.want)
			}
		})
	}
}

// decodeRowInstance decodes the root module of files, by name, in a new
// directory, and returns its unit and the instance at addr.
func decodeRowInstance(t *testing.T, files map[string]string, addr string) (*unit.Unit, *unit.Instance) {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u, _, err := Decode(context.Background(), vfs.DiskFS{}, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, inst := range u.Instances {
		if inst.Addr.String() == addr {
			return u, inst
		}
	}
	t.Fatalf("no instance %s", addr)
	return nil, nil
}

// rowPaths is the payload paths of inst that path, a path of a row, stands
// for: a set step stands for each element with its value.
func rowPaths(t *testing.T, inst *unit.Instance, path []any) [][]any {
	t.Helper()
	paths := [][]any{nil}
	var p cty.Path
	for _, step := range path {
		e, ok := step.(elem)
		if !ok {
			for i := range paths {
				paths[i] = append(paths[i], step)
			}
			if s, ok := step.(string); ok {
				p = p.GetAttr(s)
			}
			continue
		}
		set, err := p.Apply(inst.Value)
		if err != nil {
			t.Fatal(err)
		}
		var next [][]any
		for j, x := range set.AsValueSlice() {
			if x.GetAttr(e.name).RawEquals(e.value) {
				for _, q := range paths {
					next = append(next, append(append([]any{}, q...), j))
				}
			}
		}
		paths = next
	}
	return paths
}

// TestLocateCorpus locates every leaf of every instance of each root module of
// testdata/conformance: the range must be in the file of the block that
// declares the instance, inside the block, or in an override file beside it,
// and start on the line of the deepest step of the path the source writes, as
// sourceLine reads it apart from the decoder. So must each value of a JSON
// document an argument writes as jsonencode or as a heredoc, as
// documentLines reads it. The JSON twin of a case must
// locate each leaf at the same step, in its own file, on the line of that
// step's key.
func TestLocateCorpus(t *testing.T) {
	checked := 0
	for _, root := range corpusRoots(t) {
		t.Run(root.name, func(t *testing.T) {
			u := decodeCorpusRoot(t, root.dir)
			src := sources{}
			for _, inst := range u.Instances {
				for _, path := range payloadLeaves(inst) {
					r := Locate(inst, path)
					where := fmt.Sprintf("%s %s at %s:%d", inst.Addr, unit.PathKey(path), filepath.Base(r.Filename), r.Start.Line)
					if !inside(r, inst.Origin.Range) {
						t.Errorf("%s: not in the block %s of the instance", where, inst.Origin.Range)
					}
					if file, line, ok := src.line(t, inst, path); ok && (file != r.Filename || line != r.Start.Line) {
						t.Errorf("%s: the source writes it at %s:%d", where, filepath.Base(file), line)
					}
				}
				for _, d := range src.documentLines(t, inst) {
					if r := Locate(inst, d.path); r.Start.Line != d.line {
						t.Errorf("%s %s at line %d: the document writes it at line %d", inst.Addr, unit.PathKey(d.path), r.Start.Line, d.line)
					}
					checked++
				}
			}
			if root.twin != "" {
				locateTwin(t, u, root.dir, decodeCorpusRoot(t, root.twin), root.twin)
			}
		})
	}
	if checked == 0 {
		t.Error("no value of a JSON document of the corpus was located")
	}
}

// locateTwin checks that twin, the unit of the JSON twin of the root module of
// u, locates each leaf of each instance of u at the same step, in the twin's
// own file, on the line that holds the key of that step.
func locateTwin(t *testing.T, u *unit.Unit, root string, twin *unit.Unit, twinRoot string) {
	t.Helper()
	byAddr := map[string]*unit.Instance{}
	for _, inst := range twin.Instances {
		byAddr[inst.Addr.String()] = inst
	}
	lines := map[string][]string{}
	for _, inst := range u.Instances {
		j, ok := byAddr[inst.Addr.String()]
		if !ok {
			t.Errorf("%s: the twin has no such instance", inst.Addr)
			continue
		}
		for _, path := range payloadLeaves(inst) {
			r, n := Locate(inst, path), writtenSteps(inst, path)
			jr, jn := Locate(j, path), writtenSteps(j, path)
			where := fmt.Sprintf("%s %s", inst.Addr, unit.PathKey(path))
			if rel(root, r.Filename) != rel(twinRoot, jr.Filename) || n != jn && !(jn < n && strings.HasPrefix(jsonValue(jr), `"${`)) && !(jn == n+1 && jsonValue(jr) == "null") {
				t.Errorf("%s: at %s, %d steps; the twin's at %s, %d steps", where, filepath.Base(r.Filename), n, filepath.Base(jr.Filename), jn)
				continue
			}
			if !tfpath.IsJSONConfig(jr.Filename) || jn == 0 {
				continue
			}
			name, ok := path[jn-1].(string)
			if !ok {
				continue
			}
			if lines[jr.Filename] == nil {
				data, err := os.ReadFile(jr.Filename)
				if err != nil {
					t.Fatal(err)
				}
				lines[jr.Filename] = strings.Split(string(data), "\n")
			}
			key, _ := json.Marshal(name)
			if l := lines[jr.Filename]; jr.Start.Line < 1 || jr.Start.Line > len(l) || !strings.Contains(l[jr.Start.Line-1], string(key)+":") {
				t.Errorf("%s: the twin's line %d does not hold the key %s", where, jr.Start.Line, key)
			}
		}
	}
}

// rel is file relative to the directory of a root module, its main.tf
// named as its twin is.
func rel(root, file string) string {
	abs, _ := filepath.Abs(root)
	r, _ := filepath.Rel(abs, file)
	if r == "main.tf" {
		return "main.tf.json"
	}
	return r
}

// jsonValue is the value r writes, the range of an argument or
// an item of a JSON file: a string that starts with "${ when the twin writes a template, as it writes
// an expression that is no constant, so what is in it is not written as JSON,
// and null where the twin writes a null an HCL block leaves out.
func jsonValue(r hcl.Range) string {
	data, err := os.ReadFile(r.Filename)
	if err != nil || r.End.Byte > len(data) {
		return ""
	}
	_, value, _ := strings.Cut(string(data[r.Start.Byte:r.End.Byte]), ":")
	return strings.TrimSpace(value)
}

// writtenSteps is the number of steps of path, a payload path of inst, up to
// the deepest one the configuration writes.
func writtenSteps(inst *unit.Instance, path []any) int {
	for n := len(path); n > 0; n-- {
		if _, ok := inst.Origin.Ranges[unit.PathKey(path[:n])]; ok {
			return n
		}
	}
	return 0
}

// inside reports whether r is inside block, or in an override file of its
// directory. The end of a block of a JSON file is not checked: the decoder
// ends it at the brace that opens it.
func inside(r, block hcl.Range) bool {
	if tfpath.IsOverrideFile(r.Filename) && filepath.Dir(r.Filename) == filepath.Dir(block.Filename) {
		return true
	}
	before := func(a, b hcl.Pos) bool { return a.Line < b.Line || a.Line == b.Line && a.Column <= b.Column }
	return r.Filename == block.Filename && before(block.Start, r.Start) && (tfpath.IsJSONConfig(r.Filename) || before(r.End, block.End))
}

// corpusRoot is the root module of a case of testdata/conformance, and the
// directory its JSON twin is staged in, if it has one.
type corpusRoot struct {
	name, dir, twin string
}

// corpusRoots lists the root module of every case of testdata/conformance.
func corpusRoots(t *testing.T) []corpusRoot {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(conformanceDir, "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var roots []corpusRoot
	for _, dir := range dirs {
		hcl, _ := filepath.Glob(filepath.Join(dir, "*.tf"))
		js, _ := filepath.Glob(filepath.Join(dir, "*.tf.json"))
		if len(hcl)+len(js) == 0 {
			continue
		}
		root := corpusRoot{name: strings.TrimPrefix(dir, conformanceDir+"/"), dir: dir}
		if _, err := os.Stat(filepath.Join(dir, twinFile)); err == nil {
			root.twin = stageTwin(t, dir)
		}
		roots = append(roots, root)
	}
	if len(roots) == 0 {
		t.Fatal("no conformance cases")
	}
	return roots
}

// decodeCorpusRoot decodes the root module in dir.
func decodeCorpusRoot(t *testing.T, dir string) *unit.Unit {
	t.Helper()
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := Decode(context.Background(), vfs.DiskFS{}, abs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// payloadLeaves lists the payload path of each leaf of the value of inst: a
// primitive, null or unknown value, or an empty collection. A single block is
// a list of one in the payload, and a set is in cty's order.
func payloadLeaves(inst *unit.Instance) [][]any {
	var block *schema.Block
	if r, ok := schema.LookupType(inst.Addr.TypeKey()); ok {
		block = r.Block
	}
	var out [][]any
	walkLeaves(inst.Value, block, nil, func(path []any, _ cty.Value) {
		out = append(out, slices.Clone(path))
	})
	return out
}

// walkLeaves calls leaf with the payload path of each leaf of v, at path, a
// value of block b, or of an attribute when b is nil.
func walkLeaves(v cty.Value, b *schema.Block, path []any, leaf func([]any, cty.Value)) {
	t := v.Type()
	switch {
	case !v.IsKnown() || v.IsNull() || t.IsPrimitiveType() || v.LengthInt() == 0:
		leaf(path, v)
	case t.IsObjectType() || t.IsMapType():
		var names []string
		for it := v.ElementIterator(); it.Next(); {
			k, _ := it.Element()
			names = append(names, k.AsString())
		}
		sort.Strings(names)
		for _, name := range names {
			e := childValue(v, name)
			at := append(slices.Clip(path), name)
			nb, isBlock := schema.NestedBlockOf(b, name)
			switch {
			case !isBlock:
				walkLeaves(e, nil, at, leaf)
			case e.IsKnown() && !e.IsNull() && e.Type().IsObjectType() && nb.Nesting != "map":
				walkLeaves(e, nb.Block, append(at, 0), leaf)
			case e.IsKnown() && !e.IsNull() && e.LengthInt() > 0:
				for i, x := range elements(e) {
					walkLeaves(x, nb.Block, append(slices.Clip(at), i), leaf)
				}
			default:
				leaf(at, e)
			}
		}
	default:
		for i, x := range elements(v) {
			walkLeaves(x, b, append(slices.Clip(path), i), leaf)
		}
	}
}

// elements are the elements of v, a known collection, a map's and a map
// block's in the order of their keys.
func elements(v cty.Value) []cty.Value {
	var out []cty.Value
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		out = append(out, e)
	}
	return out
}

// sources reads the HCL files of instances again, with hclsyntax, apart from
// the decoder, each once.
type sources map[string]*hclsyntax.Body

// line returns the file and line of the deepest step of path, a payload path
// of inst, that the HCL source of inst writes: an argument, an item of an
// object constructor, an element of a tuple constructor or a block, the last
// one an override file writes for an argument or a type of blocks of the
// instance's block. ok is false where the source alone does not say which
// block writes a step: blocks of a set, which the payload orders as cty does,
// and blocks dynamic blocks generate beside others; and for a JSON file.
func (s sources) line(t *testing.T, inst *unit.Instance, path []any) (file string, line int, ok bool) {
	t.Helper()
	o := inst.Origin.Range
	if tfpath.IsJSONConfig(o.Filename) {
		return "", 0, false
	}
	var bodies []*hclsyntax.Body
	decl := s.decl(t, inst)
	bodies = append(bodies, decl.Body)
	overrides, _ := filepath.Glob(filepath.Join(filepath.Dir(o.Filename), "*.tf"))
	for _, f := range overrides {
		if !tfpath.IsOverrideFile(f) {
			continue
		}
		for _, blk := range s.body(t, f).Blocks {
			if blk.Type == decl.Type && slices.Equal(blk.Labels, decl.Labels) {
				bodies = append(bodies, blk.Body)
			}
		}
	}
	var block *schema.Block
	if r, ok := schema.LookupType(inst.Addr.TypeKey()); ok {
		block = r.Block
	}
	at := srcLine{o.Filename, decl.TypeRange.Start.Line}
	if inst.Addr.Declaration() {
		// A declaration writes its arguments only, not what is in them.
		path = path[:min(len(path), 1)]
	}
	at, ok = at.body(bodies, block, inst.Value, path)
	return at.file, at.line, ok
}

// decl is the block that declares inst, in an HCL file.
func (s sources) decl(t *testing.T, inst *unit.Instance) *hclsyntax.Block {
	t.Helper()
	o := inst.Origin.Range
	for _, blk := range s.body(t, o.Filename).Blocks {
		if blk.TypeRange.Start.Line == o.Start.Line && blk.TypeRange.Start.Column == o.Start.Column {
			return blk
		}
	}
	t.Fatalf("%s: no block at %s", inst.Addr, o)
	return nil
}

// docLine is a path of the payload into a JSON document an attribute holds,
// and the line of the source that writes the deepest step of it.
type docLine struct {
	path []any
	line int
}

// documentLines reads again, apart from the decoder, where the HCL block of
// inst writes each value of the JSON documents its arguments hold: in the
// argument of jsonencode, each item of an object constructor on the line of
// its key and each element of a tuple constructor on its line, as line reads
// them, for each leaf of the document the unit has; in a heredoc, each key and
// element of its text, which encoding/json reads with the source of its
// interpolations in place, on its line of the file. A heredoc that is no JSON
// that way has none, and the last of the items of a key holds it.
func (s sources) documentLines(t *testing.T, inst *unit.Instance) []docLine {
	t.Helper()
	o := inst.Origin.Range
	if tfpath.IsJSONConfig(o.Filename) || inst.Addr.Declaration() {
		return nil
	}
	data, err := os.ReadFile(o.Filename)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]int{}
	var out []docLine
	add := func(path []any, line int) {
		key := unit.PathKey(path)
		if i, ok := byPath[key]; ok {
			out[i].line = line
			return
		}
		byPath[key] = len(out)
		out = append(out, docLine{path, line})
	}
	for name, a := range s.decl(t, inst).Body.Attributes {
		switch x := a.Expr.(type) {
		case *hclsyntax.FunctionCallExpr:
			v := encodedDocument(inst, name)
			if x.Name != "jsonencode" || len(x.Args) != 1 || v == cty.NilVal {
				continue
			}
			walkLeaves(v, nil, nil, func(p []any, _ cty.Value) {
				if at, ok := at(a.SrcRange).expr(x.Args[0], v, p); ok && len(p) > 0 {
					add(append([]any{name}, p...), at.line)
				}
			})
		case *hclsyntax.TemplateExpr:
			raw := x.Range().SliceBytes(data)
			first, last := bytes.IndexByte(raw, '\n'), bytes.LastIndexByte(raw, '\n')
			if !bytes.HasPrefix(raw, []byte("<<")) || first < 0 || last <= first {
				continue
			}
			text := raw[first+1 : last+1]
			for _, k := range jsonOffsets(text) {
				add(append([]any{name}, k.path...), x.Range().Start.Line+1+bytes.Count(text[:k.off], []byte("\n")))
			}
		}
	}
	return out
}

// encodedDocument is the value the argument name of inst is jsonencode of:
// the document the unit has for an unknown string, else the JSON of a known
// one, or cty.NilVal.
func encodedDocument(inst *unit.Instance, name string) cty.Value {
	if v, ok := inst.Encoded[name]; ok {
		return v
	}
	v := childValue(inst.Value, name)
	if !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return cty.NilVal
	}
	typ, err := ctyjson.ImpliedType([]byte(v.AsString()))
	if err != nil {
		return cty.NilVal
	}
	doc, err := ctyjson.Unmarshal([]byte(v.AsString()), typ)
	if err != nil {
		return cty.NilVal
	}
	return doc
}

// jsonOffset is a path of a JSON text and the offset of the key or element
// that writes it.
type jsonOffset struct {
	path []any
	off  int
}

// jsonOffsets lists the path of each key and element of the JSON text, with
// its offset, or nothing when text is not one JSON value.
func jsonOffsets(text []byte) []jsonOffset {
	dec := json.NewDecoder(bytes.NewReader(text))
	start := func() int {
		o := int(dec.InputOffset())
		for o < len(text) && strings.ContainsRune(" \t\r\n,:", rune(text[o])) {
			o++
		}
		return o
	}
	var out []jsonOffset
	var value func(path []any) bool
	value = func(path []any) bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return true
		}
		for i := 0; dec.More(); i++ {
			p, off := append(slices.Clone(path), i), start()
			if d == '{' {
				k, err := dec.Token()
				if err != nil {
					return false
				}
				p[len(p)-1] = k
			}
			out = append(out, jsonOffset{p, off})
			if !value(p) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	if !value(nil) || dec.More() {
		return nil
	}
	return out
}

// body is the file body of file, parsed.
func (s sources) body(t *testing.T, file string) *hclsyntax.Body {
	t.Helper()
	if b, ok := s[file]; ok {
		return b
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	f, diags := hclsyntax.ParseConfig(data, file, hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatalf("%s: %s", file, diags)
	}
	s[file] = f.Body.(*hclsyntax.Body)
	return s[file]
}

// srcLine is a line of a file, where a step is written.
type srcLine struct {
	file string
	line int
}

func at(r hcl.Range) srcLine { return srcLine{r.Filename, r.Start.Line} }

// body returns where the deepest step of path that bodies write is, starting
// at p: bodies write the value v of block b, and the last of them that writes
// the first step holds it, as an override file's block replaces the
// arguments and the blocks of a type of the one it overrides.
func (p srcLine) body(bodies []*hclsyntax.Body, b *schema.Block, v cty.Value, path []any) (srcLine, bool) {
	if len(path) == 0 {
		return p, true
	}
	name, ok := path[0].(string)
	if !ok {
		return p, false
	}
	for i := len(bodies) - 1; i >= 0; i-- {
		if a, ok := bodies[i].Attributes[name]; ok {
			return at(a.SrcRange).expr(a.Expr, childValue(v, name), path[1:])
		}
		var static, dynamic []*hclsyntax.Block
		for _, blk := range bodies[i].Blocks {
			switch {
			case blk.Type == name:
				static = append(static, blk)
			case blk.Type == "dynamic" && len(blk.Labels) == 1 && blk.Labels[0] == name:
				dynamic = append(dynamic, blk)
			}
		}
		if len(static)+len(dynamic) > 0 {
			return p.blocks(static, dynamic, b, name, childValue(v, name), path[1:])
		}
	}
	return p, true
}

// blocks returns where the deepest step of path is, path being in the value v
// of the static and dynamic blocks of type name of a body of block b.
func (p srcLine) blocks(static, dynamic []*hclsyntax.Block, b *schema.Block, name string, v cty.Value, path []any) (srcLine, bool) {
	i, ok := 0, false
	if len(path) > 0 {
		i, ok = path[0].(int)
	}
	if !ok {
		// A step with no index after it is on the first block written.
		first := slices.MinFunc(append(slices.Clip(static), dynamic...), func(x, y *hclsyntax.Block) int {
			return x.TypeRange.Start.Byte - y.TypeRange.Start.Byte
		})
		return at(first.TypeRange), true
	}
	if !v.IsKnown() || v.IsNull() {
		return p, false
	}
	nb, isBlock := schema.NestedBlockOf(b, name)
	var set bool
	var elem *schema.Block
	if isBlock {
		set, elem = nb.Nesting == "set", nb.Block
	} else if a := b.Attributes[name]; a != nil {
		set = a.ImpliedType().IsSetType()
	}
	var e cty.Value
	if v.Type().IsObjectType() {
		e = v
	} else if xs := elements(v); i < len(xs) {
		e = xs[i]
	}
	var blk *hclsyntax.Block
	var body *hclsyntax.Body
	switch {
	case len(dynamic) == 0 && i < len(static) && (!set || len(static) == 1 && v.LengthInt() == 1):
		blk, body = static[i], static[i].Body
	case len(static) == 0 && len(dynamic) == 1:
		blk = dynamic[0]
		for _, c := range blk.Body.Blocks {
			if c.Type == "content" {
				body = c.Body
			}
		}
	default:
		return p, false
	}
	p = at(blk.TypeRange)
	if body == nil || e == cty.NilVal {
		return p, true
	}
	if !isBlock {
		// An attribute of objects written as blocks writes the arguments of
		// each.
		return p.body([]*hclsyntax.Body{body}, nil, e, path[1:min(len(path), 2)])
	}
	return p.body([]*hclsyntax.Body{body}, elem, e, path[1:])
}

// expr returns where the deepest step of path is in x, an expression whose
// value is v: an item of an object constructor, the last one whose key it
// is, or an element of a tuple constructor of a list or tuple.
func (p srcLine) expr(x hclsyntax.Expression, v cty.Value, path []any) (srcLine, bool) {
	for {
		paren, ok := x.(*hclsyntax.ParenthesesExpr)
		if !ok {
			break
		}
		x = paren.Expression
	}
	if len(path) == 0 || !v.IsKnown() || v.IsNull() {
		return p, true
	}
	t := v.Type()
	switch x := x.(type) {
	case *hclsyntax.ObjectConsExpr:
		name, ok := path[0].(string)
		if !ok || !t.IsObjectType() && !t.IsMapType() {
			return p, true
		}
		for j := len(x.Items) - 1; j >= 0; j-- {
			item := x.Items[j]
			key, ok := literalKey(item.KeyExpr)
			if !ok {
				return p, false
			}
			if key == name {
				return at(item.KeyExpr.Range()).expr(item.ValueExpr, childValue(v, name), path[1:])
			}
		}
	case *hclsyntax.TupleConsExpr:
		i, ok := path[0].(int)
		if !ok || !t.IsListType() && !t.IsTupleType() || i >= len(x.Exprs) {
			return p, true
		}
		return at(x.Exprs[i].Range()).expr(x.Exprs[i], elements(v)[i], path[1:])
	}
	return p, true
}

// literalKey is the key an item of an object constructor writes, if it is a
// name or an expression of no variables.
func literalKey(k hclsyntax.Expression) (string, bool) {
	if kw := hcl.ExprAsKeyword(k); kw != "" {
		return kw, true
	}
	if len(k.Variables()) > 0 {
		return "", false
	}
	v, diags := k.Value(nil)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

// childValue is attribute or key name of v, or an unknown value when v has
// none.
func childValue(v cty.Value, name string) cty.Value {
	switch {
	case !v.IsKnown() || v.IsNull():
	case v.Type().IsObjectType() && v.Type().HasAttribute(name):
		return v.GetAttr(name)
	case v.Type().IsMapType() && v.HasIndex(cty.StringVal(name)).True():
		return v.Index(cty.StringVal(name))
	}
	return cty.DynamicVal
}

// fixRow is a root module, by file name, an address, a payload path of its
// instance and a fix of data.datadog.output there, with what the files the
// edit changes hold once it is applied, by name, or the reason Fix refuses it.
type fixRow struct {
	name  string
	files map[string]string
	addr  string
	path  []any
	fix   map[string]any
	want  map[string]string
	no    string
}

func set(v any) map[string]any { return map[string]any{"op": "set", "value": v} }

var remove = map[string]any{"op": "remove"}

const acl = "resource \"aws_s3_bucket_acl\" \"x\" {\n  bucket = \"b\"\n  acl    = \"public-read\"\n}\n"

// fixRows are what TestFixRoundTrip does not show: the text an edit writes,
// which the round trip checks only parses and decodes as it should, a value
// of another type than the schema's, blocks written on one line, override
// files, which no case has, and the reason of each refusal.
var fixRows = []fixRow{
	{
		name:  "set adds an attribute to a block written on one line",
		files: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {}\n"},
		addr:  "terraform_data.x", path: []any{"input"}, fix: set("a"),
		want: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {\n  input = \"a\"\n}\n"},
	},
	{
		name:  "set adds an attribute to a nested block written on one line with an argument",
		files: map[string]string{"main.tf": "resource \"aws_security_group\" \"x\" {\n  timeouts { create = \"1m\" }\n}\n"},
		addr:  "aws_security_group.x", path: []any{"timeouts", 0, "delete"}, fix: set("2m"),
		want: map[string]string{"main.tf": "resource \"aws_security_group\" \"x\" {\n  timeouts {\n    create = \"1m\"\n    delete = \"2m\"\n  }\n}\n"},
	},
	{
		name: "remove deletes the lines of an attribute",
		files: map[string]string{"main.tf": "resource \"aws_s3_bucket_acl\" \"x\" {\n  bucket                = \"b\"\n" +
			"  expected_bucket_owner = \"1\"\n  acl                   = \"private\"\n}\n"},
		addr: "aws_s3_bucket_acl.x", path: []any{"expected_bucket_owner"}, fix: remove,
		want: map[string]string{"main.tf": "resource \"aws_s3_bucket_acl\" \"x\" {\n  bucket                = \"b\"\n  acl                   = \"private\"\n}\n"},
	},
	{
		name:  "remove deletes the only element of a tuple and its comma",
		files: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {\n  input = [\"a\",]\n}\n"},
		addr:  "terraform_data.x", path: []any{"input", 0}, fix: remove,
		want: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {\n  input = []\n}\n"},
	},
	{
		name:  "add_block adds a block with its attributes and nested blocks",
		files: map[string]string{"main.tf": "resource \"aws_s3_bucket_lifecycle_configuration\" \"x\" {\n  bucket = \"b\"\n}\n"},
		addr:  "aws_s3_bucket_lifecycle_configuration.x", path: []any{"rule"},
		fix: map[string]any{"op": "add_block", "body": map[string]any{
			"id": "a", "status": "Enabled", "expiration": map[string]any{"days": json.Number("30")},
		}},
		want: map[string]string{"main.tf": "resource \"aws_s3_bucket_lifecycle_configuration\" \"x\" {\n  bucket = \"b\"\n" +
			"  rule {\n    id     = \"a\"\n    status = \"Enabled\"\n    expiration {\n      days = 30\n    }\n  }\n}\n"},
	},
	{
		name:  "set refuses a value read from the key of an instance",
		files: map[string]string{"main.tf": "resource \"aws_s3_bucket_acl\" \"x\" {\n  for_each = toset([\"public-read\"])\n  bucket   = \"b\"\n  acl      = each.key\n}\n"},
		addr:  `aws_s3_bucket_acl.x["public-read"]`, path: []any{"acl"}, fix: set("private"),
		no: "the value is read from other values",
	},
	{
		name:  "a variable declared twice makes every type a gap, which has no fix",
		files: map[string]string{"main.tf": acl, "a.tf": "variable \"v\" {}\n", "b.tf": "variable \"v\" {}\n"},
		addr:  "aws_s3_bucket_acl.x", path: []any{"acl"}, fix: set("private"),
		no: "the values of aws_s3_bucket_acl may not be what Terraform plans",
	},
	{
		name: "a value read from a sensitive variable has no fix",
		files: map[string]string{"main.tf": "variable \"t\" {\n  sensitive = true\n  default   = \"a\"\n}\n\n" +
			"resource \"aws_s3_bucket\" \"x\" {\n  tags = {\n    a = var.t\n  }\n}\n"},
		addr: "aws_s3_bucket.x", path: []any{"tags"}, fix: set(map[string]any{"a": "b"}),
		no: "the path is sensitive",
	},
	{
		name:  "a meta-argument has no fix",
		files: map[string]string{"main.tf": "resource \"aws_s3_bucket_acl\" \"x\" {\n  count  = 1\n  bucket = \"b\"\n}\n"},
		addr:  "aws_s3_bucket_acl.x[0]", path: []any{"count"}, fix: set(0),
		no: "the path is not in the schema of aws_s3_bucket_acl",
	},
	{
		name: "remove refuses an attribute an override file writes, which would bring back the declaration's",
		files: map[string]string{
			"main.tf":     "resource \"aws_s3_bucket_acl\" \"x\" {\n  bucket                = \"b\"\n  expected_bucket_owner = \"1\"\n}\n",
			"override.tf": "resource \"aws_s3_bucket_acl\" \"x\" {\n  expected_bucket_owner = \"2\"\n}\n",
		},
		addr: "aws_s3_bucket_acl.x", path: []any{"expected_bucket_owner"}, fix: remove,
		no: "an override file writes expected_bucket_owner",
	},
	{
		name:  "add_block refuses a block the configuration writes",
		files: map[string]string{"main.tf": lifecycle},
		addr:  "aws_s3_bucket_lifecycle_configuration.x", path: []any{"rule"},
		fix: map[string]any{"op": "add_block", "body": map[string]any{"id": "c", "status": "Enabled"}},
		no:  "the configuration writes",
	},
	{
		name:  "set refuses a block",
		files: map[string]string{"main.tf": lifecycle},
		addr:  "aws_s3_bucket_lifecycle_configuration.x", path: []any{"rule", 0}, fix: set(map[string]any{"id": "a"}),
		no: "a block is set by its attributes",
	},
}

// TestFixRows decodes the root module of each row, applies the edit Fix
// gives for its fix and compares what the edited files hold, or the reason
// Fix refuses it.
func TestFixRows(t *testing.T) {
	for _, row := range fixRows {
		t.Run(row.name, func(t *testing.T) {
			u, inst := decodeRowInstance(t, row.files, row.addr)
			paths := rowPaths(t, inst, row.path)
			if len(paths) != 1 {
				t.Fatalf("%d paths", len(paths))
			}
			src := func(file string) ([]byte, bool) {
				data, err := os.ReadFile(file)
				return data, err == nil
			}
			edit, err := Fix(u, inst, paths[0], row.fix, src)
			if row.no != "" {
				if !errors.Is(err, ErrNoFix) || !strings.Contains(err.Error(), row.no) {
					t.Fatalf("got %v, want no fix: %s", err, row.no)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(edit.Range.Filename)
			if err != nil {
				t.Fatal(err)
			}
			got := string(data[:edit.Range.Start.Byte]) + edit.Text + string(data[edit.Range.End.Byte:])
			name := filepath.Base(edit.Range.Filename)
			if want, ok := row.want[name]; !ok || got != want {
				t.Errorf("%s: got\n%s\nwant\n%s", name, got, row.want[name])
			}
			if _, diags := hclsyntax.ParseConfig([]byte(got), name, hcl.InitialPos); diags.HasErrors() {
				t.Errorf("%s does not parse once edited: %s", name, diags)
			}
			// The line and the column, in bytes, are those of the offset.
			for _, p := range []hcl.Pos{edit.Range.Start, edit.Range.End} {
				before := string(data[:p.Byte])
				if line, col := strings.Count(before, "\n")+1, len(before)-strings.LastIndex(before, "\n"); p.Line != line || p.Column != col {
					t.Errorf("%#v is not at line %d, column %d", p, line, col)
				}
			}
		})
	}
}

// TestFixRoundTrip fixes each leaf of each instance of every root module of
// testdata/conformance, and of its JSON twin, in a copy of the root: set gives
// a known leaf of a primitive type, and a null one, another value of its
// type, a string with what HCL must escape and a number of more digits than
// a float has; remove deletes what writes a leaf; and add_block adds, empty,
// each block of the schema an instance does not write and whose attributes
// are all optional. Each edit must be at the lines and columns of its offsets
// and the file must parse once edited. The root decoded again must have, in
// the instance, the value set, the element removed, or what the configuration
// gives with nothing written there, and every other value as it was, as must
// every instance that reads none of the instance. A fix Fix refuses must wrap
// ErrNoFix, and no fix may change a file.
func TestFixRoundTrip(t *testing.T) {
	var applied sync.Map
	t.Cleanup(func() {
		// Each fix applies somewhere, so a Fix that refuses it everywhere fails.
		for _, op := range []string{"set", "remove", "add_block"} {
			if n, _ := applied.Load(op); n == nil {
				t.Errorf("no %s applies to the corpus", op)
			}
		}
	})
	for _, root := range corpusRoots(t) {
		forms := []corpusRoot{{name: root.name, dir: root.dir}}
		if root.twin != "" {
			forms = append(forms, corpusRoot{name: root.name + "/json", dir: root.twin})
		}
		for _, form := range forms {
			t.Run(form.name, func(t *testing.T) {
				t.Parallel()
				fixRoundTrip(t, form.dir, &applied)
			})
		}
	}
}

// copyFile copies the file from to to, making its directory.
func copyFile(from, to string) error {
	raw, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return os.WriteFile(to, raw, 0o600)
}

// fixRoundTrip runs TestFixRoundTrip on the root module in dir.
// applied records the ops of the fixes Fix applies.
func fixRoundTrip(t *testing.T, dir string, applied *sync.Map) {
	work := t.TempDir()
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		return copyFile(path, filepath.Join(work, rel))
	})
	if err != nil {
		t.Fatal(err)
	}
	r := roundTrip{t: t, dir: work, u: decodeCorpusRoot(t, work), files: map[string][]byte{}, applied: applied}
	for _, inst := range r.u.Instances {
		var block *schema.Block
		if res, ok := schema.LookupType(inst.Addr.TypeKey()); ok {
			block = res.Block
		}
		walkLeaves(inst.Value, block, nil, func(path []any, v cty.Value) {
			path = slices.Clone(path)
			if fix, want, ok := another(v); ok {
				r.check(inst, path, set(fix), func(*unit.Instance) cty.Value { return want })
			}
			if v.IsKnown() && !v.IsNull() {
				r.check(inst, path, remove, func(got *unit.Instance) cty.Value { return r.removed(inst.Addr.TypeKey(), path, got.Value) })
			}
		})
		if block == nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(block.Blocks)) {
			nb := block.Blocks[name]
			if nb.Nesting == "map" || writtenSteps(inst, []any{name, 0}) > 0 || slices.ContainsFunc(slices.Collect(maps.Values(nb.Block.Attributes)),
				func(a *schema.Attribute) bool { return a.Required }) {
				continue
			}
			r.check(inst, []any{name}, map[string]any{"op": "add_block", "body": map[string]any{}}, func(got *unit.Instance) cty.Value {
				if _, ok := got.Origin.Ranges[unit.PathKey([]any{name, 0})]; !ok {
					t.Errorf("%s: add_block %s writes no block", inst.Addr, name)
				}
				return got.Value.GetAttr(name)
			})
		}
	}
	for file, data := range r.files {
		if now, err := os.ReadFile(file); err != nil || !bytes.Equal(now, data) {
			t.Errorf("%s: a fix changed the file", file)
		}
	}
}

// roundTrip fixes the root module in dir, whose unit is u. files holds the
// content of each file a fix edited, as it was, and applied the ops of the
// fixes applied.
type roundTrip struct {
	t       *testing.T
	dir     string
	u       *unit.Unit
	files   map[string][]byte
	applied *sync.Map
}

// check applies fix at path of inst, decodes the root again, and compares the
// instance with inst whose value at path is want of the instance decoded,
// cty.NilVal for none, and the other instances with theirs.
func (r roundTrip) check(inst *unit.Instance, path []any, fix map[string]any, want func(got *unit.Instance) cty.Value) {
	t := r.t
	where := fmt.Sprintf("%s %s %s", inst.Addr, fix["op"], unit.PathKey(path))
	src := func(file string) ([]byte, bool) {
		data, err := os.ReadFile(file)
		return data, err == nil
	}
	edit, err := Fix(r.u, inst, path, fix, src)
	if err != nil {
		if !errors.Is(err, ErrNoFix) {
			t.Errorf("%s: %v does not wrap ErrNoFix", where, err)
		}
		return
	}
	r.applied.Store(fix["op"], true)
	file := edit.Range.Filename
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.files[file]; !ok {
		r.files[file] = data
	}
	for _, p := range []hcl.Pos{edit.Range.Start, edit.Range.End} {
		before := string(data[:p.Byte])
		if line, col := strings.Count(before, "\n")+1, len(before)-strings.LastIndex(before, "\n"); p.Line != line || p.Column != col {
			t.Errorf("%s: %#v is not at line %d, column %d", where, p, line, col)
		}
	}
	edited := string(data[:edit.Range.Start.Byte]) + edit.Text + string(data[edit.Range.End.Byte:])
	if _, diags := hclsyntax.ParseConfig([]byte(edited), file, hcl.InitialPos); diags.HasErrors() {
		t.Errorf("%s: %s does not parse once edited: %s", where, filepath.Base(file), diags)
		return
	}
	if err := os.WriteFile(file, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}()
	byAddr := map[string]*unit.Instance{}
	for _, x := range decodeCorpusRoot(t, r.dir).Instances {
		byAddr[x.Addr.String()] = x
	}
	for _, x := range r.u.Instances {
		got := byAddr[x.Addr.String()]
		switch {
		case x.Origin.Range == inst.Origin.Range && got == nil:
			t.Errorf("%s: %s is gone", where, x.Addr)
		case x.Origin.Range == inst.Origin.Range:
			// The instances of the block of inst, inst one of them, have the
			// fix.
			if diff := differences(x, got.Value, withValue(x.Value, path, want(got)), path); diff != "" {
				t.Errorf("%s: %s has %s", where, x.Addr, diff)
			}
		case inst.Addr.Declaration() || reads(x, inst):
			// x may read what the fix changes: a declaration is read through
			// references no edge records, and a module call's source names
			// the module its instances are in.
		case got == nil || !got.Value.RawEquals(x.Value):
			t.Errorf("%s: %s changed", where, x.Addr)
		}
	}
}

// reads reports whether an edge of x is to an instance of the block of inst.
func reads(x, inst *unit.Instance) bool {
	return slices.ContainsFunc(x.Edges, func(e unit.Edge) bool {
		a, b := e.To, inst.Addr
		return a.Mode == b.Mode && a.Type == b.Type && a.Name == b.Name &&
			slices.EqualFunc(a.Module, b.Module, func(p, q unit.Step) bool { return p.Name == q.Name })
	})
}

// differences spells the leaves at which got, the value of x decoded again
// once fixed at path, is not want, but for a leaf the configuration of x does
// not write, other than path, whose default may follow from what is fixed, as
// a provider default may.
func differences(x *unit.Instance, got, want cty.Value, path []any) string {
	if got.RawEquals(want) {
		return ""
	}
	leaves := func(v cty.Value) map[string]cty.Value {
		out := map[string]cty.Value{}
		var block *schema.Block
		if res, ok := schema.LookupType(x.Addr.TypeKey()); ok {
			block = res.Block
		}
		walkLeaves(v, block, nil, func(p []any, v cty.Value) { out[unit.PathKey(p)] = v })
		return out
	}
	g, w := leaves(got), leaves(want)
	var diffs []string
	for _, k := range slices.Sorted(maps.Keys(w)) {
		if _, written := x.Origin.Ranges[k]; !written && k != unit.PathKey(path) {
			continue
		}
		if gv, ok := g[k]; !ok || !gv.RawEquals(w[k]) {
			diffs = append(diffs, fmt.Sprintf("%s %s, want %s", k, show(g[k]), show(w[k])))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(g)) {
		if _, ok := w[k]; !ok {
			if _, written := x.Origin.Ranges[k]; written {
				diffs = append(diffs, fmt.Sprintf("%s %s, want none", k, show(g[k])))
			}
		}
	}
	return strings.Join(diffs, "; ")
}

// another is a value of the type of v, a leaf, other than v, as a rule gives
// it and as cty has it: a string with what HCL escapes, a number of more
// digits than a float has, and the other bool. ok is false for a leaf that is
// unknown or not of a primitive type.
func another(v cty.Value) (fix any, want cty.Value, ok bool) {
	if !v.IsKnown() {
		return nil, cty.NilVal, false
	}
	switch v.Type() {
	case cty.String:
		s := "${a}%{b}\"\n"
		if !v.IsNull() {
			s = v.AsString() + s
		}
		return s, cty.StringVal(s), true
	case cty.Number:
		n, _, err := big.ParseFloat("12345678901234567890.000000000000000001", 10, 512, big.ToNearestEven)
		if err != nil {
			panic(err)
		}
		if !v.IsNull() {
			n.Add(n, v.AsBigFloat())
		}
		return json.Number(n.Text('f', -1)), cty.NumberVal(n), true
	case cty.Bool:
		b := v.IsNull() || !v.True()
		return b, cty.BoolVal(b), true
	}
	return nil, cty.NilVal, false
}

// removed is the value at path once remove deleted what writes it, in got,
// the value of the instance decoded again: none for an element of a list or
// tuple or an item of a map or of an object a type does not fix, and got's
// for an attribute of an object, which may have a default; in an element of
// a set, whose index in got may differ, a null.
func (r roundTrip) removed(typ string, path []any, got cty.Value) cty.Value {
	last := len(path) - 1
	name, ok := path[last].(string)
	if !ok {
		return cty.NilVal
	}
	v := got
	for i, step := range path[:last] {
		if !v.IsKnown() || v.IsNull() {
			return cty.NilVal
		}
		switch s := step.(type) {
		case string:
			v = childValue(v, s)
		case int:
			xs := elements(v)
			switch {
			case v.Type().IsObjectType():
			case v.Type().IsSetType() && len(xs) > 0 && xs[0].Type().IsObjectType() && xs[0].Type().HasAttribute(name) && i == last-1:
				return r.omitted(typ, path[:last], xs[0], name)
			case s < len(xs):
				v = xs[s]
			}
		}
	}
	if v.Type().IsObjectType() && v.Type().HasAttribute(name) {
		return childValue(v, name)
	}
	return cty.NilVal
}

// omitted is what the decoder gives the attribute name of elem, an element of
// a set at path of a resource of typ, that its block omits, since the
// decoded set cannot be indexed: the value a row of facts.json gives for the
// major the root uses, else unknown for a Computed attribute, else null.
func (r roundTrip) omitted(typ string, path []any, elem cty.Value, name string) cty.Value {
	var at []string
	for _, step := range path {
		if s, ok := step.(string); ok {
			at = append(at, s)
		}
	}
	attrs := elem.AsValueMap()
	attrs[name] = cty.NullVal(elem.Type().AttributeType(name))
	major := facts.Select(context.Background(), vfs.DiskFS{}, r.dir).Major(schema.ProviderAddress(typ))
	v := facts.Default().Apply(typ, major, at, cty.ObjectVal(attrs), nil).GetAttr(name)
	if _, attr, err := facts.Attribute(typ, append(at, name)); v.IsNull() && err == nil && attr != nil && attr.Computed {
		return cty.UnknownVal(v.Type())
	}
	return v
}

// withValue is v with the value at path, a payload path, replaced by x, or,
// for cty.NilVal, the element or item at path removed.
func withValue(v cty.Value, path []any, x cty.Value) cty.Value {
	if len(path) == 0 {
		return x
	}
	t := v.Type()
	switch s := path[0].(type) {
	case int:
		if t.IsObjectType() {
			// The index of a single block.
			return withValue(v, path[1:], x)
		}
		var xs []cty.Value
		for i, e := range elements(v) {
			if i == s {
				if e = withValue(e, path[1:], x); e == cty.NilVal {
					continue
				}
			}
			xs = append(xs, e)
		}
		switch {
		case t.IsTupleType():
			return cty.TupleVal(xs)
		case len(xs) == 0 && t.IsSetType():
			return cty.SetValEmpty(t.ElementType())
		case len(xs) == 0:
			return cty.ListValEmpty(t.ElementType())
		case t.IsSetType():
			return cty.SetVal(xs)
		}
		return cty.ListVal(xs)
	case string:
		m := map[string]cty.Value{}
		if !v.IsNull() {
			m = v.AsValueMap()
		}
		if e := withValue(childValue(v, s), path[1:], x); e != cty.NilVal {
			m[s] = e
		} else {
			delete(m, s)
		}
		switch {
		case t.IsObjectType():
			return cty.ObjectVal(m)
		case len(m) == 0:
			return cty.MapValEmpty(t.ElementType())
		}
		return cty.MapVal(m)
	}
	return v
}
