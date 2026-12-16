/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// elem is a step of a locate row's path into the element of a set whose
// attribute name is value: the payload orders a set as cty does, which a row
// cannot spell.
type elem struct {
	name  string
	value cty.Value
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
	u, _, err := Decode(context.Background(), vfs.DiskFS{}, dir, nil, nil, nil)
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
			edit, err := Fix(u, inst, paths[0], row.fix, NewFiles(src))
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
