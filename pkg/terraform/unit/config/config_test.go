/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// decodeRow is a root module, by file name, and what its unit must hold: the
// addresses of its instances with the line of their block, its gaps, and
// values at paths, as "<address> <path>" to the Go syntax of the value.
type decodeRow struct {
	name  string
	files map[string]string
	// links, when set, are the symbolic links of the root, by name, to their
	// targets.
	links  map[string]string
	addrs  []string
	gaps   []string
	values map[string]string
	// instances, when set, is the number of instances in place of addrs.
	instances int
	// limit, when set, is the instance limit of the unit, in place of
	// resolver.DefaultMaxInstances.
	limit int
	// over, when set, is the number of instances the evaluation measured past
	// the instance limit, and the decode fails.
	over int
	// declarations, when set, lists the declarations in addrs too.
	declarations bool
}

// rowLimit is the instance limit of the rows of the limit's boundary.
const rowLimit = 100

// outputsModule is a module with an output known only after apply, id, and a
// known one, k.
const outputsModule = `resource "terraform_data" "r" {}

output "id" {
  value = terraform_data.r.id
}

output "k" {
  value = "arn:aws:iam::aws:policy/a"
}`

var decodeRows = []decodeRow{
	{
		name: "a type with no schema keeps the values tfeval gives it, without meta-arguments",
		files: map[string]string{"main.tf": `resource "nifcloud_instance" "x" {
  count = 1
  name  = "a"
}`},
		addrs:  []string{"nifcloud_instance.x[0] 1"},
		gaps:   []string{"nifcloud_instance"},
		values: map[string]string{"nifcloud_instance.x[0] count": "absent", "nifcloud_instance.x[0] name": `cty.StringVal("a")`},
	},
	{
		name: "an override file changes an output as Terraform merges it",
		files: map[string]string{
			"main.tf": `output "o" {
  value = "v"
}`,
			"o_override.tf": `output "o" {
  description = "D"
  value       = "w"
}`,
		},
		addrs:        []string{"output.o 1"},
		declarations: true,
		values:       map[string]string{"output.o description": `cty.StringVal("D")`, "output.o value": `cty.StringVal("w")`},
	},
	{
		name:  "a sensitive for_each, which Terraform refuses, makes its type a gap",
		files: map[string]string{"main.tf": "variable \"n\" {\n  default   = [\"a\"]\n  sensitive = true\n}\n\nresource \"terraform_data\" \"x\" {\n  for_each = toset(var.n)\n}"},
		gaps:  []string{"terraform_data"},
	},
	{
		name:  "a negative count, which Terraform refuses, makes its type a gap",
		files: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {\n  count = -1\n}"},
		gaps:  []string{"terraform_data"},
	},
	{
		name:  "a null count, which Terraform refuses, makes its type a gap",
		files: map[string]string{"main.tf": "resource \"terraform_data\" \"x\" {\n  count = null\n}"},
		gaps:  []string{"terraform_data"},
	},
	{
		name: "a module call whose count is negative, which Terraform refuses, makes the types of its resources gaps",
		files: map[string]string{
			"main.tf":     "module \"m\" {\n  source = \"./mod\"\n  count  = -1\n}",
			"mod/main.tf": "resource \"terraform_data\" \"x\" {}",
		},
		gaps: []string{"terraform_data"},
	},
	{
		// The instances up to module.a[1].module.b["5"] are the limit: 2 + 7 +
		// 7*7 + 7 + 5*7. Its terraform_data.x has 7 more and no room for one.
		name:  "nested module instances with no room left under the instance limit fail the unit",
		limit: rowLimit,
		files: map[string]string{
			"main.tf":     "module \"a\" {\n  source = \"./a\"\n  count  = 2\n}",
			"a/main.tf":   fmt.Sprintf("module \"b\" {\n  source   = \"./b\"\n  for_each = toset([%s])\n}", keys(7)),
			"a/b/main.tf": "resource \"terraform_data\" \"x\" {\n  count = 7\n}",
		},
		over: 107,
	},
	{
		name: "a file of the root that does not parse makes the types its blocks declare gaps",
		files: map[string]string{
			"a.tf": "resource \"terraform_data\" \"x\" {\n  input = \"a\"\n}",
			"b.tf": "resource \"terraform_data\" \"y\" {\n  input = \n}\n\nresource aws_s3_bucket \"b\" {}\n\n" +
				"data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions = [\"s3:*\" \"s3:Get*\"]\n  }\n}\n\noutput \"o\" {\n  value = {a = \"${1}\"}\n}",
		},
		addrs: []string{"terraform_data.x 1"},
		gaps:  []string{"aws_s3_bucket", "data.aws_iam_policy_document", "terraform.output", "terraform_data"},
	},
	{
		name:  "a file that does not parse with a provider makes every type a gap",
		files: map[string]string{"a.tf": "provider \"aws\" {\n  region = \n}", "b.tf": "resource \"terraform_data\" \"x\" {}"},
		addrs: []string{"terraform_data.x 1"},
		gaps:  []string{"*"},
	},
	{
		name:  "a file that does not parse with a quote that does not close makes every type a gap",
		files: map[string]string{"a.tf": "resource \"terraform_data\" \"y\" {\n  input = \"a\n}\n\nresource \"aws_s3_bucket\" \"b\" {}", "b.tf": "resource \"terraform_data\" \"x\" {}"},
		addrs: []string{"terraform_data.x 1"},
		gaps:  []string{"*"},
	},
	{
		name: "a file of a local module that does not parse makes every type a gap",
		files: map[string]string{
			"main.tf":            "module \"m\" {\n  source = \"./mod\"\n}",
			"mod/main.tf":        "resource \"terraform_data\" \"x\" {}",
			"mod/broken.tf.json": `{"resource": {"terraform_data": {"y": `,
		},
		addrs: []string{"module.m.terraform_data.x 1"},
		gaps:  []string{"*"},
	},
	{
		name:  "a call of a local module whose directory is a symbolic link to itself makes every type a gap",
		files: map[string]string{"main.tf": "module \"m\" {\n  source = \"./m\"\n}\n\nresource \"terraform_data\" \"x\" {}"},
		links: map[string]string{"m": "m"},
		addrs: []string{"terraform_data.x 5"},
		gaps:  []string{"*"},
	},
	{
		name: "a referrer reads a Computed attribute of a data source as unknown, under count and for_each too",
		files: map[string]string{"main.tf": `data "aws_iam_policy_document" "c" {
  count   = 1
  version = "2012-10-17"
}

data "aws_iam_policy_document" "f" {
  for_each = toset(["a"])
}

resource "terraform_data" "x" {
  input = [data.aws_iam_policy_document.c[0].json, data.aws_iam_policy_document.f["a"].json, data.aws_iam_policy_document.c[0].version]
}`},
		addrs: []string{`data.aws_iam_policy_document.c[0] 1`, `data.aws_iam_policy_document.f["a"] 6`, "terraform_data.x 10"},
		values: map[string]string{
			"terraform_data.x input": `cty.TupleVal([]cty.Value{cty.UnknownVal(cty.String), cty.UnknownVal(cty.String), cty.StringVal("2012-10-17")})`,
		},
	},
	{
		name: "a data block whose read of a module output does not evaluate makes its type a gap",
		files: map[string]string{
			"main.tf":     "module \"m\" {\n  source = \"./mod\"\n}\n\ndata \"aws_iam_policy\" \"p\" {\n  arn = module.m.k[0]\n}",
			"mod/main.tf": outputsModule,
		},
		addrs: []string{"data.aws_iam_policy.p 5", "module.m.terraform_data.r 1"},
		gaps:  []string{"data.aws_iam_policy"},
	},
	{
		name: "a JSON override file replaces the nested blocks of a block",
		files: map[string]string{
			"main.tf": `resource "aws_s3_bucket_versioning" "x" {
  bucket = "b"
  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Disabled"
  }
}`,
			"override.tf.json": `{"resource": {"aws_s3_bucket_versioning": {"x": {"versioning_configuration": {"status": "Suspended"}}}}}`,
		},
		addrs: []string{"aws_s3_bucket_versioning.x 1"},
		values: map[string]string{
			"aws_s3_bucket_versioning.x bucket": `cty.StringVal("b")`,
			"aws_s3_bucket_versioning.x versioning_configuration": `cty.ListVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{` +
				`"mfa_delete":cty.UnknownVal(cty.String), "status":cty.StringVal("Suspended")})})`,
		},
	},
}

// TestDecodeRows decodes the root module of each row.
func TestDecodeRows(t *testing.T) {
	for _, row := range decodeRows {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range row.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range row.links {
				if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			limit := cmp.Or(row.limit, resolver.DefaultMaxInstances)
			u, _, err := decodeWithFacts(context.Background(), vfs.DiskFS{}, dir, nil, nil, facts.Default(), nil, limit)
			if row.over > 0 {
				var exceeded *resolver.BudgetExceededError
				if !errors.As(err, &exceeded) || exceeded.Limit != "instances" || exceeded.Maximum != int64(limit) ||
					exceeded.Measured != int64(row.over) {
					t.Fatalf("got %v, want the instance limit %d exceeded at %d", err, limit, row.over)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			byAddr := map[string]*unit.Instance{}
			var addrs, gaps []string
			for _, inst := range u.Instances {
				byAddr[inst.Addr.String()] = inst
				if inst.Addr.Declaration() && !row.declarations {
					continue
				}
				addrs = append(addrs, fmt.Sprintf("%s %d", inst.Addr, inst.Origin.Range.Start.Line))
			}
			for typ := range u.Gaps.Types {
				gaps = append(gaps, typ)
			}
			sort.Strings(addrs)
			sort.Strings(gaps)
			if row.instances > 0 {
				if len(addrs) != row.instances {
					t.Errorf("instances: got %d, want %d", len(addrs), row.instances)
				}
			} else if got, want := strings.Join(addrs, "; "), strings.Join(row.addrs, "; "); got != want {
				if len(addrs) > 10 {
					got = fmt.Sprintf("%d instances", len(addrs))
				}
				t.Errorf("addresses: got %s, want %s", got, want)
			}
			if got, want := strings.Join(gaps, " "), strings.Join(row.gaps, " "); got != want {
				t.Errorf("gaps: got %q, want %q", got, want)
			}
			for at, want := range row.values {
				addr, attr, _ := strings.Cut(at, " ")
				if got := valueAt(byAddr[addr], attr); got != want {
					t.Errorf("%s: got %s, want %s", at, got, want)
				}
			}
		})
	}
}

// keys spells n distinct strings, as the elements of a tuple; range gives no
// more than 1024 numbers.
func keys(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strconv.Quote(strconv.Itoa(i))
	}
	return strings.Join(out, ", ")
}

// valueAt is the value at attr, attribute names and indexes joined by dots, or
// the partial strings of inst for _partial and its open paths for _open.
func valueAt(inst *unit.Instance, attr string) string {
	if inst == nil {
		return "no instance"
	}
	switch attr {
	case "_partial":
		return fmt.Sprint(inst.Partial)
	case "_open":
		return fmt.Sprint(inst.Open)
	}
	var p cty.Path
	for _, step := range strings.Split(attr, ".") {
		if n, err := strconv.Atoi(step); err == nil {
			p = p.IndexInt(n)
		} else {
			p = p.GetAttr(step)
		}
	}
	v, err := p.Apply(inst.Value)
	if err != nil {
		return "absent"
	}
	return v.GoString()
}

// TestMergedBodyJustAttributes reads the arguments of a merged body as
// Terraform merges an override: each argument of the override replaces the
// declaration's, and the others stay.
func TestMergedBodyJustAttributes(t *testing.T) {
	parse := func(src string) hcl.Body {
		f, diags := hclsyntax.ParseConfig([]byte(src), "f.tf", hcl.InitialPos)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		return f.Body
	}
	attrs, diags := mergedBody{base: parse("a = 1\nb = 2\n"), override: parse("b = 3\nc = 4\n")}.JustAttributes()
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	got := map[string]string{}
	for name, a := range attrs {
		v, _ := a.Expr.Value(nil)
		got[name] = v.GoString()
	}
	want := map[string]string{"a": "cty.NumberIntVal(1)", "b": "cty.NumberIntVal(3)", "c": "cty.NumberIntVal(4)"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
