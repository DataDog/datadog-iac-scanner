/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package facts

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// TestParseChecksRowsAgainstTheSchema is the schema half of the facts gate:
// facts.json parses, and each row that disagrees with the embedded schema is
// refused with its reason.
func TestParseChecksRowsAgainstTheSchema(t *testing.T) {
	if _, err := Parse(factsJSON); err != nil {
		t.Fatalf("facts.json: %v", err)
	}
	for _, row := range []struct{ name, row, want string }{
		{"a type with no schema", `{"type":"aws_nothing","path":"x","value":1,"majors":[6]}`, "no schema"},
		{"an attribute the schema lacks", `{"type":"aws_lb","path":"internall","value":false,"majors":[6]}`, "no attribute internall"},
		{"a block with a value", `{"type":"aws_lb","path":"access_logs","value":[],"majors":[6]}`, "a block, whose row is unknown"},
		{"an attribute unknown", `{"type":"aws_lb","path":"idle_timeout","unknown":true,"majors":[6]}`, "only a row of a block"},
		{"a Required attribute", `{"type":"aws_s3_bucket_acl","path":"bucket","value":"b","majors":[6]}`, "may omit"},
		{"an attribute only Computed", `{"type":"aws_s3_bucket","path":"arn","value":"a","majors":[6]}`, "may omit"},
		{"a value of another type", `{"type":"aws_lb","path":"idle_timeout","value":"sixty","majors":[6]}`, "value"},
		{"no major", `{"type":"aws_lb","path":"idle_timeout","value":60,"majors":[]}`, "no major"},
		{"a condition on no sibling", `{"type":"aws_lb","path":"idle_timeout","value":60,"majors":[6],"when":{"kind":"x"}}`, "when"},
		{"a condition of another type", `{"type":"aws_lb","path":"idle_timeout","value":60,"majors":[6],"when":{"internal":"no"}}`, "when internal"},
		{"a field of an object an attribute holds", `{"type":"aws_security_group","path":"ingress.cidr","value":[],"majors":[6]}`, "no attribute cidr in ingress"},
	} {
		if _, err := Parse([]byte("[" + row.row + "]")); err == nil || !strings.Contains(err.Error(), row.want) {
			t.Errorf("%s: got %v, want an error with %q", row.name, err, row.want)
		}
	}
}

// lbRows default load_balancer_type, and idle_timeout under the default and
// under network.
const lbRows = `[
  {"type":"aws_lb","path":"load_balancer_type","value":"application","majors":[6]},
  {"type":"aws_lb","path":"idle_timeout","value":60,"majors":[6],"when":{"load_balancer_type":"application"}},
  {"type":"aws_lb","path":"idle_timeout","value":null,"majors":[6],"when":{"load_balancer_type":"network"}},
  {"type":"aws_lb","path":"enable_http2","value":true,"majors":[5]},
  {"type":"aws_security_group","path":"ingress.self","value":false,"majors":[6]},
  {"type":"aws_lb","path":"preserve_host_header","value":false,"majors":[6],"when":{"ip_address_type":"ipv4"}}
]`

func TestApply(t *testing.T) {
	table, err := Parse([]byte(lbRows))
	if err != nil {
		t.Fatal(err)
	}
	lb := func(attrs map[string]cty.Value) cty.Value {
		out := map[string]cty.Value{
			"load_balancer_type": cty.NullVal(cty.String), "idle_timeout": cty.NullVal(cty.Number),
			"enable_http2": cty.NullVal(cty.Bool), "ip_address_type": cty.StringVal("ipv4"), "preserve_host_header": cty.NullVal(cty.Bool),
		}
		for k, v := range attrs {
			out[k] = v
		}
		return cty.ObjectVal(out)
	}
	rule := func(self cty.Value) cty.Value { return cty.ObjectVal(map[string]cty.Value{"self": self}) }
	for _, row := range []struct {
		name     string
		typ      string
		major    int
		in, want cty.Value
	}{
		{"an omitted attribute has its default, and a condition reads it", "aws_lb", 6, lb(nil),
			lb(map[string]cty.Value{"load_balancer_type": cty.StringVal("application"), "idle_timeout": cty.NumberIntVal(60), "enable_http2": cty.UnknownVal(cty.Bool), "preserve_host_header": cty.False})},
		{"a written attribute is kept, a row of the condition's value applies, and a value no row has gives unknown", "aws_lb", 6,
			lb(map[string]cty.Value{"load_balancer_type": cty.StringVal("network"), "ip_address_type": cty.StringVal("dualstack"), "enable_http2": cty.False}),
			lb(map[string]cty.Value{"load_balancer_type": cty.StringVal("network"), "ip_address_type": cty.StringVal("dualstack"), "enable_http2": cty.False,
				"preserve_host_header": cty.UnknownVal(cty.Bool)})},
		{"a condition's value that no row has gives unknown", "aws_lb", 6,
			lb(map[string]cty.Value{"load_balancer_type": cty.StringVal("gateway")}),
			lb(map[string]cty.Value{"load_balancer_type": cty.StringVal("gateway"), "idle_timeout": cty.UnknownVal(cty.Number), "enable_http2": cty.UnknownVal(cty.Bool), "preserve_host_header": cty.False})},
		{"an unknown condition gives unknown, and a Computed sibling omitted is unknown", "aws_lb", 6,
			lb(map[string]cty.Value{"load_balancer_type": cty.UnknownVal(cty.String), "ip_address_type": cty.NullVal(cty.String)}),
			lb(map[string]cty.Value{"load_balancer_type": cty.UnknownVal(cty.String), "idle_timeout": cty.UnknownVal(cty.Number), "ip_address_type": cty.NullVal(cty.String), "enable_http2": cty.UnknownVal(cty.Bool), "preserve_host_header": cty.UnknownVal(cty.Bool)})},
		{"the facts of another major are not applied", "aws_lb", 5, lb(nil),
			lb(map[string]cty.Value{"load_balancer_type": cty.UnknownVal(cty.String), "idle_timeout": cty.UnknownVal(cty.Number), "enable_http2": cty.True, "preserve_host_header": cty.UnknownVal(cty.Bool)})},
		{"an unknown major gives unknown", "aws_lb", 0, lb(nil),
			lb(map[string]cty.Value{"load_balancer_type": cty.UnknownVal(cty.String), "idle_timeout": cty.UnknownVal(cty.Number), "enable_http2": cty.UnknownVal(cty.Bool), "preserve_host_header": cty.UnknownVal(cty.Bool)})},
		{"a nested default applies in each known element, never in an unknown one", "aws_security_group", 6,
			cty.ObjectVal(map[string]cty.Value{"ingress": cty.TupleVal([]cty.Value{rule(cty.NullVal(cty.Bool)), rule(cty.True), cty.UnknownVal(rule(cty.True).Type())})}),
			cty.ObjectVal(map[string]cty.Value{"ingress": cty.TupleVal([]cty.Value{rule(cty.False), rule(cty.True), cty.UnknownVal(rule(cty.True).Type())})})},
		{"no element is created", "aws_security_group", 6,
			cty.ObjectVal(map[string]cty.Value{"ingress": cty.ListValEmpty(rule(cty.True).Type())}),
			cty.ObjectVal(map[string]cty.Value{"ingress": cty.ListValEmpty(rule(cty.True).Type())})},
	} {
		if got := table.Apply(row.typ, row.major, nil, row.in, nil); !got.RawEquals(row.want) {
			t.Errorf("%s:\n got %#v\nwant %#v", row.name, got, row.want)
		}
		// ApplyAttrs gives the attributes Apply gives, rows of each kind fired.
		var fired, firedAttrs []int
		_ = table.Apply(row.typ, row.major, nil, row.in, func(i int) { fired = append(fired, i) })
		attrs := row.in.AsValueMap()
		table.ApplyAttrs(row.typ, row.major, attrs, func(i int) { firedAttrs = append(firedAttrs, i) })
		if got := cty.ObjectVal(attrs); !got.RawEquals(row.want) || !slices.Equal(fired, firedAttrs) {
			t.Errorf("%s: ApplyAttrs:\n got %#v, rows %v\nwant %#v, rows %v", row.name, got, firedAttrs, row.want, fired)
		}
	}
}

func TestSelect(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	required := func(constraint string) string {
		return `terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "` + constraint + `" }
  }
}`
	}
	lock := `provider "registry.terraform.io/hashicorp/aws" {
  version = "5.100.0"
}`
	for _, row := range []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"no constraint: the embedded major", map[string]string{"main.tf": `resource "aws_lb" "x" {}`}, 6},
		{"an exact version", map[string]string{"main.tf": required("6.75.0")}, 6},
		{"a pessimistic constraint", map[string]string{"main.tf": required("~> 5.0")}, 5},
		{"a constraint within a minor version", map[string]string{"main.tf": required("~> 5.2.0")}, 5},
		{"the newest major admitted", map[string]string{"main.tf": required(">= 4.0, < 6.0")}, 5},
		{"required_providers in two files, which Terraform refuses", map[string]string{"a.tf": required(">= 4.0"), "b.tf": required("< 5.0")}, 0},
		{"an override file's constraint in place of the original", map[string]string{"main.tf": required("< 6.0"), "main_override.tf": required(">= 5.0")}, 6},
		{"override.tf in place of the original", map[string]string{"main.tf": required("< 6.0"), "override.tf": required(">= 5.0")}, 6},
		{"a JSON override file", map[string]string{"main.tf": required("< 6.0"),
			"main_override.tf.json": `{"terraform": {"required_providers": {"aws": {"source": "hashicorp/aws", "version": ">= 5.0"}}}}`}, 6},
		{"an override of another provider keeps the constraint", map[string]string{"main.tf": required("< 6.0"),
			"override.tf": "terraform {\n  required_providers {\n    random = { source = \"hashicorp/random\", version = \">= 3.0\" }\n  }\n}"}, 5},
		{"an override of a provider block's version", map[string]string{"main.tf": "provider \"aws\" {\n  version = \"< 6.0\"\n}",
			"override.tf": "provider \"aws\" {\n  version = \">= 5.0\"\n}"}, 6},
		{"an override of a provider block without a version keeps it", map[string]string{"main.tf": "provider \"aws\" {\n  version = \"< 6.0\"\n}",
			"override.tf": "provider \"aws\" {\n  region = \"us-east-1\"\n}"}, 5},
		{"the lock file over the constraint", map[string]string{"main.tf": required(">= 5.0"), ".terraform.lock.hcl": lock}, 5},
		{"a provider the lock file does not list: its constraint", map[string]string{"main.tf": required("~> 5.0"),
			".terraform.lock.hcl": "provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.6.0\"\n}"}, 5},
		{"a locked version the constraint rejects, which Terraform refuses", map[string]string{"main.tf": required(">= 6.0"), ".terraform.lock.hcl": lock}, 0},
		{"a lock file that does not parse", map[string]string{"main.tf": required(">= 5.0"), ".terraform.lock.hcl": "provider {"}, 0},
		{"a lock file that does not parse, without a constraint", map[string]string{"main.tf": "", ".terraform.lock.hcl": "provider {"}, 0},
		{"a locked version that does not parse", map[string]string{"main.tf": "",
			".terraform.lock.hcl": "provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"five\"\n}"}, 0},
		{"a major newer than the embedded one", map[string]string{"main.tf": required(">= 7.0")}, 0},
		{"a constraint that does not parse", map[string]string{"main.tf": required("five")}, 0},
		{"the version string of older Terraform", map[string]string{"main.tf": "terraform {\n  required_providers {\n    aws = \"~> 5.1\"\n  }\n}"}, 5},
		{"the constraint of a module the root calls", map[string]string{"main.tf": "module \"m\" {\n  source = \"./m\"\n}", "m/main.tf": required("~> 5.0")}, 5},
		{"constraints of the root and of a module together", map[string]string{
			"main.tf": required(">= 4.0") + "\nmodule \"m\" {\n  source = \"./m\"\n}", "m/main.tf": required("< 5.0")}, 4},
		{"the constraint of a module a module calls", map[string]string{"main.tf": "module \"m\" {\n  source = \"./m\"\n}",
			"m/main.tf": "module \"n\" {\n  source = \"../n\"\n}", "n/main.tf": required("~> 5.0")}, 5},
		{"modules that call each other, read once each", map[string]string{"main.tf": "module \"m\" {\n  source = \"./m\"\n}",
			"m/main.tf": "module \"n\" {\n  source = \"../\"\n}"}, 6},
		{"a module from a registry, which may constrain any provider", map[string]string{
			"main.tf": "module \"m\" {\n  source = \"terraform-aws-modules/vpc/aws\"\n}"}, 0},
		{"a module from a registry and a lock file, whose version every constraint admits or init fails", map[string]string{
			"main.tf": "module \"m\" {\n  source = \"terraform-aws-modules/vpc/aws\"\n}", ".terraform.lock.hcl": lock}, 5},
		{"a local module that does not exist", map[string]string{"main.tf": "module \"m\" {\n  source = \"./none\"\n}"}, 0},
		{"the deprecated version of a provider block", map[string]string{"main.tf": "provider \"aws\" {\n  version = \"~> 5.0\"\n}"}, 5},
		{"the version of a provider block under the local name required_providers gives", map[string]string{
			"main.tf": "terraform {\n  required_providers {\n    cloud = { source = \"hashicorp/aws\" }\n  }\n}\nprovider \"cloud\" {\n  version = \"~> 5.0\"\n}"}, 5},
		{"the version of a provider block and a constraint together", map[string]string{
			"main.tf": required(">= 4.0") + "\nprovider \"aws\" {\n  alias   = \"east\"\n  version = \"< 5.0\"\n}"}, 4},
		{"the version of a provider block in a module", map[string]string{"main.tf": "module \"m\" {\n  source = \"./m\"\n}",
			"m/main.tf": "provider \"aws\" {\n  version = \"~> 5.0\"\n}"}, 5},
		{"the version of a provider block in JSON", map[string]string{"main.tf.json": `{"provider": {"aws": [{"version": "~> 5.0"}]}}`}, 5},
		{"a JSON configuration", map[string]string{"main.tf.json": `{"terraform": {"required_providers": {"aws": {"source": "hashicorp/aws", "version": "~> 5.0"}}}}`}, 5},
		{"a JSON key that escapes its name", map[string]string{"main.tf.json": `{"\u0074erraform": {"required_providers": {"aws": {"source": "hashicorp/aws", "version": "~> 5.0"}}}}`}, 5},
		{"a file that names no provider block beside one that does", map[string]string{"main.tf": required("~> 5.0"), "b.tf": `resource "aws_lb" "x" {}`}, 5},
	} {
		files := map[string][]byte{}
		for name, src := range row.files {
			files["/root/"+name] = []byte(src)
		}
		if got := Select(t.Context(), vfs.NewMemFS(files), "/root").Major(aws); got != row.want {
			t.Errorf("%s: major %d, want %d", row.name, got, row.want)
		}
		// The module cache of a scan selects the same, read twice.
		ctx := WithModules(t.Context())
		for range 2 {
			if got := Select(ctx, vfs.NewMemFS(files), "/root").Major(aws); got != row.want {
				t.Errorf("%s: with the module cache: major %d, want %d", row.name, got, row.want)
			}
		}
	}
}

// sharedModuleRoots returns roots root modules that each call the module m,
// which constrains aws and calls the module n.
func sharedModuleRoots(roots int) (files map[string][]byte, dirs []string) {
	files = map[string][]byte{
		"/m/main.tf": []byte("terraform {\n  required_providers {\n    aws = { source = \"hashicorp/aws\", version = \"~> 5.0\" }\n  }\n}\n" +
			"module \"n\" {\n  source = \"../n\"\n}\n"),
		"/n/main.tf": []byte("provider \"aws\" {\n  version = \">= 4.0\"\n}\n"),
	}
	for i := range roots {
		dir := fmt.Sprintf("/root%d", i)
		files[dir+"/main.tf"] = []byte("module \"m\" {\n  source = \"../m\"\n}\n")
		dirs = append(dirs, dir)
	}
	return files, dirs
}

// BenchmarkSelectSharedModules selects the versions of roots that call the
// same modules, with and without the module cache of a scan.
func BenchmarkSelectSharedModules(b *testing.B) {
	files, dirs := sharedModuleRoots(64)
	fsys := vfs.NewMemFS(files)
	for _, cached := range []bool{false, true} {
		b.Run(fmt.Sprintf("cache=%t", cached), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ctx := b.Context()
				if cached {
					ctx = WithModules(ctx)
				}
				for _, dir := range dirs {
					Select(ctx, fsys, dir)
				}
			}
		})
	}
}
