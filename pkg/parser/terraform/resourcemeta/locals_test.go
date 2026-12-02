/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package resourcemeta

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
)

// localsSrc is the module's locals; the resource under test is in body.
func collectWithLocals(t *testing.T, localsSrc, body string) []string {
	t.Helper()
	locals := LocalsOf(parseBody(t, localsSrc))
	res := resourceBody(t, body)
	return lines(CollectIn(res, locals))
}

func TestLocalChainResolvesToResource(t *testing.T) {
	got := collectWithLocals(t,
		`locals {
  a = local.b
  b = [aws_security_group.s.id]
}`,
		`resource "aws_instance" "i" { vpc_security_group_ids = local.a }`)
	want := []string{"vpc_security_group_ids: aws_security_group.s attr=id"}
	assertLines(t, got, want)
}

func TestLocalMixedResourceAndVariableGivesBoth(t *testing.T) {
	got := collectWithLocals(t,
		`locals { sgs = [aws_security_group.s.id, var.extra] }`,
		`resource "aws_instance" "i" { vpc_security_group_ids = local.sgs }`)
	want := []string{
		"vpc_security_group_ids: ?",
		"vpc_security_group_ids: aws_security_group.s attr=id",
	}
	assertLines(t, got, want)
}

func TestLocalCycleIsOneUnknown(t *testing.T) {
	got := collectWithLocals(t,
		`locals {
  a = local.b
  b = local.a
}`,
		`resource "aws_instance" "i" { x = local.a }`)
	assertLines(t, got, []string{"x: ?"})
}

func TestLocalSelfCycleIsOneUnknown(t *testing.T) {
	got := collectWithLocals(t, `locals { a = [local.a, aws_s3_bucket.b.id] }`,
		`resource "aws_instance" "i" { x = local.a }`)
	assertLines(t, got, []string{"x: ?", "x: aws_s3_bucket.b attr=id"})
}

func TestLocalMissingIsOneUnknown(t *testing.T) {
	got := collectWithLocals(t, `locals { a = 1 }`,
		`resource "aws_instance" "i" { x = local.nope.key }`)
	assertLines(t, got, []string{"x: ?"})
}

func TestLocalDuplicateNameIsUnknown(t *testing.T) {
	locals := LocalsOf(parseBody(t, `locals { a = aws_s3_bucket.x.id }
locals { a = aws_s3_bucket.y.id }`))
	got := lines(CollectIn(resourceBody(t, `resource "aws_instance" "i" { x = local.a }`), locals))
	assertLines(t, got, []string{"x: ?"})
}

func TestLocalDepthBound(t *testing.T) {
	// A chain of maxLocalDepth+1 locals ends in a resource that is too deep.
	var b strings.Builder
	b.WriteString("locals {\n")
	for i := 0; i < maxLocalDepth+2; i++ {
		fmt.Fprintf(&b, "  l%d = local.l%d\n", i, i+1)
	}
	fmt.Fprintf(&b, "  l%d = aws_s3_bucket.deep.id\n}\n", maxLocalDepth+2)
	got := collectWithLocals(t, b.String(), `resource "aws_instance" "i" { x = local.l0 }`)
	assertLines(t, got, []string{"x: ?"})

	// Within the bound the same chain resolves.
	b.Reset()
	b.WriteString("locals {\n")
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, "  l%d = local.l%d\n", i, i+1)
	}
	b.WriteString("  l3 = aws_s3_bucket.deep.id\n}\n")
	got = collectWithLocals(t, b.String(), `resource "aws_instance" "i" { x = local.l0 }`)
	assertLines(t, got, []string{"x: aws_s3_bucket.deep attr=id"})
}

func TestLocalBudgetFanOutIsBounded(t *testing.T) {
	// Each level uses the one below twice: unbounded expansion is 2^depth.
	var b strings.Builder
	b.WriteString("locals {\n  l0 = aws_s3_bucket.leaf.id\n")
	for i := 1; i < 15; i++ {
		fmt.Fprintf(&b, "  l%d = [local.l%d, local.l%d]\n", i, i-1, i-1)
	}
	b.WriteString("}\n")
	got := collectWithLocals(t, b.String(), `resource "aws_instance" "i" { x = local.l14 }`)
	if len(got) == 0 {
		t.Fatal("fan-out produced no references")
	}
	for _, line := range got {
		if line != "x: ?" && line != "x: aws_s3_bucket.leaf attr=id" {
			t.Fatalf("unexpected line %q", line)
		}
	}
}

func TestLocalIndexAndKeyAccess(t *testing.T) {
	got := collectWithLocals(t,
		`locals {
  list = [aws_security_group.a.id, aws_security_group.b.id]
  map  = { k = aws_security_group.c.id }
}`,
		`resource "aws_instance" "i" {
  first = local.list[0]
  key   = local.map.k
  all   = local.list[*].id
}`)
	// A literal index or key names one element; a splat names every one.
	want := []string{
		"all: aws_security_group.a attr=id",
		"all: aws_security_group.b attr=id",
		"first: aws_security_group.a attr=id",
		"key: aws_security_group.c attr=id",
	}
	assertLines(t, got, want)
}

func TestLocalForExpressionAndConditional(t *testing.T) {
	got := collectWithLocals(t,
		`variable "on" {}
locals {
  ids  = [for s in aws_security_group.list : s.id]
  pick = var.on ? aws_security_group.yes.id : "none"
}`,
		`resource "aws_instance" "i" {
  a = local.ids
  b = local.pick
}`)
	want := []string{
		"a: ?",
		"a: aws_security_group.list",
		"b: ?",
		"b: aws_security_group.yes attr=id",
	}
	assertLines(t, got, want)
}

func TestLocalLiteralKeyNarrowsToOneElement(t *testing.T) {
	got := collectWithLocals(t,
		`locals {
  cfg  = { bucket = aws_s3_bucket.b.id, other = aws_s3_bucket.c.id }
  list = [aws_security_group.a.id, aws_security_group.b.id]
}`,
		`resource "aws_instance" "i" {
  bucket = local.cfg.bucket
  first  = local.list[0]
  second = local.list[1]
  dyn    = local.cfg[var.k]
}`)
	want := []string{
		"bucket: aws_s3_bucket.b attr=id",
		"dyn: ?",
		"dyn: aws_s3_bucket.b attr=id",
		"dyn: aws_s3_bucket.c attr=id",
		"first: aws_security_group.a attr=id",
		"second: aws_security_group.b attr=id",
	}
	assertLines(t, got, want)
}

func TestLocalMissingKeyKeepsWholeExpression(t *testing.T) {
	// An absent key is an error in Terraform; the whole expression stays, so no
	// reference is missed.
	got := collectWithLocals(t,
		`locals { cfg = { a = aws_s3_bucket.b.id } }`,
		`resource "aws_instance" "i" { x = local.cfg.zzz }`)
	assertLines(t, got, []string{"x: aws_s3_bucket.b attr=id"})
}

func TestLocalLiteralHasNoReferences(t *testing.T) {
	got := collectWithLocals(t, `locals { name = "x" }`,
		`resource "aws_instance" "i" { x = local.name }`)
	assertLines(t, got, nil)
}

func TestLocalNestedAttributePath(t *testing.T) {
	got := collectWithLocals(t,
		`locals { sg = aws_security_group.s.id }`,
		`resource "aws_instance" "i" {
  network {
    security_groups = [local.sg]
  }
}`)
	assertLines(t, got, []string{"network.security_groups.0: aws_security_group.s attr=id"})
}

func TestLocalsOfFileOnly(t *testing.T) {
	// The plain path resolves locals of its own file; another file's locals
	// are not visible, so the reference is unknown.
	body := parseBody(t, `resource "aws_instance" "i" { x = local.other }`)
	got := lines(CollectIn(body.Blocks[0].Body, LocalsOf(parseBody(t, `locals {}`))))
	assertLines(t, got, []string{"x: ?"})
}

func TestAttachObjectMetaOutputsAndModules(t *testing.T) {
	src := `
resource "aws_security_group" "a" {}
locals { sg = aws_security_group.a.id }
output "o" {
  value = local.sg
}
module "m" {
  source = "./m"
  count  = 1
  sg     = aws_security_group.a.id
  cfg    = { id = aws_security_group.a.id }
}
`
	body := parseBody(t, src)
	doc := map[string]interface{}{
		"output": map[string]interface{}{"o": map[string]interface{}{"value": nil}},
		"module": map[string]interface{}{"m": map[string]interface{}{"sg": nil}},
	}
	AttachDocument(doc, body)

	out := doc["output"].(map[string]interface{})["o"].(map[string]interface{})[unknownval.MetaKey].(map[string]interface{})
	assertMetaKeys(t, out)
	assertLines(t, lines(asRefs(out["references"])), []string{"value: aws_security_group.a attr=id"})

	mod := doc["module"].(map[string]interface{})["m"].(map[string]interface{})[unknownval.MetaKey].(map[string]interface{})
	assertMetaKeys(t, mod)
	assertLines(t, lines(asRefs(mod["references"])), []string{
		"cfg.id: aws_security_group.a attr=id",
		"sg: aws_security_group.a attr=id",
	})
}

func TestAttachObjectMetaSkipsObjectsNotInDocument(t *testing.T) {
	body := parseBody(t, `output "missing" { value = aws_s3_bucket.b.id }`)
	doc := map[string]interface{}{}
	AttachDocument(doc, body)
	if _, ok := doc["output"]; ok {
		t.Fatalf("attached to an output absent from the document: %v", doc)
	}
}

// assertMetaKeys checks that an output or module object carries references
// only, with no address, existence or provider.
func assertMetaKeys(t *testing.T, meta map[string]interface{}) {
	t.Helper()
	if len(meta) != 1 {
		t.Fatalf("object meta keys = %v, want only references", meta)
	}
}

// asRefs converts the references document of an object back to the type the
// line renderer takes.
func asRefs(v interface{}) map[string][]map[string]interface{} {
	out := map[string][]map[string]interface{}{}
	for path, list := range v.(map[string]interface{}) {
		for _, e := range list.([]interface{}) {
			out[path] = append(out[path], e.(map[string]interface{}))
		}
	}
	return out
}

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
