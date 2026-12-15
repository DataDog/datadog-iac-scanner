/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
)

// The sizes sit well above the limits earlier engine builds stopped expanding
// past: 50 count/for_each instances per block, 512-entry output shapes and
// 1024 generated dynamic blocks per resource.
const pastLimitN = 600

// every instance of a count/for_each expansion is evaluated, however large.
func TestEvaluateModule_ExpansionsPastTheOldLimitsEvaluateEveryInstance(t *testing.T) {
	keys := func(n int) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, fmt.Sprintf(`"k%04d"`, i))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	list := func(n int) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, fmt.Sprintf("%d", i))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}

	t.Run("resource_count", func(t *testing.T) {
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
resource "aws_s3_bucket" "b" {
  count  = %d
  bucket = "bucket-${count.index}"
}
`, pastLimitN)}, callChild)
		require.Len(t, resources, pastLimitN)
		for i := range pastLimitN {
			r := findResource(t, resources, "aws_s3_bucket", fmt.Sprintf("b[%d]", i))
			require.Equal(t, fmt.Sprintf("bucket-%d", i), r.Attributes["bucket"].AsString())
		}
	})

	t.Run("resource_for_each", func(t *testing.T) {
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
resource "aws_s3_bucket" "b" {
  for_each = toset(%s)
  bucket   = "bucket-${each.key}"
}
`, keys(pastLimitN))}, callChild)
		require.Len(t, resources, pastLimitN)
		r := findResource(t, resources, "aws_s3_bucket", fmt.Sprintf("b[%q]", fmt.Sprintf("k%04d", pastLimitN-1)))
		require.Equal(t, fmt.Sprintf("bucket-k%04d", pastLimitN-1), r.Attributes["bucket"].AsString())
	})

	t.Run("data_count", func(t *testing.T) {
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
data "aws_region" "r" {
  count = %d
}
`, pastLimitN)}, callChild)
		require.Len(t, resources, pastLimitN)
		findResource(t, resources, "aws_region", fmt.Sprintf("r[%d]", pastLimitN-1))
	})

	t.Run("data_for_each", func(t *testing.T) {
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
data "aws_region" "r" {
  for_each = toset(%s)
}
`, keys(pastLimitN))}, callChild)
		require.Len(t, resources, pastLimitN)
		findResource(t, resources, "aws_region", fmt.Sprintf("r[%q]", fmt.Sprintf("k%04d", pastLimitN-1)))
	})

	t.Run("references_past_the_old_shape", func(t *testing.T) {
		// A reference to an instance past the old per-block cap resolves to
		// that instance's value, not to unknown.
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
resource "aws_s3_bucket" "b" {
  count  = %d
  bucket = "bucket-${count.index}"
}
resource "aws_s3_bucket" "ref" {
  bucket = aws_s3_bucket.b[%d].bucket
}
`, pastLimitN, pastLimitN-1)}, callChild)
		ref := findResource(t, resources, "aws_s3_bucket", "ref")
		require.Equal(t, fmt.Sprintf("bucket-%d", pastLimitN-1), ref.Attributes["bucket"].AsString())
	})

	t.Run("dynamic_blocks_past_the_old_total", func(t *testing.T) {
		resources := evaluateWithChild(t, New(), map[string]string{"main.tf": fmt.Sprintf(`
resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = %s
    content {
      from_port = ingress.value
    }
  }
}
`, list(pastLimitN))}, callChild)
		sg := findResource(t, resources, "aws_security_group", "sg")
		blocks := sg.Attributes["ingress"].AsValueSlice()
		require.Len(t, blocks, pastLimitN)
	})
}

// Module outputs past the old shape limit are the tuple or object of every
// instance's outputs, not an unknown.
func TestEvaluateModule_ModuleOutputsPastTheOldShapeAreExact(t *testing.T) {
	t.Run("count", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "child", map[string]string{"main.tf": `
variable "in" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.in }
output "out" { value = var.in }
`})
		dir := writeModule(t, root, "root", map[string]string{"main.tf": fmt.Sprintf(`
locals {
  last = module.m[%d].out
}
resource "aws_s3_bucket" "probe" { bucket = local.last }
module "m" {
  source = "../child"
  count  = %d
  in     = "out-${count.index}"
}
`, pastLimitN-1, pastLimitN)})
		resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
		require.NoError(t, err)
		require.Len(t, resources, pastLimitN+1)
		// A local reading module.m[<last>].out only resolves to its value when
		// the caller's module.m output is the tuple of every instance.
		probe := findResource(t, resources, "aws_s3_bucket", "probe")
		require.Equal(t, fmt.Sprintf("out-%d", pastLimitN-1), probe.Attributes["bucket"].AsString())
	})

	t.Run("for_each", func(t *testing.T) {
		var keyList []string
		for i := 0; i < pastLimitN; i++ {
			keyList = append(keyList, fmt.Sprintf(`"k%04d"`, i))
		}
		root := t.TempDir()
		writeModule(t, root, "child", map[string]string{"main.tf": `
variable "in" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.in }
output "out" { value = var.in }
`})
		dir := writeModule(t, root, "root", map[string]string{"main.tf": fmt.Sprintf(`
locals {
  last = module.m["k%04d"].out
}
resource "aws_s3_bucket" "probe" { bucket = local.last }
module "m" {
  source   = "../child"
  for_each = toset([%s])
  in       = "out-${each.key}"
}
`, pastLimitN-1, strings.Join(keyList, ", "))})
		resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
		require.NoError(t, err)
		require.Len(t, resources, pastLimitN+1)
		probe := findResource(t, resources, "aws_s3_bucket", "probe")
		require.Equal(t, fmt.Sprintf("out-k%04d", pastLimitN-1), probe.Attributes["bucket"].AsString())
	})

	t.Run("module_count", func(t *testing.T) {
		root := t.TempDir()
		writeModule(t, root, "child", map[string]string{"main.tf": `
variable "in" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.in }
`})
		dir := writeModule(t, root, "root", map[string]string{"main.tf": fmt.Sprintf(`
module "m" {
  source = "../child"
  count  = %d
  in     = "in-${count.index}"
}
`, pastLimitN)})
		resources, _, _, err := New().EvaluateModule(context.Background(), dir, nil)
		require.NoError(t, err)
		// Module instances keep the child resource's name; the instance index
		// lives in the module address, so every instance is named b.
		var last *ResolvedResource
		for i := range resources {
			if resources[i].Type == "aws_s3_bucket" && resources[i].Attributes["bucket"].AsString() == fmt.Sprintf("in-%d", pastLimitN-1) {
				last = &resources[i]
			}
		}
		require.NotNil(t, last, "the instance past the old per-block cap must be evaluated")
	})
}

// A module whose expansion fully resolves is instantiated, so its directory is
// not also scanned as written.
func TestEvaluateModule_FullyExpandedModuleIsInstantiated(t *testing.T) {
	root := t.TempDir()
	writeModule(t, root, "child", map[string]string{"main.tf": `
variable "in" { type = string }
resource "aws_s3_bucket" "b" { bucket = var.in }
`})
	dir := writeModule(t, root, "root", map[string]string{"main.tf": fmt.Sprintf(`
module "m" {
  source = "../child"
  count  = %d
  in     = "in-${count.index}"
}
`, pastLimitN)})
	e := New()
	resources, _, visited, err := e.EvaluateModule(context.Background(), dir, nil)
	require.NoError(t, err)
	require.Len(t, resources, pastLimitN)
	child := filepath.Join(root, "child")
	require.True(t, visited[child], "the fully instantiated module must be marked as called")
	require.NotContains(t, e.NotEvaluatedDirs(), child)
}

// An evaluation under SetMaxInstances evaluates every instance below the limit.
// A block or module call whose instances are more than the limit has left is
// one representative marked OverBudget, before its instances are built; once
// not even one fits, the evaluation fails. An instance evaluated twice counts
// once.
func TestEvaluateModule_MaxInstances(t *testing.T) {
	const limit = 10
	cases := []struct {
		name  string
		root  string
		mod   string
		built int
		// overBudget is the number of built instances marked OverBudget, or
		// declared by a module call marked so.
		overBudget int
		// over, when set, is the number of instances measured past the limit.
		over int64
	}{
		{name: "a for_each over the limit", root: `resource "terraform_data" "x" {
  for_each = toset(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"])
}`, built: 1, overBudget: 1},
		{name: "a hostile module count", root: `module "m" {
  source = "./mod"
  count  = 1000000000
}`, mod: `resource "terraform_data" "y" {}`, built: 1, overBudget: 1},
		{name: "a block without count or for_each", root: `resource "terraform_data" "x" { count = 10 }
resource "terraform_data" "y" {}`, over: 11},
		{
			// Each call reads the other, so a pre-pass evaluates both first.
			name: "module calls that read each other",
			root: `module "a" {
  source = "./mod"
  in     = module.b.out
}
module "b" {
  source = "./mod"
  in     = module.a.out
}`,
			mod: `variable "in" { default = "a" }
resource "terraform_data" "y" {
  count = 4
  input = var.in
}
output "out" { value = "b" }`,
			built: 8,
		},
		{
			// A resource a module call reads is evaluated before the call.
			name: "a resource read by a module call",
			root: `resource "terraform_data" "x" { count = 8 }
module "m" {
  source = "./mod"
  in     = terraform_data.x[0].id
}`,
			mod: `variable "in" {}
resource "terraform_data" "y" { input = var.in }`,
			built: 9,
		},
		{
			// Without a limit, the second call would reuse the first's
			// evaluation and count nothing.
			name: "two calls of a module with the same inputs",
			root: `module "a" { source = "./mod" }
module "b" { source = "./mod" }`,
			mod:        `resource "terraform_data" "y" { count = 5 }`,
			built:      6,
			overBudget: 1,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			dir := writeModule(t, root, "root", map[string]string{"main.tf": c.root})
			if c.mod != "" {
				writeModule(t, dir, "mod", map[string]string{"main.tf": c.mod})
			}
			e := New()
			e.SetMaxInstances(limit)
			resources, _, _, err := e.EvaluateModule(context.Background(), dir, nil)
			if c.over == 0 {
				require.NoError(t, err)
				require.Len(t, resources, c.built)
				overBudget := 0
				for _, r := range resources {
					if r.OverBudget || slices.ContainsFunc(r.CallChain, func(s CallSite) bool { return s.OverBudget }) {
						overBudget++
					}
				}
				require.Equal(t, c.overBudget, overBudget)
				return
			}
			var exceeded *resolver.BudgetExceededError
			require.ErrorAs(t, err, &exceeded)
			require.Equal(t, resolver.BudgetExceededError{
				Gate: "evaluate", Limit: "instances", Maximum: limit, Measured: c.over,
			}, *exceeded)
		})
	}
}
