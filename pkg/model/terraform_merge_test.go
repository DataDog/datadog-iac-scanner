/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

func terraformFinding(source, chain, value string) Vulnerability {
	return Vulnerability{
		FileID: source + chain + value, FileName: "modules/s3/main.tf", Platform: "Terraform",
		ResourceType: "aws_s3_bucket", ResourceName: "this", QueryID: "q", Line: 3,
		ModuleCallChain: chain, TerraformSource: source, Value: &value,
	}
}

// An HCL and a plan finding of one identity merge into the HCL record,
// whatever order they are saved in, even when the plan finding orders first.
func TestFirstFindingPerIdentity_MergesTerraformSourcesInAnyOrder(t *testing.T) {
	hcl := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "z-static")
	planA := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "a-computed")
	planB := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "b-computed")
	other := terraformFinding(TerraformSourceHCL, "main.tf|module.other", "z-static")
	want := hcl
	want.TerraformSource = TerraformSourceTFPlanHCL

	rng := rand.New(rand.NewSource(1))
	for range 50 {
		findings := []Vulnerability{hcl, planA, planB, other}
		rng.Shuffle(len(findings), func(i, j int) { findings[i], findings[j] = findings[j], findings[i] })
		got := FirstFindingPerIdentity(findings)
		require.Len(t, got, 2)
		require.Contains(t, got, want)
		require.Contains(t, got, other)
	}
}

// A plan finding falls back to the key-free call chain only when the HCL scan reports the module
// instance without its key (an unresolved count or for_each).
func TestFirstFindingPerIdentity_UnresolvedModuleKey(t *testing.T) {
	plan := terraformFinding(TerraformSourceTFPlan, `main.tf|module.s3["a"]`, "computed")
	plan.ConfigModuleCallChain = "main.tf|module.s3"

	unresolved := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	got := FirstFindingPerIdentity([]Vulnerability{plan, unresolved})
	require.Len(t, got, 1)
	require.Equal(t, TerraformSourceTFPlanHCL, got[0].TerraformSource)
	require.Equal(t, "main.tf|module.s3", got[0].ModuleCallChain)

	exact := terraformFinding(TerraformSourceHCL, `main.tf|module.s3["a"]`, "static")
	sibling := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	got = FirstFindingPerIdentity([]Vulnerability{plan, exact, sibling})
	require.Len(t, got, 2, "an exact instance match is kept over the key-free fallback")
	for i := range got {
		if got[i].ModuleCallChain == `main.tf|module.s3["a"]` {
			require.Equal(t, TerraformSourceTFPlanHCL, got[i].TerraformSource)
		} else {
			require.Equal(t, TerraformSourceHCL, got[i].TerraformSource)
		}
	}

	alone := FirstFindingPerIdentity([]Vulnerability{plan})
	require.Equal(t, `main.tf|module.s3["a"]`, alone[0].ModuleCallChain, "no HCL finding: the exact chain stays")
}

// allOrders returns every order of findings.
func allOrders(findings []Vulnerability) [][]Vulnerability {
	if len(findings) <= 1 {
		return [][]Vulnerability{append([]Vulnerability(nil), findings...)}
	}
	var out [][]Vulnerability
	for i := range findings {
		rest := append(append([]Vulnerability(nil), findings[:i]...), findings[i+1:]...)
		for _, p := range allOrders(rest) {
			out = append(out, append([]Vulnerability{findings[i]}, p...))
		}
	}
	return out
}

// Two HCL findings of one identity at different lines and a plan finding: in every order, the
// merge reports the first HCL finding, and merging any two first then the
// third gives the same finding.
func TestMergeDuplicates_AnyOrder(t *testing.T) {
	h1 := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	h1.Line = 5
	h2 := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	h2.Line = 9
	p := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "computed")
	p.Line = 9
	want := h1
	want.TerraformSource = TerraformSourceTFPlanHCL

	orders := allOrders([]Vulnerability{h1, h2, p})
	require.Len(t, orders, 6)
	for _, order := range orders {
		got := FirstFindingPerIdentity(append([]Vulnerability(nil), order...))
		require.Equal(t, []Vulnerability{want}, got)
		require.Equal(t, want, MergeDuplicates(&order[0], &order[1], &order[2]))
		stepped := MergeDuplicates(&order[0], &order[1])
		require.Equal(t, want, MergeDuplicates(&stepped, &order[2]), "merged in steps")
	}
}

// Two plan findings at different lines with different values and an HCL finding: every grouping
// of the merge reports the HCL finding, its value included, so reducing a finding set in steps
// does not depend on which findings meet first.
func TestMergeDuplicates_AnyGrouping(t *testing.T) {
	h := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	h.Line = 5
	planA := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "z-computed")
	planB := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "a-computed")
	planB.Line = 9
	want := h
	want.TerraformSource = TerraformSourceTFPlanHCL

	for _, order := range allOrders([]Vulnerability{h, planA, planB}) {
		require.Equal(t, want, MergeDuplicates(&order[0], &order[1], &order[2]))
		left := MergeDuplicates(&order[0], &order[1])
		require.Equal(t, want, MergeDuplicates(&left, &order[2]), "first two merged first")
		right := MergeDuplicates(&order[1], &order[2])
		require.Equal(t, want, MergeDuplicates(&order[0], &right), "last two merged first")
	}
}

// When only some levels of a nested module chain are unresolved, the HCL scan keeps the keys of
// the others: the plan finding merges with the chain that drops the unresolved keys only.
func TestFirstFindingPerIdentity_PartlyUnresolvedModuleKeys(t *testing.T) {
	plan := terraformFinding(TerraformSourceTFPlan, `main.tf|module.outer["prod"].module.inner["a"]`, "computed")
	plan.ConfigModuleCallChain = "main.tf|module.outer.module.inner"
	hcl := terraformFinding(TerraformSourceHCL, `main.tf|module.outer["prod"].module.inner`, "static")
	other := terraformFinding(TerraformSourceHCL, `main.tf|module.outer["dev"].module.inner`, "static")

	got := FirstFindingPerIdentity([]Vulnerability{plan, hcl, other})
	require.Len(t, got, 2)
	for i := range got {
		if got[i].ModuleCallChain == `main.tf|module.outer["prod"].module.inner` {
			require.Equal(t, TerraformSourceTFPlanHCL, got[i].TerraformSource)
		} else {
			require.Equal(t, TerraformSourceHCL, got[i].TerraformSource, "another instance's finding is left alone")
		}
	}
}

func TestUnkeyedChains(t *testing.T) {
	require.Nil(t, unkeyedChains("main.tf|module.a.module.b"))
	require.Equal(t, []string{"main.tf|module.a"}, unkeyedChains(`main.tf|module.a[0]`))
	require.Equal(t, []string{
		`main.tf|module.a["k|v"].module.b`,
		`main.tf|module.a.module.b["x.y"]`,
		"main.tf|module.a.module.b",
	}, unkeyedChains(`main.tf|module.a["k|v"].module.b["x.y"]`))
}

// The change action that matters most is kept in every order, an HCL finding having none, and the
// merged finding is importing when any plan finding is, not only the one whose action is kept.
func TestMergeDuplicates_ChangeActionAnyOrder(t *testing.T) {
	h := terraformFinding(TerraformSourceHCL, "main.tf|module.s3", "static")
	noOp := terraformFinding(TerraformSourceTFPlan, "main.tf|module.s3", "computed")
	noOp.ChangeAction, noOp.ChangeImporting = "no_op", true
	update := noOp
	update.ChangeAction, update.ChangeImporting = "update", false
	for _, order := range allOrders([]Vulnerability{h, noOp, update}) {
		got := FirstFindingPerIdentity(append([]Vulnerability(nil), order...))
		require.Len(t, got, 1)
		require.Equal(t, "update", got[0].ChangeAction)
		require.True(t, got[0].ChangeImporting)
		stepped := MergeDuplicates(&order[0], &order[1])
		require.Equal(t, got[0], MergeDuplicates(&stepped, &order[2]), "merged in steps")
	}
	for _, order := range allOrders([]Vulnerability{noOp, update}) {
		got := FirstFindingPerIdentity(append([]Vulnerability(nil), order...))[0]
		require.Equal(t, "update", got.ChangeAction)
		require.True(t, got.ChangeImporting)
	}
}
