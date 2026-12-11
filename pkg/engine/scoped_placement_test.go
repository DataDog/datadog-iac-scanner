// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.

package engine

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/require"
)

// TestPlaceMappedFinding: a finding the platform locator maps keeps the located plan line when the
// mapper leaves it in the plan, and is never dropped for a line the mapper could not detect.
func TestPlaceMappedFinding(t *testing.T) {
	plan := &model.FileMetadata{FilePath: "plan.json"}
	located := model.VulnerabilityLines{Line: 12, ResolvedFile: "plan.json"}
	resource := &model.TFPlanResource{Address: "aws_instance.web"}

	t.Run("mapped to HCL wins", func(t *testing.T) {
		mapped := model.VulnerabilityLines{Line: 3, ResolvedFile: "main.tf", TFPlanResource: resource}
		got := placeMappedFinding(&located, &mapped, plan)
		require.Equal(t, 3, got.Line)
		require.Equal(t, "main.tf", got.ResolvedFile)
	})
	t.Run("fallback in the plan keeps the precise located line", func(t *testing.T) {
		mapped := model.VulnerabilityLines{Line: 2, ResolvedFile: "plan.json", TFPlanResource: resource, TransformedSearchKey: "k"}
		got := placeMappedFinding(&located, &mapped, plan)
		require.Equal(t, 12, got.Line)
		require.Equal(t, resource, got.TFPlanResource, "the mapper's resource metadata carries over")
		require.Equal(t, "k", got.TransformedSearchKey)
	})
	t.Run("fallback in the plan takes the mapper line when the located one is only line 1", func(t *testing.T) {
		unlocated := model.VulnerabilityLines{Line: 1, ResolvedFile: "plan.json"}
		mapped := model.VulnerabilityLines{Line: 2, ResolvedFile: "plan.json", TFPlanResource: resource}
		require.Equal(t, 2, placeMappedFinding(&unlocated, &mapped, plan).Line)
	})
	t.Run("an undetected mapper line never drops the finding", func(t *testing.T) {
		mapped := model.VulnerabilityLines{Line: -1, TFPlanResource: resource}
		got := placeMappedFinding(&located, &mapped, plan)
		require.Equal(t, 12, got.Line)
		require.Equal(t, resource, got.TFPlanResource)
	})
}

// TestSharedBatchLoadsScopedLibrariesOnlyForScopedRules: a shared compilation of legacy rules sees
// the legacy data namespace only; one holding a scoped rule loads the scoped libraries.
func TestSharedBatchLoadsScopedLibrariesOnlyForScopedRules(t *testing.T) {
	legacy := model.QueryMetadata{Query: "legacy", Platform: "Terraform", Content: "package datadog.legacy\n\nx := 1\n"}
	scoped := model.QueryMetadata{Query: "scoped", Platform: "Terraform", Content: "package datadog.scoped\n\nresults contains x if { some x in [input.resources] }\n"}
	q := &QueryLoader{platformLibraries: map[string]source.RegoLibraries{"terraform": {LibraryCode: "package generic.terraform"}}}
	ctx := context.Background()

	legacyPlans := []ruleExecPlan{{mod: mustParseRule(t, legacy)}}
	modules, _ := q.buildSharedPlatformModules(ctx, "terraform", q.platformLibraries["terraform"], []int{0},
		[]model.QueryMetadata{legacy}, legacyPlans)
	for name := range BuiltinScopedModules() {
		require.NotContains(t, modules, name, "a legacy-only batch loads no scoped library")
	}

	scopedPlans := []ruleExecPlan{{mod: mustParseRule(t, scoped)}}
	modules, _ = q.buildSharedPlatformModules(ctx, "terraform", q.platformLibraries["terraform"], []int{0},
		[]model.QueryMetadata{scoped}, scopedPlans)
	for name := range BuiltinScopedModules() {
		require.Contains(t, modules, name, "a batch with a scoped rule loads the scoped libraries")
	}
}

func mustParseRule(t *testing.T, q model.QueryMetadata) *ast.Module {
	t.Helper()
	mod, err := ast.ParseModuleWithOpts(q.Query+".rego", q.Content, ast.ParserOptions{RegoVersion: ast.RegoV1})
	require.NoError(t, err)
	return mod
}

// TestScopedPayloadCarriesContractType: each resource of the Rego input carries its contract type,
// which link-state checks read; open_blocks and conditional are not part of the input.
func TestScopedPayloadCarriesContractType(t *testing.T) {
	r := &ScopedResource{
		ID: "aws_s3_bucket.b", Type: "aws_s3_bucket", Attrs: map[string]any{},
		OpenBlocks: map[string]bool{"versioning": true},
	}
	u := &ScopedUnit{
		Resources: map[string][]*ScopedResource{"aws_s3_bucket": {r}},
		ByID:      map[string]*ScopedResource{r.ID: r},
	}
	payload := ScopedUnitPayload(u)
	byID := payload["resources"].(map[string]any)["aws_s3_bucket"].(map[string]any)
	res := byID["aws_s3_bucket.b"].(map[string]any)
	require.Equal(t, "aws_s3_bucket", res["type"])
	require.NotContains(t, res, "open_blocks")
	require.NotContains(t, res, "conditional")
}
