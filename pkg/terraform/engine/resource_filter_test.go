/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfengine

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/stretchr/testify/require"
)

func tfOccurrence(root, address string, complete bool) *model.ResourceOccurrence {
	return &model.ResourceOccurrence{Terraform: &model.TerraformResourceOccurrence{Root: root, Address: address, Complete: complete}}
}

// filterCase is a filter with the rule configs and module caller of the findings it is given.
type filterCase struct {
	f           *resourceFilter
	ruleConfigs map[string]config.IacRuleConfig
	caller      *model.FileMetadata
}

func (c *filterCase) droppedByResourceFilters(ctx context.Context, v *model.Vulnerability, index engine.DocumentOccurrenceIndex) bool {
	return c.f.dropped(ctx, c.ruleConfigs, v, c.caller, index)
}

func filterInspector(global []string, ruleConfigs map[string]config.IacRuleConfig) *filterCase {
	entries := make([]config.IacResourceEntry, len(global))
	for i, id := range global {
		entries[i] = entry(id)
	}
	return &filterCase{f: &resourceFilter{ignore: entries}, ruleConfigs: ruleConfigs}
}

// A finding standing for every instance of a declaration is dropped when
// every instance is matched, and only then.
func TestDroppedByResourceFiltersDeclarationInstances(t *testing.T) {
	declaration := func(complete bool) *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", QueryID: "q", FileName: "/repo/main.tf",
			ResourceOccurrences: []*model.ResourceOccurrence{
				tfOccurrence("/repo", `aws_s3_bucket.logs["a"]`, complete),
				tfOccurrence("/repo", `aws_s3_bucket.logs["b"]`, complete),
			}}
	}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		entries  []string
		complete bool
		want     bool
	}{
		"every instance listed":            {[]string{`aws_s3_bucket.logs["a"]`, `aws_s3_bucket.logs["b"]`}, true, true},
		"one instance listed":              {[]string{`aws_s3_bucket.logs["a"]`}, true, false},
		"declaration":                      {[]string{"aws_s3_bucket.logs"}, true, true},
		"keyed entries, instances unknown": {[]string{`aws_s3_bucket.logs["a"]`, `aws_s3_bucket.logs["b"]`}, false, false},
		"declaration, instances unknown":   {[]string{"aws_s3_bucket.logs"}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, filterInspector(tc.entries, nil).droppedByResourceFilters(ctx, declaration(tc.complete), nil))
		})
	}
}

func TestDroppedByResourceFiltersKeeps(t *testing.T) {
	ctx := context.Background()
	c := filterInspector([]string{"module.network", "aws_s3_bucket.logs"}, nil)
	for name, v := range map[string]*model.Vulnerability{
		// A module call block or a provider stands for no resource: a module
		// prefix only covers the resources under the call.
		"no resource": {Platform: "Terraform", ResourceType: "module", ResourceName: "network"},
		"other platform": {Platform: "Kubernetes", ResourceOccurrences: []*model.ResourceOccurrence{
			tfOccurrence("/repo", "aws_s3_bucket.logs", true),
		}},
		"unreadable address": {Platform: "Terraform", ResourceOccurrences: []*model.ResourceOccurrence{
			tfOccurrence("/repo", "aws_s3_bucket.logs", true), tfOccurrence("/repo", "not an address", true),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			require.False(t, c.droppedByResourceFilters(ctx, v, nil))
		})
	}
	require.False(t, (&filterCase{}).droppedByResourceFilters(ctx, &model.Vulnerability{Platform: "Terraform"}, nil))
}

func TestDroppedByResourceFiltersPlanAddress(t *testing.T) {
	ctx := context.Background()
	c := filterInspector([]string{`module.vpc.aws_s3_bucket.logs[0]`}, nil)
	require.True(t, c.droppedByResourceFilters(ctx,
		&model.Vulnerability{Platform: "terraform", PlanAddress: "module.vpc.aws_s3_bucket.logs[0]"}, nil))
	require.False(t, c.droppedByResourceFilters(ctx,
		&model.Vulnerability{Platform: "terraform", PlanAddress: "module.vpc.aws_s3_bucket.logs[1]"}, nil))
}

// A finding without resolved occurrences falls back to the declaration its
// resource type and name give in its document, with the addresses evaluation
// gave it, so a module's resource is not matched by a root entry.
func TestDroppedByResourceFiltersDeclarationFallback(t *testing.T) {
	ctx := context.Background()
	moduleResource := &model.ResourceOccurrence{
		StructuralPath: model.SourcePath{{Key: "resource"}, {Key: "aws_s3_bucket"}, {Key: "this"}},
		Terraform:      &model.TerraformResourceOccurrence{Root: "/repo", Address: "module.m.aws_s3_bucket.this", Complete: true},
	}
	data := &model.ResourceOccurrence{
		StructuralPath: model.SourcePath{{Key: "data"}, {Key: "aws_ami"}, {Key: "this"}},
		Terraform:      &model.TerraformResourceOccurrence{Root: "/repo", Address: "module.m.data.aws_ami.this", Complete: true},
	}
	index := engine.DocumentOccurrenceIndex{"doc": {moduleResource, data}}
	finding := func(typ string) *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", FileID: "doc", ResourceType: typ, ResourceName: "this"}
	}
	require.False(t, filterInspector([]string{"aws_s3_bucket.this"}, nil).droppedByResourceFilters(ctx, finding("aws_s3_bucket"), index))
	require.True(t, filterInspector([]string{"module.m.aws_s3_bucket.this"}, nil).droppedByResourceFilters(ctx, finding("aws_s3_bucket"), index))
	require.True(t, filterInspector([]string{"module.m.data.aws_ami.this"}, nil).droppedByResourceFilters(ctx, finding("aws_ami"), index))
	require.True(t, filterInspector([]string{"module.m.data.aws_ami.this"}, nil).droppedByResourceFilters(ctx, finding("data.aws_ami"), index))
	require.False(t, filterInspector([]string{"module.m"}, nil).droppedByResourceFilters(ctx, finding("aws_iam_role"), index))
}

func TestResourceFiltersUseOriginalEmptyName(t *testing.T) {
	const typ = "aws_s3_bucket"
	const address = "aws_s3_bucket.aws_s3_bucket"
	occurrence := tfOccurrence("/repo", address, true)
	occurrence.StructuralPath = model.SourcePath{{Key: "resource"}, {Key: typ}, {Key: typ}}
	index := engine.DocumentOccurrenceIndex{"doc": {occurrence}}
	finding := &model.Vulnerability{Platform: "Terraform", FileID: "doc", ResourceType: typ, ResourceName: typ}

	filter := filterInspector([]string{address}, nil)
	require.True(t, filter.droppedByResourceFilters(t.Context(), finding, index))
	finding.IdentityResourceNameSet = true
	require.False(t, filter.droppedByResourceFilters(t.Context(), finding, index))
	finding.ResourceOccurrences = []*model.ResourceOccurrence{occurrence}
	require.True(t, filter.droppedByResourceFilters(t.Context(), finding, index))
}

// Rule entries are looked up as the rule's other settings are: by its
// canonical ID first, then its legacy IDs.
func TestDroppedByResourceFiltersRuleLookup(t *testing.T) {
	ctx := context.Background()
	entry := []config.IacResourceEntry{entry("aws_s3_bucket.logs")}
	v := func() *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", QueryID: "new-id", LegacyQueryID: "old-id",
			ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", "aws_s3_bucket.logs", true)}}
	}
	require.True(t, filterInspector(nil, map[string]config.IacRuleConfig{"old-id": {IgnoreResources: entry}}).
		droppedByResourceFilters(ctx, v(), nil))
	// The canonical ID's config wins, even without entries.
	require.False(t, filterInspector(nil, map[string]config.IacRuleConfig{"new-id": {}, "old-id": {IgnoreResources: entry}}).
		droppedByResourceFilters(ctx, v(), nil))
	require.False(t, filterInspector(nil, map[string]config.IacRuleConfig{"other": {IgnoreResources: entry}}).
		droppedByResourceFilters(ctx, v(), nil))
}

// An entry with paths applies when the finding's file, its module caller, or
// the root module of its resources matches.
func TestDroppedByResourceFiltersPaths(t *testing.T) {
	ctx := context.Background()
	scoped := func(paths ...string) *filterCase {
		entries := []config.IacResourceEntry{entry("module.m", paths...)}
		return &filterCase{f: &resourceFilter{ignore: entries}, caller: &model.FileMetadata{FilePath: "/repo/envs/prod/main.tf"}}
	}
	v := &model.Vulnerability{
		Platform: "Terraform", FileName: "/repo/modules/m/main.tf",
		ResourceOccurrences: []*model.ResourceOccurrence{
			tfOccurrence("/repo/envs/prod", "module.m.aws_s3_bucket.this", true),
		},
	}
	require.True(t, scoped("/repo/modules/**").droppedByResourceFilters(ctx, v, nil), "the module file")
	require.True(t, scoped("/repo/envs/prod/main.tf").droppedByResourceFilters(ctx, v, nil), "the caller file")
	require.True(t, scoped("/repo/envs/prod").droppedByResourceFilters(ctx, v, nil), "the root directory")
	require.False(t, scoped("/repo/envs/staging/**").droppedByResourceFilters(ctx, v, nil))

	plan := &model.Vulnerability{Platform: "Terraform", FileName: "/repo/plans/prod.json", PlanAddress: "module.m.aws_s3_bucket.this",
		PlanRootDir: "/repo/envs/prod"}
	require.True(t, scoped("/repo/envs/prod/**").droppedByResourceFilters(ctx, plan, nil), "the plan's root directory")
	require.True(t, scoped("/repo/plans/**").droppedByResourceFilters(ctx, plan, nil), "the plan file")
	require.False(t, scoped("/repo/envs/staging/**").droppedByResourceFilters(ctx, plan, nil))
}

func onlyInspector(only, ignore []string, ruleConfigs map[string]config.IacRuleConfig) *filterCase {
	entries := func(ids []string) []config.IacResourceEntry {
		out := make([]config.IacResourceEntry, len(ids))
		for i, id := range ids {
			out[i] = entry(id)
		}
		return out
	}
	return &filterCase{f: &resourceFilter{ignore: entries(ignore), only: entries(only)}, ruleConfigs: ruleConfigs}
}

// only-resources keeps a finding when any of its instances is covered.
func TestOnlyResourcesDeclarationInstances(t *testing.T) {
	declaration := func(complete bool) *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", QueryID: "q", FileName: "/repo/main.tf",
			ResourceOccurrences: []*model.ResourceOccurrence{
				tfOccurrence("/repo", `aws_s3_bucket.logs["a"]`, complete),
				tfOccurrence("/repo", `aws_s3_bucket.logs["b"]`, complete),
			}}
	}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		only     []string
		complete bool
		dropped  bool
	}{
		"one instance listed":                         {[]string{`aws_s3_bucket.logs["a"]`}, true, false},
		"declaration":                                 {[]string{"aws_s3_bucket.logs"}, true, false},
		"other instance":                              {[]string{`aws_s3_bucket.logs["c"]`}, true, true},
		"other resource":                              {[]string{"aws_s3_bucket.other"}, true, true},
		"keyed entry, instances unknown":              {[]string{`aws_s3_bucket.logs["c"]`}, false, false},
		"keyed entry of another declaration, unknown": {[]string{`aws_s3_bucket.other["c"]`}, false, true},
		"declaration, instances unknown":              {[]string{"aws_s3_bucket.logs"}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.dropped, onlyInspector(tc.only, nil, nil).droppedByResourceFilters(ctx, declaration(tc.complete), nil))
		})
	}
}

func TestOnlyResourcesPlanAddress(t *testing.T) {
	ctx := context.Background()
	c := onlyInspector([]string{`module.vpc.aws_s3_bucket.logs[0]`}, nil, nil)
	require.False(t, c.droppedByResourceFilters(ctx,
		&model.Vulnerability{Platform: "terraform", PlanAddress: "module.vpc.aws_s3_bucket.logs[0]"}, nil))
	require.True(t, c.droppedByResourceFilters(ctx,
		&model.Vulnerability{Platform: "terraform", PlanAddress: "module.vpc.aws_s3_bucket.logs[1]"}, nil))
}

// A Terraform finding standing for no known resource is dropped; a finding of
// another platform is untouched.
func TestOnlyResourcesFindingsWithoutResource(t *testing.T) {
	ctx := context.Background()
	c := onlyInspector([]string{"module.network"}, nil, nil)
	require.True(t, c.droppedByResourceFilters(ctx, &model.Vulnerability{Platform: "Terraform", ResourceType: "variable", ResourceName: "x"}, nil))
	require.True(t, c.droppedByResourceFilters(ctx, &model.Vulnerability{Platform: "Terraform", ResourceType: "module", ResourceName: "network"}, nil))
	require.False(t, c.droppedByResourceFilters(ctx, &model.Vulnerability{Platform: "Kubernetes", ResourceType: "Deployment"}, nil))
}

func TestOnlyResourcesIgnoreWins(t *testing.T) {
	ctx := context.Background()
	v := func() *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform",
			ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", "module.payments.aws_s3_bucket.tmp", true)}}
	}
	require.False(t, onlyInspector([]string{"module.payments"}, nil, nil).droppedByResourceFilters(ctx, v(), nil))
	require.True(t, onlyInspector([]string{"module.payments"}, []string{"module.payments.aws_s3_bucket.tmp"}, nil).
		droppedByResourceFilters(ctx, v(), nil))
}

// Global and rule entries both restrict a rule's findings; rule entries only
// restrict that rule.
func TestOnlyResourcesGlobalAndRule(t *testing.T) {
	ctx := context.Background()
	v := func(rule string) *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", QueryID: rule,
			ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", "module.payments.aws_s3_bucket.tmp", true)}}
	}
	rule := func(id string) map[string]config.IacRuleConfig {
		return map[string]config.IacRuleConfig{"r": {OnlyResources: []config.IacResourceEntry{entry(id)}}}
	}
	require.False(t, onlyInspector(nil, nil, rule("module.payments")).droppedByResourceFilters(ctx, v("r"), nil))
	require.True(t, onlyInspector(nil, nil, rule("module.other")).droppedByResourceFilters(ctx, v("r"), nil))
	require.False(t, onlyInspector(nil, nil, rule("module.other")).droppedByResourceFilters(ctx, v("other-rule"), nil))
	require.True(t, onlyInspector([]string{"module.payments"}, nil, rule("module.other")).droppedByResourceFilters(ctx, v("r"), nil))
	require.True(t, onlyInspector([]string{"module.other"}, nil, rule("module.payments")).droppedByResourceFilters(ctx, v("r"), nil))
	require.False(t, onlyInspector([]string{"module.*"}, nil, rule("module.payments")).droppedByResourceFilters(ctx, v("r"), nil))
}

func TestOnlyResourcesPaths(t *testing.T) {
	ctx := context.Background()
	scoped := func(paths ...string) *filterCase {
		entries := []config.IacResourceEntry{entry("module.m", paths...)}
		return &filterCase{f: &resourceFilter{only: entries}}
	}
	v := &model.Vulnerability{Platform: "Terraform", FileName: "/repo/modules/m/main.tf",
		ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo/envs/prod", "module.m.aws_s3_bucket.this", true)}}
	require.False(t, scoped("/repo/envs/prod").droppedByResourceFilters(ctx, v, nil))
	require.True(t, scoped("/repo/envs/staging/**").droppedByResourceFilters(ctx, v, nil))
}

// A resource with a Unicode name is matched like any other.
func TestResourceFiltersUnicodeNames(t *testing.T) {
	ctx := context.Background()
	v := func() *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform",
			ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", "aws_s3_bucket.café", true)}}
	}
	require.True(t, filterInspector([]string{"**"}, nil).droppedByResourceFilters(ctx, v(), nil))
	require.False(t, onlyInspector([]string{"**"}, nil, nil).droppedByResourceFilters(ctx, v(), nil))
	require.True(t, onlyInspector([]string{"aws_s3_bucket.logs"}, nil, nil).droppedByResourceFilters(ctx, v(), nil))

	continued := &model.Vulnerability{Platform: "Terraform",
		ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", "aws_s3_bucket.a·b", true)}}
	require.True(t, filterInspector([]string{"**"}, nil).droppedByResourceFilters(ctx, continued, nil))
	require.False(t, onlyInspector([]string{"aws_s3_bucket.a·b"}, nil, nil).droppedByResourceFilters(ctx, continued, nil))
}

// A written module file indexes every call reaching it. The fallback of a
// finding routed to one call only uses that call's resources, so an entry
// scoped to another root does not drop it.
func TestDroppedByResourceFiltersFallbackKeepsTheRoutedCall(t *testing.T) {
	ctx := context.Background()
	occurrenceOf := func(root, chain string) *model.ResourceOccurrence {
		return &model.ResourceOccurrence{
			StructuralPath: model.SourcePath{{Key: "resource"}, {Key: "aws_s3_bucket"}, {Key: "this"}},
			Terraform: &model.TerraformResourceOccurrence{
				Root: root, Address: "module.m.aws_s3_bucket.this", Complete: true, CallChainKey: chain,
			},
		}
	}
	index := engine.DocumentOccurrenceIndex{"module-file": {
		occurrenceOf("/repo/stack-a", "stack-a/main.tf|module.m"),
		occurrenceOf("/repo/stack-b", "stack-b/main.tf|module.m"),
	}}
	finding := func(chain string) *model.Vulnerability {
		return &model.Vulnerability{Platform: "Terraform", FileID: "module-file", FileName: "/cache/m/main.tf",
			ResourceType: "aws_s3_bucket", ResourceName: "this", ModuleCallChain: chain}
	}
	scoped := func(paths ...string) *filterCase {
		return &filterCase{f: &resourceFilter{ignore: []config.IacResourceEntry{entry("module.m", paths...)}}}
	}
	require.False(t, scoped("/repo/stack-a/**").droppedByResourceFilters(ctx, finding("stack-b/main.tf|module.m"), index))
	require.True(t, scoped("/repo/stack-a/**").droppedByResourceFilters(ctx, finding("stack-a/main.tf|module.m"), index))
	require.True(t, scoped("/repo/stack-b/**").droppedByResourceFilters(ctx, finding("stack-b/main.tf|module.m"), index))
}

// The router of the results rules applies the scan's entries to their
// findings, each by the resource it stands for.
func TestModuleCallRouterResourceFilters(t *testing.T) {
	ctx := context.Background()
	finding := func(address string) model.Vulnerability {
		return model.Vulnerability{Platform: "Terraform", QueryID: "q", FileName: "/repo/main.tf",
			ResourceOccurrences: []*model.ResourceOccurrence{tfOccurrence("/repo", address, true)}}
	}
	for name, tc := range map[string]struct {
		ignore, only []config.IacResourceEntry
		kept         string
	}{
		"only-resources":   {only: []config.IacResourceEntry{entry("aws_s3_bucket.a")}, kept: "aws_s3_bucket.a"},
		"ignore-resources": {ignore: []config.IacResourceEntry{entry("aws_s3_bucket.a")}, kept: "aws_s3_bucket.b"},
	} {
		t.Run(name, func(t *testing.T) {
			o := NewOrchestrator()
			o.SetResourceSettings(tc.ignore, tc.only)
			got := o.ModuleCallRouter(nil, "/repo").Route(ctx, nil,
				[]model.Vulnerability{finding("aws_s3_bucket.a"), finding("aws_s3_bucket.b")}, make([]*tfeval.ResolvedResource, 2))
			require.Len(t, got, 1)
			require.Equal(t, tc.kept, got[0].ResourceOccurrences[0].Terraform.Address)
		})
	}
}

// entry returns the entry of a pattern, as the configuration parses it.
func entry(resourceID string, paths ...string) config.IacResourceEntry {
	e, err := config.NewIacResourceEntry(resourceID, paths...)
	if err != nil {
		panic(err)
	}
	return e
}
