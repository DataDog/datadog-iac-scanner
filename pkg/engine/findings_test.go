/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
)

// instanceFindings are the findings the instances of one count-expanded
// resource block raise: one per instance document, all of one identity.
func instanceFindings(instances int, line int) []model.Vulnerability {
	out := make([]model.Vulnerability, 0, instances)
	for i := 0; i < instances; i++ {
		out = append(out, model.Vulnerability{
			FileName: "modules/app/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: "replica",
			ModuleCallChain: "stack/main.tf|module.app",
			Line:            line + i, SearchKey: "aws_s3_bucket[replica].acl",
		})
	}
	return out
}

// decodeAll gives set the findings a rule raised, in the order
// DecodeQueryResults would, and returns what it kept.
func decodeAll(set *findingSet, raised []model.Vulnerability) []model.Vulnerability {
	for i := range raised {
		v := raised[i]
		set.addRouted(context.Background(), &Inspector{}, &v)
	}
	return set.findings()
}

func TestFindingSet_KeepsTheFirstFindingOfEachIdentity(t *testing.T) {
	set := newFindingSet(true, nil)
	raised := instanceFindings(3, 10)
	other := raised[0]
	other.ResourceName = "primary"
	raised = append(raised, other)

	got := decodeAll(set, raised)

	require.Len(t, got, 2)
	require.Equal(t, 10, got[0].Line, "the first instance's finding is the one kept")
	require.Equal(t, "primary", got[1].ResourceName, "a different identity is kept on its own")
}

// The replacement path must not depend on arrival: a later-arriving finding
// with a lower order displaces the retained duplicate, including on
// same-line ties, and what the set keeps is what storage keeps.
func TestFindingSet_KeepsTheFirstFindingWhateverTheArrivalOrder(t *testing.T) {
	raised := instanceFindings(3, 10)
	tie := raised[0]
	tie.SearchValue = "z" // same file, line and search key, lower order without it
	raised = append(raised, tie)

	orders := [][]int{
		{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 3, 0, 1}, {1, 0, 3, 2}, {3, 0, 2, 1},
	}
	var want []model.Vulnerability
	for _, order := range orders {
		arriving := make([]model.Vulnerability, 0, len(order))
		for _, i := range order {
			arriving = append(arriving, raised[i])
		}

		kept := decodeAll(newFindingSet(true, nil), arriving)
		require.Len(t, kept, 1)
		stored := model.FirstFindingPerIdentity(append([]model.Vulnerability(nil), arriving...))
		require.Equal(t, stored, kept,
			"what the set keeps must be what storage keeps, whatever the arrival order")

		canonical := append([]model.Vulnerability(nil), kept...)
		model.SortFindings(canonical)
		if want == nil {
			want = canonical
			require.Equal(t, 10, canonical[0].Line, "the earliest line is the one kept")
			require.Empty(t, canonical[0].SearchValue, "the same-line tie goes to the lower search value")
			continue
		}
		require.Equal(t, want, canonical, "the kept finding must not depend on the arrival order")
	}
}

// What the set keeps must be what the scan reports, so that keeping findings
// as they are decoded cannot change a report.
func TestFindingSet_KeepsWhatStorageReports(t *testing.T) {
	ctx := context.Background()
	raised := append(instanceFindings(3, 10), instanceFindings(2, 40)...)
	raised[3].ResourceName = "other"
	raised[4].ResourceName = "other"

	direct := storage.NewMemoryStorage()
	require.NoError(t, direct.SaveVulnerabilities(ctx, append([]model.Vulnerability(nil), raised...)))
	want, err := direct.GetVulnerabilities(ctx, "")
	require.NoError(t, err)

	kept := decodeAll(newFindingSet(true, nil), raised)
	reduced := storage.NewMemoryStorage()
	require.NoError(t, reduced.SaveVulnerabilities(ctx, append([]model.Vulnerability(nil), kept...)))
	got, err := reduced.GetVulnerabilities(ctx, "")
	require.NoError(t, err)

	require.Equal(t, want, got)
	require.ElementsMatch(t, want, kept, "nothing is left for storage to deduplicate")
}

type funcRouter struct {
	fn func(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability
}

func (r funcRouter) Route(ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability {
	return r.fn(ctx, ruleConfigs, vulns)
}

func (r funcRouter) Occurrences(string) []*model.ResourceOccurrence { return nil }

// Two instances of one block share an identity, and a caller deduplicated
// onto the earlier instance is not a caller of the later one. Routing after
// keeping one finding would report only the later instance's callers.
func TestFindingSet_RoutesBeforeKeepingAnIdentity(t *testing.T) {
	chain := "stack/main.tf|module.app"
	finding := func(docID string, line int) model.Vulnerability {
		return model.Vulnerability{
			FileID: docID, FileName: "modules/app/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: "replica", ModuleCallChain: chain, Line: line,
		}
	}
	router := funcRouter{fn: func(_ context.Context, _ map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability {
		out := make([]model.Vulnerability, 0, len(vulns))
		for _, v := range vulns {
			out = append(out, v)
			if v.FileID == "doc-early" {
				cp := v
				cp.FileID = "doc-other"
				cp.ModuleCallChain = "other/main.tf|module.app"
				out = append(out, cp)
			}
		}
		return out
	}}

	kept := decodeAll(newFindingSet(true, router), []model.Vulnerability{
		finding("doc-later", 20),
		finding("doc-early", 10),
	})
	var chains []string
	for i := range kept {
		chains = append(chains, kept[i].ModuleCallChain)
	}
	require.ElementsMatch(t, []string{chain, "other/main.tf|module.app"}, chains)
}

func TestTerraformBlockOccurrencesSelectsIndexedInstanceAndKind(t *testing.T) {
	occurrences := []*model.ResourceOccurrence{
		{StructuralPath: model.SourcePath{{Key: "resource"}, {Key: "aws_example"}, {Key: "same"}}, Terraform: &model.TerraformResourceOccurrence{Address: "aws_example.same[0]"}},
		{StructuralPath: model.SourcePath{{Key: "resource"}, {Key: "aws_example"}, {Key: "same"}}, Terraform: &model.TerraformResourceOccurrence{Address: "aws_example.same[1]"}},
		{StructuralPath: model.SourcePath{{Key: "data"}, {Key: "aws_example"}, {Key: "same"}}, Terraform: &model.TerraformResourceOccurrence{Address: "data.aws_example.same[0]"}},
	}
	managed := terraformBlockOccurrences(occurrences, model.TerraformBlock{Kind: "resource", Type: "aws_example", Name: "same[0]"})
	require.Len(t, managed, 1)
	require.Equal(t, "aws_example.same[0]", managed[0].Terraform.Address)
	data := terraformBlockOccurrences(occurrences, model.TerraformBlock{Kind: "data", Type: "aws_example", Name: "same[0]"})
	require.Len(t, data, 1)
	require.Equal(t, "data.aws_example.same[0]", data[0].Terraform.Address)
}

func TestFindingSet_KeepsEveryFindingWhenNotCompacting(t *testing.T) {
	raised := instanceFindings(3, 10)

	got := decodeAll(newFindingSet(false, nil), raised)

	require.Equal(t, raised, got, "every decoded finding is kept, identity included")
}

// twoIngressBlocks is one aws_security_group with two independently open
// ingress blocks: two genuine violations of openIngressRule on one resource,
// at two different lines.
const openIngressRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	sg := input.document[i].resource.aws_security_group[name]
	some j
	ingress := sg.ingress[j]
	some cidr_block in ingress.cidr_blocks
	cidr_block == "0.0.0.0/0"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress[%d].cidr_blocks", [name, j]),
	}
}
`

func twoIngressBlocks(t *testing.T) (model.FileMetadatas, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "main.tf")
	require.NoError(t, os.WriteFile(path, []byte(`
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`), 0o644))
	return parseTerraform(t, path), root
}

func openIngressQueries() []model.QueryMetadata {
	return []model.QueryMetadata{{
		Query:       "open_ingress_rule",
		Content:     openIngressRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "open-ingress", "platform": "Terraform"},
		Aggregation: 1,
	}}
}

// Inspect returns every decoded finding unless compaction is enabled.
func TestInspect_TwoViolationsOnOneResource_InspectReturnsBoth(t *testing.T) {
	files, root := twoIngressBlocks(t)
	ins := newTestInspector(t, inspectorOpts{
		queries:       openIngressQueries(),
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 2, "Inspect must return every decoded finding, one per violating ingress block")
	require.NotEqual(t, vulns[0].Line, vulns[1].Line, "the two violations are at different lines")
	require.Equal(t, model.FindingIdentity(&vulns[0]), model.FindingIdentity(&vulns[1]),
		"both violations are on the same resource and rule, so they share an identity")
}

// The scan path that retains findings for storage opts into decode-time
// identity reduction, so it keeps only the first of the two violations in
// model.CompareFindings order: the same reduction storage itself applies at
// the end of the scan.
func TestInspect_TwoViolationsOnOneResource_CompactedScanPathKeepsOne(t *testing.T) {
	files, root := twoIngressBlocks(t)
	ins := newTestInspector(t, inspectorOpts{
		queries:                 openIngressQueries(),
		repoPath:                root,
		vb:                      DefaultVulnerabilityBuilder,
		flagEvaluator:           featureflags.NewLocalEvaluator(),
		compactFindingsAtDecode: true,
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 1, "the scan path that retains findings for storage keeps one finding per identity")
	require.Equal(t, 6, vulns[0].Line, "the first violation in model.CompareFindings order (port 22) is the one kept")
}

// Two Kubernetes documents of different render roots raising the same rule:
// each scope decodes with its own finding set, so the compacting scan path
// keeps one finding per root instead of panicking on the emptied set.
func TestInspect_ScopedRunsReinitializeCompaction(t *testing.T) {
	podRule := []model.QueryMetadata{{
		Query: "pod_rule",
		Content: `package datadog

DatadogPolicy contains result if {
	some i
	pod := input.document[i]
	pod.kind == "Pod"

	result := {
		"documentId": pod.id,
		"resourceType": "Pod",
		"resourceName": pod.metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}", [pod.metadata.name]),
	}
}
`,
		InputData: "{}",
		Platform:  "k8s",
		Metadata:  map[string]interface{}{"id": "test-kubernetes-pod", "platform": "Kubernetes"},
	}}
	root := t.TempDir()
	files := model.FileMetadatas{}
	// Two single-document scopes, then a LATER scope holding two documents of
	// the same file and root: one duplicate identity inside that scope. A
	// scope decodes with its own set, so the later scope's compaction keeps
	// one of its two; a set emptied by an earlier scope would append both.
	for i, renderRoot := range []string{"overlays/a", "overlays/b", "overlays/c", "overlays/c"} {
		id := fmt.Sprintf("pod-%d", i)
		files = append(files, &model.FileMetadata{
			ID: id, ScanID: "test", Kind: model.KindKUSTOMIZE, Platform: "kubernetes",
			FilePath:     filepath.Join(root, "base/deployment.yaml"),
			OriginalData: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n",
			RenderRoot:   renderRoot,
			Kustomize:    &model.KustomizeAttribution{RenderRoot: filepath.Join(root, renderRoot), ResourceID: "core/Pod||web", Kind: "Pod", RenderedName: "web"},
			Document:     model.Document{"id": id, "kind": "Pod", "metadata": map[string]interface{}{"name": "web"}},
		})
	}
	ins := newTestInspector(t, inspectorOpts{
		queries:                 podRule,
		repoPath:                root,
		vb:                      DefaultVulnerabilityBuilder,
		flagEvaluator:           featureflags.NewLocalEvaluator(),
		compactFindingsAtDecode: true,
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"kubernetes"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 3, "one finding per scope, the last scope compacting its two duplicates to one")
}

// A rule relating documents must see one render root at a time on the batched
// path as well: with several partial-set Kubernetes rules the engine evaluates
// them together against one payload, which would let a NetworkPolicy of one
// root cover a Deployment of another.
func TestInspect_ScopedRunsApplyToBatchedRules(t *testing.T) {
	rule := func(name, body string) model.QueryMetadata {
		return model.QueryMetadata{
			Query:     name,
			Content:   "package datadog\n\n" + body,
			InputData: "{}",
			Platform:  "k8s",
			Metadata:  map[string]interface{}{"id": name, "platform": "Kubernetes"},
		}
	}
	result := `	result := {
		"documentId": doc.id,
		"resourceType": doc.kind,
		"resourceName": doc.metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}", [doc.metadata.name]),
	}
}
`
	queries := []model.QueryMetadata{
		rule("deployment_without_netpol", `DatadogPolicy contains result if {
	doc := input.document[_]
	doc.kind == "Deployment"
	not has_netpol
`+result+`
has_netpol if {
	input.document[_].kind == "NetworkPolicy"
}
`),
		rule("any_deployment", `DatadogPolicy contains result if {
	doc := input.document[_]
	doc.kind == "Service"
`+result),
	}
	root := t.TempDir()
	files := model.FileMetadatas{}
	add := func(id, renderRoot, kind string) {
		files = append(files, &model.FileMetadata{
			ID: id, ScanID: "test", Kind: model.KindKUSTOMIZE, Platform: "kubernetes",
			FilePath:     filepath.Join(root, id+".yaml"),
			OriginalData: "kind: " + kind + "\n",
			RenderRoot:   renderRoot,
			Kustomize:    &model.KustomizeAttribution{RenderRoot: filepath.Join(root, renderRoot), ResourceID: "x/" + kind + "||" + id, Kind: kind, RenderedName: id},
			Document:     model.Document{"id": id, "kind": kind, "metadata": map[string]interface{}{"name": id}},
		})
	}
	add("web-dev", "overlays/dev", "Deployment")
	add("web-prod", "overlays/prod", "Deployment")
	add("deny-prod", "overlays/prod", "NetworkPolicy")
	add("svc-dev", "overlays/dev", "Service")
	add("svc-prod", "overlays/prod", "Service")

	ins := newTestInspector(t, inspectorOpts{
		queries: queries, repoPath: root, vb: DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"kubernetes"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())

	var got []string
	for i := range vulns {
		if vulns[i].QueryID == "deployment_without_netpol" {
			got = append(got, vulns[i].ResourceName)
		}
	}
	require.Equal(t, []string{"web-dev"}, got, "only the Deployment of the root without a NetworkPolicy is reported")
}

// A scope that fails fails the rule, as an unscoped run would: the rule is
// reported in FailedQueries and none of its scopes' findings are emitted, so a
// partial result is never presented as complete.
func TestInspect_ScopedRunFailureFailsTheRule(t *testing.T) {
	podRule := []model.QueryMetadata{{
		Query: "pod_rule",
		Content: `package datadog

DatadogPolicy contains result if {
	pod := input.document[_]
	pod.kind == "Pod"
	result := {
		"documentId": pod.id,
		"resourceType": "Pod",
		"resourceName": pod.metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}", [pod.metadata.name]),
	}
}
`,
		InputData: "{}",
		Platform:  "k8s",
		Metadata:  map[string]interface{}{"id": "pod_rule", "platform": "Kubernetes"},
	}}
	root := t.TempDir()
	files := model.FileMetadatas{}
	for _, renderRoot := range []string{"overlays/a", "overlays/b"} {
		id := "pod-" + filepath.Base(renderRoot)
		files = append(files, &model.FileMetadata{
			ID: id, ScanID: "test", Kind: model.KindKUSTOMIZE, Platform: "kubernetes",
			FilePath:     filepath.Join(root, id+".yaml"),
			OriginalData: "kind: Pod\n",
			RenderRoot:   renderRoot,
			Kustomize:    &model.KustomizeAttribution{RenderRoot: filepath.Join(root, renderRoot), ResourceID: "core/Pod||" + id, Kind: "Pod", RenderedName: id},
			Document:     model.Document{"id": id, "kind": "Pod", "metadata": map[string]interface{}{"name": id}},
		})
	}
	failOnB := func(ctx context.Context, qCtx *QueryContext, tr Tracker, v interface{},
		detector *detector.DetectLine, queryDuration time.Duration) (*model.Vulnerability, error) {
		if m, _ := v.(map[string]interface{}); m != nil && m["resourceName"] == "pod-b" {
			panic("scope b fails")
		}
		return DefaultVulnerabilityBuilder(ctx, qCtx, tr, v, detector, queryDuration)
	}
	ins := newTestInspector(t, inspectorOpts{
		queries: podRule, repoPath: root, vb: failOnB, flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"kubernetes"})
	require.NoError(t, err)
	require.Contains(t, ins.GetFailedQueries(), "pod_rule", "the failed scope is reported, not swallowed")
	require.Empty(t, vulns, "the earlier scope's findings are not emitted for a rule that failed")
}
func TestFindingSet_KeepsOccurrencesOfDroppedDuplicates(t *testing.T) {
	raised := instanceFindings(3, 10)
	raised[2].FileID = "other"

	require.Nil(t, decodeAll(newFindingSet(true, nil), raised)[0].ResourceOccurrences, "nothing is recorded by default")

	for i := range raised {
		raised[i].ResourceOccurrences = []*model.ResourceOccurrence{{DocumentID: strconv.Itoa(i)}}
	}
	set := newFindingSet(true, nil)
	set.recordDuplicates = true
	// The last arriving finding comes first in order, and replaces the kept one.
	got := decodeAll(set, []model.Vulnerability{raised[1], raised[2], raised[0]})
	require.Len(t, got, 1)
	require.Equal(t, 10, got[0].Line)
	require.ElementsMatch(t, []*model.ResourceOccurrence{
		raised[0].ResourceOccurrences[0], raised[1].ResourceOccurrences[0], raised[2].ResourceOccurrences[0],
	}, got[0].ResourceOccurrences)

	// The same occurrences whichever order the findings arrive in.
	for _, order := range [][]model.Vulnerability{
		{raised[0], raised[1], raised[2]},
		{raised[2], raised[1], raised[0]},
	} {
		set := newFindingSet(true, nil)
		set.recordDuplicates = true
		again := decodeAll(set, order)
		require.Equal(t, got[0].Line, again[0].Line)
		require.Equal(t, got[0].ResourceOccurrences, again[0].ResourceOccurrences)
	}

	// Many occurrences arriving in reverse order replace the kept finding
	// each time: the occurrences are gathered once, not replayed on every change.
	many := instanceFindings(3000, 1)
	for i := range many {
		many[i].ResourceOccurrences = []*model.ResourceOccurrence{{DocumentID: strconv.Itoa(i)}}
	}
	for _, reverse := range []bool{false, true} {
		in := slices.Clone(many)
		if reverse {
			slices.Reverse(in)
		}
		set := newFindingSet(true, nil)
		set.recordDuplicates = true
		start := time.Now()
		kept := decodeAll(set, in)
		require.Len(t, kept, 1)
		require.Equal(t, 1, kept[0].Line)
		require.Len(t, kept[0].ResourceOccurrences, 3000)
		require.Less(t, time.Since(start), time.Second, "reverse=%v", reverse)
	}
}

func TestFindingSet_KeepsOneFindingPerRenderRoot(t *testing.T) {
	ctx := context.Background()
	base := model.Vulnerability{
		FileName: "base/deployment.yaml", Platform: "Kubernetes", QueryID: "q",
		ResourceType: "Deployment", ResourceName: "web", KustomizeResourceID: "apps/Deployment||web", Line: 9, SearchKey: "metadata.name={{web}}",
	}
	dev, prod := base, base
	dev.RenderRoot, prod.RenderRoot = "overlays/dev", "overlays/prod"
	kept := decodeAll(newFindingSet(true, nil), []model.Vulnerability{dev, prod, dev})
	require.Len(t, kept, 2)

	s := storage.NewMemoryStorage()
	require.NoError(t, s.SaveVulnerabilities(ctx, kept))
	got, err := s.GetVulnerabilities(ctx, "")
	require.NoError(t, err)
	require.Len(t, got, 2)
}

// Two same-name objects of one file rendered into different namespaces are
// two findings: a rendered finding is identified by the rendered object, not
// by the rule's resource name. A rule reporting n/a cannot merge known objects.
func TestFindingSet_KeepsOneFindingPerRenderedObject(t *testing.T) {
	ctx := context.Background()
	files := map[string]*model.FileMetadata{}
	for _, ns := range []string{"a", "b"} {
		f := &model.FileMetadata{
			ID: ns, FilePath: "o/cm.yaml", Kind: model.KindYAML, RenderRoot: "o",
			LinesOriginalData: &[]string{"kind: ConfigMap"},
			Kustomize: &model.KustomizeAttribution{Kind: "ConfigMap", RenderedName: "app", RenderedNamespace: ns,
				ResourceID: "/ConfigMap|" + ns + "|app"},
		}
		f.SetLineInfoLoader(func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
			return map[string]interface{}{}, nil
		})
		files[ns] = f
	}
	qCtx := &QueryContext{
		scanID: "scan",
		Query: &PreparedQuery{Metadata: model.QueryMetadata{Query: "q", Metadata: map[string]interface{}{
			"severity": model.SeverityInfo, "platform": "Kubernetes", "id": "rule-id",
		}}},
		Files:         files,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
	}
	build := func(doc, name string) model.Vulnerability {
		v, err := DefaultVulnerabilityBuilder(ctx, qCtx, &tracker.CITracker{}, map[string]interface{}{
			"documentId": doc, "searchKey": "metadata.name={{app}}", "resourceType": "ConfigMap", "resourceName": name,
		}, detector.NewDetectLine(3), 0)
		require.NoError(t, err)
		return *v
	}
	a, b := build("a", "app"), build("b", "app")
	require.Equal(t, "/ConfigMap|a|app", a.KustomizeResourceID)
	require.Len(t, decodeAll(newFindingSet(true, nil), []model.Vulnerability{a, b, a}), 2)

	unnamed := build("a", "n/a")
	require.Equal(t, "/ConfigMap|a|app", unnamed.KustomizeResourceID)
	require.Len(t, decodeAll(newFindingSet(true, nil), []model.Vulnerability{unnamed, build("b", "n/a")}), 2)

	// Display names can overlap another object's rendered name. Binding must
	// use the rule's rendered subject before source-facing display conversion.
	objects := &model.KustomizeObjects{Objects: []model.KustomizeObject{
		{Kind: "ConfigMap", Name: "dev-app", ResourceID: "/ConfigMap||dev-app"},
		{Kind: "ConfigMap", Name: "app", ResourceID: "/ConfigMap||app"},
	}}
	for i, key := range []string{"a", "b"} {
		object := objects.Objects[i]
		files[key].Kustomize = &model.KustomizeAttribution{
			Kind: object.Kind, RenderedName: object.Name, SourceName: "app",
			ResourceID: object.ResourceID, Objects: objects,
		}
	}
	a, b = build("a", "dev-app"), build("b", "app")
	require.Equal(t, "app", a.ResourceName)
	require.Equal(t, "/ConfigMap||dev-app", a.KustomizeResourceID)
	require.Equal(t, "/ConfigMap||app", b.KustomizeResourceID)
	require.Len(t, decodeAll(newFindingSet(true, nil), []model.Vulnerability{a, b}), 2)
}

// A relational Kustomize finding uses a subject only when that subject resolves
// to one different object in the same render.
func TestKustomizeIdentityRuleSubject(t *testing.T) {
	objects := []model.KustomizeObject{
		{Kind: "ServiceAccount", Namespace: "prod", Name: "shared", ResourceID: "/ServiceAccount|prod|shared"},
		{Kind: "ServiceAccount", Namespace: "dev", Name: "shared", ResourceID: "/ServiceAccount|dev|shared"},
		{Kind: "ServiceAccount", Name: "sa", ResourceID: "/ServiceAccount||sa"},
		{Kind: "ServiceAccount", Name: "generated", ResourceID: "source:base/serviceaccount.yaml#0"},
	}

	tests := []struct {
		name, documentKind, documentID, resourceType, resourceName, want string
		objects                                                          []model.KustomizeObject
	}{
		{name: "unique in-render subject", documentKind: "Deployment", documentID: "apps/Deployment|prod|web", resourceType: "ServiceAccount", resourceName: "prod/shared", objects: objects[:1], want: "/ServiceAccount|prod|shared"},
		{name: "absent subject", documentKind: "Deployment", documentID: "apps/Deployment|prod|web", resourceType: "ServiceAccount", resourceName: "prod/external", objects: objects[:1], want: "apps/Deployment|prod|web"},
		{name: "self reference", documentKind: "ServiceAccount", documentID: "/ServiceAccount|prod|shared", resourceType: "ServiceAccount", resourceName: "prod/shared", objects: objects[:1], want: "/ServiceAccount|prod|shared"},
		{name: "ambiguous bare name", documentKind: "Deployment", documentID: "apps/Deployment|prod|web", resourceType: "ServiceAccount", resourceName: "shared", objects: objects[:2], want: "apps/Deployment|prod|web"},
		{name: "not applicable type", documentKind: "Deployment", documentID: "apps/Deployment|prod|web", resourceType: "n/a", resourceName: "prod/shared", objects: objects[:1], want: "apps/Deployment|prod|web"},
		{name: "empty namespace matches default", documentKind: "Deployment", documentID: "apps/Deployment|default|web", resourceType: "ServiceAccount", resourceName: "default/sa", objects: objects[2:3], want: "/ServiceAccount||sa"},
		{name: "fallback ID subject", documentKind: "Deployment", documentID: "apps/Deployment|prod|web", resourceType: "ServiceAccount", resourceName: "default/generated", objects: objects[3:], want: "source:base/serviceaccount.yaml#0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := &model.FileMetadata{RenderRoot: "overlays/prod", Kustomize: &model.KustomizeAttribution{
				Kind: tt.documentKind, ResourceID: tt.documentID,
				Objects: &model.KustomizeObjects{Objects: tt.objects},
			}}
			got := kustomizeIdentity(doc, "Kubernetes", tt.resourceType, tt.resourceName)
			require.Equal(t, "overlays/prod", got.RenderRoot)
			require.Equal(t, tt.want, got.ResourceID)
			require.NotContains(t, got.ResourceID, "subject:")
		})
	}
}

// HCL and plan findings of one identity are all kept at decode time, in any
// order, so storage merges them into the first HCL finding.
func TestFindingSet_KeepsEachTerraformSource(t *testing.T) {
	raised := instanceFindings(3, 10)
	raised[0].TerraformSource, raised[1].TerraformSource = model.TerraformSourceHCL, model.TerraformSourceHCL
	raised[2].TerraformSource = model.TerraformSourceTFPlan
	for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		in := []model.Vulnerability{raised[order[0]], raised[order[1]], raised[order[2]]}
		got := decodeAll(newFindingSet(true, nil), in)
		require.Len(t, got, 2, "one finding per identity and source")
		merged := model.FirstFindingPerIdentity(got)
		require.Len(t, merged, 1)
		require.Equal(t, 10, merged[0].Line, "the first HCL finding is the one reported")
		require.Equal(t, model.TerraformSourceTFPlanHCL, merged[0].TerraformSource)
	}
}

// A kept finding stands for the instances it was kept over: the change action
// that matters most among them is kept, whichever instance raised it, and it
// is carried by the HCL finding of the same identity once storage merges them, importing when
// any of them is.
func TestFindingSet_MergesChangeActions(t *testing.T) {
	raised := instanceFindings(4, 10)
	for i, action := range []string{"no_op", "update", "no_op"} {
		raised[i].TerraformSource = model.TerraformSourceTFPlan
		raised[i].ChangeAction = action
	}
	raised[2].ChangeImporting = true
	raised[3].TerraformSource = model.TerraformSourceHCL
	got := decodeAll(newFindingSet(true, nil), raised)
	require.Len(t, got, 2, "one finding per identity and source")
	merged := model.FirstFindingPerIdentity(got)
	require.Len(t, merged, 1)
	require.Equal(t, 13, merged[0].Line, "the HCL finding is the one reported")
	require.Equal(t, model.TerraformSourceTFPlanHCL, merged[0].TerraformSource)
	require.Equal(t, "update", merged[0].ChangeAction)
	require.True(t, merged[0].ChangeImporting, "an instance the plan imports is kept importing")
}

// A Kustomize finding is reported at its root kustomization entry once the
// platform's routing has run, which owns, and clears, the location of every
// finding it sees; without routing, as in the rule test harness, all the same.
func TestFindingSet_ReportsKustomizeFindingsAtTheirCallSite(t *testing.T) {
	call := &model.SourceLocation{Filename: "overlays/dev/kustomization.yaml", LineStart: 4, LineEnd: 4, ColumnStart: 5, ColumnEnd: 15}
	finding := model.Vulnerability{
		FileID: "doc", FileName: "base/deployment.yaml", Platform: "Kubernetes", QueryID: "q", Line: 12,
		RenderRoot: "overlays/dev", KustomizeResourceID: "apps/Deployment|dev|dev-web", KustomizeCallSite: call,
	}
	clearing := funcRouter{fn: func(_ context.Context, _ map[string]config.IacRuleConfig, vulns []model.Vulnerability) []model.Vulnerability {
		for i := range vulns {
			vulns[i].ReportLocation = nil
		}
		return vulns
	}}
	for name, set := range map[string]*findingSet{
		"routed":         newFindingSet(true, clearing),
		"not routed":     newFindingSet(true, nil),
		"not compacting": newFindingSet(false, clearing),
	} {
		t.Run(name, func(t *testing.T) {
			kept := decodeAll(set, []model.Vulnerability{finding})
			require.Len(t, kept, 1)
			require.Equal(t, call, kept[0].ReportLocation)
			require.NotSame(t, call, kept[0].ReportLocation)
			require.Equal(t, "base/deployment.yaml", kept[0].FileName, "the detected source stays the finding's file")
			require.Equal(t, 12, kept[0].Line)
		})
	}
}

// An ignore comment on the root kustomization entry suppresses the findings
// reported there, and nothing else: not a finding reported at the root's
// first line for want of a single entry, and not one at another entry.
func TestSuppressAtKustomizeEntry(t *testing.T) {
	at := func(line int) *model.SourceLocation {
		return &model.SourceLocation{Filename: "o/kustomization.yaml", LineStart: line, LineEnd: line, ColumnStart: 3, ColumnEnd: 10}
	}
	for name, tc := range map[string]struct {
		call       *model.SourceLocation
		attr       *model.KustomizeAttribution
		suppressed bool
	}{
		"ignored entry":        {at(3), &model.KustomizeAttribution{CallSiteEntry: true, CallSiteIgnoreLines: []int{3}}, true},
		"other entry":          {at(4), &model.KustomizeAttribution{CallSiteEntry: true, CallSiteIgnoreLines: []int{3}}, false},
		"first-line fallback":  {at(1), &model.KustomizeAttribution{CallSiteIgnoreLines: []int{1}}, false},
		"reported where it is": {nil, &model.KustomizeAttribution{CallSiteEntry: true, CallSiteIgnoreLines: []int{3}}, false},
		"not rendered":         {at(3), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			v := &model.Vulnerability{KustomizeCallSite: tc.call}
			suppressAtKustomizeEntry(v, tc.attr)
			require.Equal(t, tc.suppressed, v.IsSuppressed)
			if tc.suppressed {
				require.Equal(t, model.SuppressionJustificationIgnoreComment, v.SuppressionJustification)
			}
		})
	}
}

// A finding reported at a Kustomize entry keeps its fix only when its detected
// line holds the value: not at a document start, nor at a generator's name.
func TestDropKustomizeFixOffValue(t *testing.T) {
	call := &model.SourceLocation{Filename: "o/kustomization.yaml", LineStart: 2}
	for name, tc := range map[string]struct {
		call        *model.SourceLocation
		attr        *model.KustomizeAttribution
		fallback    bool
		keepsTheFix bool
	}{
		"exact source line":    {call, &model.KustomizeAttribution{}, false, true},
		"document start":       {call, &model.KustomizeAttribution{}, true, false},
		"generator entry name": {call, &model.KustomizeAttribution{Generator: &model.KustomizeGenerator{Kind: "Secret", Name: "s"}}, false, false},
		"reported where it is": {nil, &model.KustomizeAttribution{}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			v := &model.Vulnerability{KustomizeCallSite: tc.call, Remediation: "fix", RemediationType: "replacement"}
			dropKustomizeFixOffValue(v, &model.FileMetadata{Kustomize: tc.attr}, &model.VulnerabilityLines{SkipInlineSuppression: tc.fallback})
			require.Equal(t, tc.keepsTheFix, v.Remediation != "" && v.RemediationType != "")
		})
	}
}
