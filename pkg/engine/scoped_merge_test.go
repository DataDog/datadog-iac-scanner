/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// certainQuery reports each certain edge of every instance on the edge's path
// with the address of its target as one more step: the search key names the
// target, and the line is the one that writes the path.
var certainQuery = model.QueryMetadata{
	Query:    "certain",
	Platform: "Terraform",
	Content: `package datadog

results contains result if {
	some rs in input.resources
	some r in rs
	some e in r._edges.out
	e.certain
	result := {"id": r.id, "path": array.concat(e.path, [e.to]), "remediation": null}
}
`,
	Metadata:    map[string]any{"id": "certain", "queryName": "certain", "severity": "HIGH", "platform": "Terraform"},
	Aggregation: 1,
}

// mergeConformance holds the conformance cases of a plan with its HCL root.
const mergeConformance = "../../testdata/conformance/12"

// caseFiles writes the configuration of the conformance case dir under root,
// at name, and, when plan is set, its plan.json at plans/<name>.json under
// root, and returns their files.
func caseFiles(t *testing.T, root, name, dir string, plan bool) model.FileMetadatas {
	t.Helper()
	files := test.ConformanceCase(t, dir, test.CaseOptions{NoPlan: !plan})
	var out model.FileMetadatas
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		path, kind := filepath.Join(root, name, filepath.FromSlash(rel)), model.KindTerraform
		switch {
		case rel == "plan.json":
			path, kind = filepath.Join(root, "plans", name+".json"), model.KindTerraformPlan
		case !tfpath.IsConfig(rel):
			continue
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(files[rel]), 0o600))
		out = append(out, &model.FileMetadata{ID: path, FilePath: path, Kind: kind, OriginalData: files[rel]})
	}
	return out
}

// planFindings inspects files with certainQuery and returns the findings of
// the plans, each search key with the base name of its file and its line.
func planFindings(t *testing.T, files model.FileMetadatas) map[string]string {
	t.Helper()
	ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{certainQuery}})
	vulns, err := ins.Inspect(context.Background(), "scan", files, []string{"Terraform"})
	require.NoError(t, err)
	got := map[string]string{}
	for _, v := range vulns {
		if v.TerraformSource == model.TerraformSourceTFPlan {
			got[v.SearchKey] = filepath.Base(filepath.Dir(v.FileName)) + "/" + filepath.Base(v.FileName) + ":" + strconv.Itoa(v.Line)
		}
	}
	return got
}

// A plan scanned with the root module it was made from takes from it what the
// plan does not show. pkg/scan's TestTFPlanHCLMapping_PlanMergedWithItsRoot
// checks, on every case of the group, that the merge finds what the root alone
// finds, where the root writes it; this is the edge only the root makes
// certain: the plan alone is certain of the roles whose name it knows, and its
// root adds the role it reads by an id the plan has unknown.
func TestScopedPlanWithItsRoot(t *testing.T) {
	test.RequireConformancePlans(t)
	const name, unknown = "PL8_plan_references", `aws_iam_role_policy_attachment.unknown.role["aws_iam_role.r[\"b\"]"]`
	var plan model.FileMetadatas
	merged := caseFiles(t, t.TempDir(), name, filepath.Join(mergeConformance, name), true)
	for _, f := range merged {
		if f.Kind == model.KindTerraformPlan {
			plan = append(plan, f)
		}
	}
	alone, withRoot := planFindings(t, plan), planFindings(t, merged)
	assert.NotContains(t, alone, unknown, "the plan alone")
	assert.Equal(t, name+"/main.tf:25", withRoot[unknown], "the plan with its root")
	assert.Len(t, withRoot, len(alone)+1, "the root adds the one edge")
}

// A plan whose root module is not one of the scan's roots, or is one of two
// roots that declare the same, stays the plan alone: its findings are on the
// plan's lines, and an edge it does not know is certain is not.
func TestScopedPlanWithoutItsRoot(t *testing.T) {
	test.RequireConformancePlans(t)
	dir := filepath.Join(mergeConformance, "PL_merge_count_index")
	var plans model.FileMetadatas
	for _, f := range caseFiles(t, t.TempDir(), "alone", dir, true) {
		if f.Kind == model.KindTerraformPlan {
			plans = append(plans, f)
		}
	}
	assert.Empty(t, planFindings(t, plans), "no root")
	root := t.TempDir()
	files := append(caseFiles(t, root, "a", dir, true), caseFiles(t, root, "b", dir, false)...)
	assert.Empty(t, planFindings(t, files), "two roots declare what the plan declares")
}
