/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// planParityCases are the conformance cases whose plan and configuration the parity
// test scans. Their plan.json is what Terraform planned from the .tf files beside it.
var planParityCases = []string{
	"3/C1_count", "3/C4_for_each_keys", "3/C5_unknown_count", "5/N1_blocks",
	"8/DS1_policy_document", "9/M4_module_keys", "12/PL6_replace_delete", "12/PL17_outputs",
}

// planParityExtraPlans are plans written beside a case's own. The plan of Terraform
// 0.x has a format_version the decoder refuses: its unit fails, the rest of the
// inventory is still written, and its resources are in neither inventory.
var planParityExtraPlans = map[string]map[string]string{
	"3/C1_count": {"legacy/plan.json": `{"format_version":"0.1","terraform_version":"0.12.31","configuration":{},` +
		`"planned_values":{"root_module":{"resources":[{"address":"aws_s3_bucket.old","mode":"managed",` +
		`"type":"aws_s3_bucket","name":"old","provider_name":"aws","values":{"bucket":"old"}}]}},` +
		`"resource_changes":[]}`},
}

// planParityDifferences are the rows where the inventory of a plan differs from the
// one main gives for the configuration of the same resources, each with its reason.
// A field is named as in parityRow.
var planParityDifferences = []struct {
	plan, path, field, reason string
}{
	{"3/C5_unknown_count", "terraform_data.c", "only in main",
		"an unknown count errors the plan, which then lists no instance of it; the unit has a gap for every type"},
	{"8/DS1_policy_document", "data.aws_iam_policy_document.p", "only in main",
		"the analyzer does not take a plan with no managed resource for Terraform, so it is not scanned"},
}

// parityRow is the part of an inventory row both sources can give. The file and lines
// are the plan's or the configuration's, and module source fields come from the
// configuration only, so they are not compared.
func parityRow(r *inventory.Resource) map[string]string {
	return map[string]string{
		"resource_ref": r.ResourceRef, "resource_type": r.ResourceType, "resource_name": r.ResourceName,
		"provider": r.Provider, "platform": r.Platform, "module_call": r.ModuleCall, "completeness": r.Completeness,
	}
}

// TestInventoryPlanParity scans each case twice: its configuration on main's path and
// its plan on the scoped path, a results rule loaded. Every row must have the same fields in both, except
// the differences planParityDifferences lists; a listed difference that does not occur
// fails, so the list only shrinks.
func TestInventoryPlanParity(t *testing.T) {
	test.RequireConformancePlans(t)
	const conformance = "../../testdata/conformance"
	got := map[string]bool{}
	for _, name := range planParityCases {
		t.Run(name, func(t *testing.T) {
			hcl, planOnly := map[string]string{}, map[string]string{}
			for rel, content := range test.ConformanceCase(t, filepath.Join(conformance, name), test.CaseOptions{NoPrior: true}) {
				if filepath.Ext(rel) == ".json" {
					planOnly["infra/"+rel] = content
				} else {
					hcl["infra/"+rel] = content
				}
			}
			maps.Copy(planOnly, planParityExtraPlans[name])
			main := scanInventory(t, terraformParams(writeRepo(t, hcl)))
			params := terraformParams(writeRepo(t, planOnly))
			params.ShouldScanTfPlans = true
			// A scan decodes plans only with a results rule loaded.
			scoped := scanInventoryWithSource(t, params, &stubQuerySource{
				queries: []model.QueryMetadata{inventoryTestQuery, scopedInventoryQuery},
			})
			require.NotEmpty(t, main.Resources)
			for _, r := range scoped.Resources {
				require.Equal(t, "infra/plan.json", r.File, "a row of the plan is on the plan")
				require.Positive(t, r.LineStart)
			}
			for _, d := range diffInventories(main, scoped) {
				got[name+" "+d] = true
			}
		})
	}
	var want []string
	for _, d := range planParityDifferences {
		want = append(want, d.plan+" "+d.path+" "+d.field)
	}
	var have []string
	for d := range got {
		have = append(have, d)
	}
	sort.Strings(have)
	require.ElementsMatch(t, want, have, "differences between the configuration's inventory and the plan's")
}

// diffInventories lists "<resource path> <field>" for each field that differs between
// the rows of main and scoped with the same resource path, and "<path> only in main"
// or "<path> only in plan" for a row only one has.
func diffInventories(main, scoped *inventory.Inventory) []string {
	a, b := rowsByPath(main), rowsByPath(scoped)
	var out []string
	for path, ra := range a {
		rb, ok := b[path]
		if !ok {
			out = append(out, path+" only in main")
			continue
		}
		fa, fb := parityRow(&ra), parityRow(&rb)
		for field := range fa {
			if fa[field] != fb[field] {
				out = append(out, fmt.Sprintf("%s %s", path, field))
			}
		}
	}
	for path := range b {
		if _, ok := a[path]; !ok {
			out = append(out, path+" only in plan")
		}
	}
	return out
}

// scopedInventoryQuery is a results rule, so that a scan decodes the units of its
// root modules.
var scopedInventoryQuery = model.QueryMetadata{
	Query: "test-scoped-inventory-rule",
	Content: `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["acl"]) == "public-read"
	result := dd_output.format(b, ["acl"], null)
}
`,
	InputData: "{}",
	Platform:  "terraform",
	Metadata: map[string]interface{}{
		"id": "test-scoped-inventory-rule", "queryName": "Synthetic Results Rule",
		"severity": "HIGH", "platform": "Terraform", "category": "Access Control",
	},
}

// BenchmarkScopedEvaluationCost times a scan of the root modules of
// TestScopedEvaluationCost with the legacy rules and with the results rules.
func BenchmarkScopedEvaluationCost(b *testing.B) {
	root := writeRepo(b, costRepo(costRoots, costPerType))
	for _, results := range []bool{false, true} {
		b.Run(fmt.Sprintf("results=%t", results), func(b *testing.B) {
			for b.Loop() {
				timeScan(b, terraformParams(root), costRules(results)...)
			}
		})
	}
}

// costRoots and costPerType size the repository of TestScopedEvaluationCost:
// costRoots root modules, each of costPerType buckets and as many security
// groups. costRuleCount is the number of rules of each form it scans with.
const costRoots, costPerType, costRuleCount = 60, 30, 150

// costRepo returns the files of a repository of roots root modules, each of
// perType buckets and as many security groups. The buckets of root i have the
// acl acl-<i>, and its security groups have descriptions d-<i>-<j>. Each root
// also has a policy that reads the json of an aws_iam_policy_document whose
// principal is a variable without a default, so both forms decode a data
// source that is not wholly known and a policy of a document.
func costRepo(roots, perType int) map[string]string {
	files := map[string]string{}
	for i := range roots {
		var b strings.Builder
		fmt.Fprintf(&b, `variable "principal" {}

data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::b-%d-0/*"]
    principals {
      type        = "AWS"
      identifiers = [var.principal]
    }
  }
}

resource "aws_iam_policy" "p" {
  name   = "p-%d"
  policy = data.aws_iam_policy_document.p.json
}

`, i, i)
		for j := range perType {
			fmt.Fprintf(&b, "resource \"aws_s3_bucket\" \"b%d\" {\n  bucket = \"b-%d-%d\"\n  acl    = \"acl-%d\"\n}\n\n", j, i, j, i)
			fmt.Fprintf(&b, "resource \"aws_security_group\" \"g%d\" {\n  name        = \"g-%d-%d\"\n  description = \"d-%d-%d\"\n}\n\n", j, i, j, i, j)
		}
		files[fmt.Sprintf("root%d/main.tf", i)] = b.String()
	}
	return files
}

// costRules returns the rules of TestScopedEvaluationCost, in their legacy
// form or as results rules. Rule k reads
// the resources of root k%costRoots, so it finds all its buckets or all its
// security groups, or none, in a repository of costRepo of costRoots roots or
// more:
//
//   - k%3 == 0: buckets by their acl, or by an acl none has for an odd k;
//   - k%3 == 1: security groups by the prefix of their description that do
//     not revoke their rules on delete, which an omitted attribute gives;
//   - k%3 == 2: security groups by the prefix of their description, read
//     with starts_with.
func costRules(results bool) []model.QueryMetadata {
	var rules []model.QueryMetadata
	for k := range costRuleCount {
		prefix := fmt.Sprintf("d-%d-", k%costRoots)
		kind, attr := "aws_security_group", "description"
		var legacy, scoped string
		switch k % 3 {
		case 0:
			acl := fmt.Sprintf("acl-%d", k%costRoots)
			if k%2 == 1 {
				acl = fmt.Sprintf("acl-none-%d", k)
			}
			kind, attr = "aws_s3_bucket", "acl"
			legacy = fmt.Sprintf("r.acl == %q", acl)
			scoped = fmt.Sprintf(`dd.value(r, "attrs", ["acl"]) == %q`, acl)
		case 1:
			legacy = fmt.Sprintf("startswith(r.description, %q)\n\tnot r.revoke_rules_on_delete", prefix)
			scoped = fmt.Sprintf(`startswith(dd.value(r, "attrs", ["description"]), %q)`+
				"\n\t"+`dd.value(r, "attrs", ["revoke_rules_on_delete"]) == false`, prefix)
		case 2:
			legacy = fmt.Sprintf("startswith(r.description, %q)", prefix)
			scoped = fmt.Sprintf(`dd.starts_with(r, "attrs", ["description"], %q)`, prefix)
		}
		id := fmt.Sprintf("cost-legacy-%d", k)
		content := fmt.Sprintf(`package datadog

DatadogPolicy contains result if {
	r := input.document[i].resource.%[1]s[name]
	%[2]s
	result := {
		"documentId": input.document[i].id,
		"resourceType": %[1]q,
		"resourceName": name,
		"searchKey": sprintf("%[1]s[%%s].%[3]s", [name]),
	}
}
`, kind, legacy, attr)
		if results {
			id = fmt.Sprintf("%s%d", costResultsRule, k)
			content = fmt.Sprintf(`package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some r in input.resources.%[1]s
	%[2]s
	result := dd_output.format(r, [%[3]q], null)
}
`, kind, scoped, attr)
		}
		rules = append(rules, model.QueryMetadata{
			Query: id, Content: content, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{
				"id": id, "queryName": fmt.Sprintf("Cost Rule %d", k),
				"severity": "HIGH", "platform": "Terraform", "category": "Access Control",
			},
		})
	}
	return rules
}

// timeScan scans params with queries and returns how long it took and the
// number of findings of each rule, by its name.
func timeScan(t testing.TB, params *Parameters, queries ...model.QueryMetadata) (time.Duration, map[string]int) {
	t.Helper()
	ctx := context.Background()
	c, err := NewClient(ctx, params, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return costSource(queries), nil
	}
	start := time.Now()
	results, err := c.executeScan(ctx)
	took := time.Since(start)
	require.NoError(t, err)
	require.Empty(t, results.FailedQueries)
	return took, foundByRule(results.Results)
}

// costResultsRule is the prefix of the name of each results rule of costRules.
const costResultsRule = "cost-results-"

// costSource serves queries and the policy library as an offline bundle that
// this build's fetch-bundle wrote serves them: the results rules and the library
// carry the proof that this build's contract accepted them. It proves them when
// it is called, in the scan, so the scan pays for the proofs it checks.
func costSource(queries []model.QueryMetadata) *stubQuerySource {
	policy := "package generic." + engine.PolicyLibrary + "\n"
	proved := slices.Clone(queries)
	for i := range proved {
		if strings.HasPrefix(proved[i].Query, costResultsRule) {
			proved[i].ValidatedBy = ScopedProof(proved[i].Content, policy, false)
		}
	}
	return &stubQuerySource{queries: proved, libraries: map[string]source.RegoLibraries{
		engine.PolicyLibrary: {LibraryCode: policy, LibraryInputData: "{}", ValidatedBy: ScopedProof(policy, "", true)},
	}}
}

// foundByRule returns the number of findings of each rule, by its name.
func foundByRule(vulns []model.Vulnerability) map[string]int {
	found := map[string]int{}
	for i := range vulns {
		found[vulns[i].QueryName]++
	}
	return found
}

// costWant is what each rule of costRules finds on a repository of costRepo
// with perType resources of each type in a root, in either form.
func costWant(perType int) map[string]int {
	want := map[string]int{}
	for k := range costRuleCount {
		if k%6 != 3 {
			want[fmt.Sprintf("Cost Rule %d", k)] = perType
		}
	}
	return want
}

// TestScopedEvaluationCost is the L10 smoke: on the same root modules, a scan
// with costRuleCount results rules costs at most a tenth more than main's scan
// with the same rules in their legacy form, and each rule finds as many
// resources in both. main runs the default Terraform ruleset, about 150 rules,
// so the results rules are as many: the decode of the roots is paid once for
// all of them, and with one rule a scan would charge it all to that rule.
//
// A scan of the CLI is the first of its process, so each scan runs in a
// process of its own (costScan), and what the first scan of a process pays,
// such as parsing the libraries, compiling the Regal rules or indexing the
// provider schemas, is in its cost. Each run scans with both forms, in turn,
// and the cost is the median over the runs of the ratio of the results scan
// to the legacy one, both in CPU time, which a loaded machine changes little,
// and in wall time, which it changes about alike for the two scans of a run.
//
// The rules and the library come proved, as from an offline bundle fetch-bundle
// wrote, so the scan checks their proofs and does not validate them again. The
// test checks first that this build's contract accepts each rule, so the proofs
// are true and the rules would load the same validated.
func TestScopedEvaluationCost(t *testing.T) {
	if root := os.Getenv(costScanEnv); root != "" {
		costScan(t, root, os.Getenv(costFormEnv) == "results")
		return
	}
	for _, q := range costRules(true) {
		require.Empty(t, ValidateScopedModule(t.Context(), q.Content, false), q.Query)
	}
	costRatios(t, costRoots, costPerType)
}

// costRatios scans a repository of costRepo(roots, perType) with the rules of
// costRules in both forms, as TestScopedEvaluationCost says, checks each rule
// finds as many resources in both, and that the median ratio of the results
// scan to the legacy one is at most 1.1, in CPU time and in wall time.
func costRatios(t *testing.T, roots, perType int) {
	t.Helper()
	root := writeRepo(t, costRepo(roots, perType))
	want := costWant(perType)
	cpu, wall := medianRatios(t, [2]string{"legacy scans", "results scans"}, func(results bool) costMeasure {
		m := scanInProcess(t, root, results)
		require.Equal(t, want, m.Found, "the findings of each rule, results=%t", results)
		return m
	})
	require.LessOrEqual(t, cpu, 1.1, "results rules cost more CPU than a tenth over their legacy form")
	require.LessOrEqual(t, wall, 1.1, "results rules take more than a tenth longer than their legacy form")
}

// costRuns is the number of runs medianRatios measures each form in.
const costRuns = 5

// medianRatios measures the two forms, named by names, in turn in costRuns
// runs, measure(false) the first and measure(true) the second, the form that
// measures first alternating between runs, and returns the median over the
// runs of the ratio of the second form's cost to the first's, in CPU time and
// in wall time.
func medianRatios(t *testing.T, names [2]string, measure func(second bool) costMeasure) (cpu, wall float64) {
	t.Helper()
	var cpus, walls []float64
	var measures [2][]costMeasure
	for run := range costRuns {
		var m [2]costMeasure
		for j := range 2 {
			i := (run + j) % 2
			m[i] = measure(i == 1)
			measures[i] = append(measures[i], m[i])
		}
		cpus = append(cpus, float64(m[1].CPU)/float64(m[0].CPU))
		walls = append(walls, float64(m[1].Wall)/float64(m[0].Wall))
	}
	cpu, wall = median(cpus), median(walls)
	t.Logf("%s %v; %s %v", names[0], measures[0], names[1], measures[1])
	t.Logf("median ratio of %d runs: CPU %.2f, wall %.2f", costRuns, cpu, wall)
	return cpu, wall
}

// costScanEnv and costFormEnv make the test binary run TestScopedEvaluationCost
// as costScan: one scan of the root costScanEnv names, with the results rules
// when costFormEnv is "results", in a process of its own.
const (
	costScanEnv = "SCOPED_COST_SCAN_ROOT"
	costFormEnv = "SCOPED_COST_SCAN_FORM"
	costMark    = "scoped cost: "
)

// costMeasure is what a scan of costScan cost and found.
type costMeasure struct {
	Wall, CPU time.Duration
	Found     map[string]int
}

func (m costMeasure) String() string {
	return fmt.Sprintf("{wall %s, CPU %s}", m.Wall.Round(time.Millisecond), m.CPU.Round(time.Millisecond))
}

// costScan scans root once with the rules of costRules and prints what it
// cost and found after costMark.
func costScan(t *testing.T, root string, results bool) {
	queries := costRules(results)
	cpu := processCPU()
	d, found := timeScan(t, terraformParams(root), queries...)
	m, err := json.Marshal(costMeasure{Wall: d, CPU: processCPU() - cpu, Found: found})
	require.NoError(t, err)
	fmt.Println(costMark + string(m))
}

// scanInProcess runs costScan in a new process of the test binary.
func scanInProcess(t *testing.T, root string, results bool) costMeasure {
	t.Helper()
	form := "legacy"
	if results {
		form = "results"
	}
	return inProcess(t, "TestScopedEvaluationCost", costScanEnv+"="+root, costFormEnv+"="+form)
}

// inProcess runs the test named test in a new process of the test binary, with
// the environment variables env, and returns the costMeasure it printed after
// costMark.
func inProcess(t *testing.T, test string, env ...string) costMeasure {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+test+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	for line := range strings.Lines(string(out)) {
		if m, ok := strings.CutPrefix(strings.TrimSpace(line), costMark); ok {
			var c costMeasure
			require.NoError(t, json.Unmarshal([]byte(m), &c))
			return c
		}
	}
	t.Fatalf("%s %v printed no cost: %s", test, env, out)
	return costMeasure{}
}

// median returns the median of xs, which it sorts.
func median(xs []float64) float64 {
	slices.Sort(xs)
	return xs[len(xs)/2]
}
