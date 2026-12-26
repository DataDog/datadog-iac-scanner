/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// scopedPlan is the conformance plan the scoped tests evaluate: one
// aws_security_group.x whose timeouts block sets create to "5m", on line 21.
const scopedPlan = "../../testdata/conformance/blocks/single_nested_block/plan.json"

func scopedQuery(name, body string) model.QueryMetadata {
	return model.QueryMetadata{
		Query:    name,
		Platform: "Terraform",
		Content: `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some r in input.resources.aws_security_group
` + body + `
}
`,
		Metadata:    map[string]any{"id": name, "queryName": name, "severity": "HIGH", "platform": "Terraform"},
		Aggregation: 1,
	}
}

// legacyQuery reports every document, through the stub vulnerability builder of
// newTestInspector.
var legacyQuery = model.QueryMetadata{
	Query:    "legacy",
	Platform: "Terraform",
	Content: `package datadog

DatadogPolicy contains result if {
	some doc in input.document
	result := {"documentId": doc.id, "resourceType": "aws_security_group", "resourceName": "x", "searchKey": "k"}
}
`,
	Metadata: map[string]any{"id": "legacy", "queryName": "legacy", "severity": "LOW", "platform": "Terraform"},
}

var scopedQueries = []model.QueryMetadata{
	scopedQuery("timeouts", `	dd.value(r, "attrs", ["timeouts", 0, "create"]) == "5m"
	result := dd_output.format(r, ["timeouts", 0, "create"], null)`),
	scopedQuery("whole", `	dd.state(r, "attrs", ["ingress"]) != "absent"
	result := dd_output.format(r, [], null)`),
	scopedQuery("broken", `	dd.nope(r)
	result := dd_output.format(r, [], null)`),
	scopedQuery("other_unit", `	result := {"id": "aws_security_group.y", "path": []}`),
	scopedQuery("rejected", `	result := dd_output.format(r, [], null) # reject`),
	legacyQuery,
}

func planFiles(t testing.TB) model.FileMetadatas {
	t.Helper()
	test.RequireConformancePlans(t)
	data, err := os.ReadFile(scopedPlan)
	require.NoError(t, err)
	return model.FileMetadatas{{
		ID: "plan", FilePath: filepath.Base(scopedPlan), Kind: model.KindTerraformPlan,
		OriginalData: string(data), Document: model.Document{"id": "plan"},
	}}
}

func rejectMarked(_ context.Context, content, _ string, _ bool) []string {
	if strings.Contains(content, "# reject") {
		return []string{"1:1: test: rejected"}
	}
	return nil
}

type scopedOutcome struct {
	findings map[string]int // search key -> line
	legacy   int
	failed   []string
	executed int // results rules the tracker counts as executed
}

// inspectPlan inspects the plan of planFiles with queries.
func inspectPlan(t *testing.T, queries []model.QueryMetadata) scopedOutcome {
	t.Helper()
	vb := func(_ context.Context, _ *QueryContext, _ Tracker, _ any, _ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
		return &model.Vulnerability{FileID: "plan", QueryID: "legacy", Line: 1}, nil
	}
	tr := &tracker.CITracker{}
	ins := newTestInspector(t, inspectorOpts{queries: queries, scopedValidator: ScopedValidator{Validate: rejectMarked}, vb: vb, tracker: tr})
	vulns, err := ins.Inspect(context.Background(), "scan", planFiles(t), []string{"Terraform"})
	require.NoError(t, err)
	ins.TrackScopedRules()
	// The legacy rule's aggregation is 0, so only results rules are counted.
	out := scopedOutcome{findings: map[string]int{}, executed: tr.ExecutedQueries}
	for _, v := range vulns {
		if v.QueryID == "legacy" {
			out.legacy++
			continue
		}
		out.findings[v.QueryID+" "+v.SearchKey] = v.Line
	}
	for name := range ins.GetFailedQueries() {
		out.failed = append(out.failed, name)
	}
	return out
}

// A unit that fails, by a refused plan or a panic anywhere in its inspection, drops
// its findings and is an error of the scan, and no results rule counts as executed,
// since none ran on it; the scan goes on.
func TestScopedUnitFailure(t *testing.T) {
	decode, payload := decodePlan, projectValue
	for _, tc := range []struct {
		name  string
		plant func()
	}{
		{"while projecting", func() {
			projectValue = func(*unit.Unit) (ast.Value, error) { panic(errors.New("planted")) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { decodePlan, projectValue = decode, payload })
			tc.plant()
			out := inspectPlan(t, scopedQueries)
			assert.Empty(t, out.findings)
			assert.Contains(t, out.failed, "unit plan.json")
			assert.Zero(t, out.executed)
			assert.Equal(t, 1, out.legacy)
		})
	}
}

// isolationRule is the results rule name of TestScopedRuleIsolation, whose body
// is after the package and the imports.
func isolationRule(name, body string) model.QueryMetadata {
	q := scopedQuery(name, "")
	q.Content = "package datadog\n\nimport data.datadog.scoped as dd\n\n" + body
	return q
}

// policySource is stubQueriesSource serving policy as the terraform_policy
// library.
type policySource struct {
	stubQueriesSource
	policy string
}

func (s *policySource) GetQueryLibrary(ctx context.Context, platform string) (source.RegoLibraries, error) {
	if platform == PolicyLibrary {
		return source.RegoLibraries{LibraryCode: s.policy, LibraryInputData: "{}"}, nil
	}
	return s.stubQueriesSource.GetQueryLibrary(ctx, platform)
}

// Each results rule means what it means compiled and evaluated alone, on each
// root module: a rule that reads data outside the libraries, itself or through
// a library, reads its own rules and none of another rule's; a rule that fails to compile, errs or returns an
// item of no resource on a root fails only itself, with its own error of the
// first root it failed on, and the others find what they find there; a complete
// rule undefined on a root fails nothing. The findings come in the order of the
// roots, then of the rules, then of their items.
func TestScopedRuleIsolation(t *testing.T) {
	dir := t.TempDir()
	var files model.FileMetadatas
	for _, name := range []string{"a", "b", "c"} {
		path := filepath.Join(dir, name, "main.tf")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		src := fmt.Sprintf("resource \"terraform_data\" %q {}\n", name)
		require.NoError(t, os.WriteFile(path, []byte(src), 0o600))
		files = append(files, &model.FileMetadata{ID: name, FilePath: path, Kind: model.KindTerraform, OriginalData: src})
	}
	each := "some r in input.resources.terraform_data\n\t"
	// Twenty rules that find every resource come first.
	var oks []string
	var queries []model.QueryMetadata
	for i := range 20 {
		name := fmt.Sprintf("ok%d", i)
		oks = append(oks, name)
		queries = append(queries, isolationRule(name, `results contains {"id": r.id, "path": [`+strconv.Quote(name)+`]} if {
	`+each+`}
`))
	}
	queries = append(queries,
		isolationRule("conflict", `f(x) := 1 if x

f(x) := 2 if x

f(x) := 1 if not x

results contains {"id": r.id, "path": ["conflict"]} if {
	`+each+`f(r.id != "terraform_data.a") == 1
}
`),
		isolationRule("invalid", `path(id) := ["invalid"] if id == "terraform_data.a"

path(id) := "not a path" if id != "terraform_data.a"

results contains {"id": r.id, "path": path(r.id)} if {
	`+each+`}
`),
		isolationRule("undefined", `results := [{"id": r.id, "path": []} | some r in input.resources.terraform_data] if {
	input.resources.nothing
}
`),
		isolationRule("own", `helper contains r.id if {
	`+each+`}

results contains {"id": id, "path": ["own"]} if {
	some id in data.datadog.helper
}
`),
		isolationRule("bare", `helper contains r.id if {
	`+each+`}

results contains {"id": id, "path": ["bare"]} if {
	d := data
	some id in d.datadog.helper
}
`),
		isolationRule("reader", `results contains {"id": id, "path": ["reader"]} if {
	some id in data.datadog.helper
}
`),
		isolationRule("overlap", `output := 1

results contains {"id": r.id, "path": ["overlap"]} if {
	`+each+`}
`),
		isolationRule("broken", `results contains {"id": r.id, "path": []} if {
	`+each+`dd.nope(r)
}
`),
		isolationRule("leak", `results := data.datadog.policy.others.results
`),
		isolationRule("self", `helper contains r.id if {
	`+each+`}

results contains {"id": id, "path": ["self"]} if {
	some id in data.datadog.policy.peek
}
`),
	)
	// The library reads the helper of the rule that calls it, and the rule
	// that would be the second of a shared compile.
	policy := "package datadog.policy\n\npeek := data.datadog.helper\n\nothers := data.datadog.q1\n"
	// With 4 workers, the units evaluate their batches at once.
	for _, workers := range []int{4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			src := &policySource{stubQueriesSource: stubQueriesSource{queries: queries}, policy: policy}
			ins := newTestInspector(t, inspectorOpts{querySource: src, numWorkers: workers})
			vulns, err := ins.Inspect(context.Background(), "scan", files, []string{"Terraform"})
			require.NoError(t, err)
			var found []string
			for _, v := range vulns {
				found = append(found, v.QueryID+" "+v.SearchKey)
			}
			var want []string
			for _, root := range []string{"a", "b", "c"} {
				rules := append(slices.Clone(oks), "conflict", "invalid", "own", "self")
				if root != "a" {
					rules = append(slices.Clone(oks), "own", "self")
				}
				for _, rule := range rules {
					want = append(want, fmt.Sprintf("%s terraform_data.%s.%s", rule, root, rule))
				}
			}
			assert.Equal(t, want, found)
			failed := ins.GetFailedQueries()
			assert.ElementsMatch(t, []string{"conflict", "invalid", "bare", "overlap", "broken"}, slices.Collect(maps.Keys(failed)))
			assert.EqualError(t, failed["conflict"],
				"conflict:7: eval_conflict_error: functions must not produce multiple outputs for same inputs")
			require.ErrorIs(t, failed["invalid"], ErrInvalidResult)
			assert.Contains(t, failed["invalid"].Error(), "terraform_data.b")
			assert.EqualError(t, failed["bare"], "compiling with the scoped libraries: 1 error occurred: "+
				"bare:9: rego_recursion_error: rule data.datadog.results is recursive: data.datadog.results -> data.datadog.results")
			assert.EqualError(t, failed["overlap"], "compiling with the scoped libraries: 2 errors occurred:\n"+
				"overlap:5: rego_type_error: rule data.datadog.output conflicts with [data.datadog.output.add_block "+
				"data.datadog.output.format data.datadog.output.remove data.datadog.output.set]\n"+
				"overlap:1: rego_type_error: package datadog.output conflicts with rule output defined at overlap:5")
			assert.EqualError(t, failed["broken"], "compiling with the scoped libraries: 1 error occurred: "+
				"broken:7: rego_type_error: undefined function data.datadog.scoped.nope")
		})
	}
}

// TestPlanRootsReadScanSources reads the configuration a plan merges with
// from the contents SetScanFiles took, while the call that inspects that
// configuration releases it.
func TestPlanRootsReadScanSources(t *testing.T) {
	const src = `resource "a" "b" {}`
	f := &model.FileMetadata{FilePath: "/r/main.tf", Kind: model.KindTerraform, OriginalData: src}
	c := &Inspector{scopedQueries: make([]model.QueryMetadata, 1)}
	c.SetScanFiles(model.FileMetadatas{f, {FilePath: "/r/plan.json", Kind: model.KindTerraformPlan}})
	// An empty file system: the content comes from the snapshot or nowhere.
	mem := vfs.NewMemFS(nil)
	fs := &scannedFileFS{Wrapper: vfs.Wrapper{FS: mem}, byPath: map[string]*model.FileMetadata{vfs.AbsOrClean(mem, f.FilePath): f}, sources: c.scanSources}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		assert.False(t, dirHasModuleCall([]*model.FileMetadata{f}, c.scanSources))
		b, err := fs.ReadFile(f.FilePath)
		assert.NoError(t, err)
		assert.Equal(t, src, string(b))
	}()
	go func() { defer wg.Done(); f.ReleasePostEvalData() }()
	wg.Wait()
}
