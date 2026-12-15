/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// scopedPlan is the conformance plan the scoped tests evaluate: one
// aws_security_group.x whose timeouts block sets create to "5m", on line 21.
const scopedPlan = "../../testdata/conformance/5/5_nested_single_block/plan.json"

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
		{"while projecting", func() { projectValue = func(*unit.Unit) (ast.Value, error) { panic(errors.New("planted")) } }},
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

type rowSink struct{ rows []string }

func (s *rowSink) AddResource(r *inventory.Resource) {
	s.rows = append(s.rows, fmt.Sprintf("%s %s:%d", r.ResourcePath, r.File, r.LineStart))
}
func (s *rowSink) Fail(reason string) { s.rows = append(s.rows, "failed "+reason) }

// A plan unit lists its resources once per file and address, however many times the
// scan inspects it. With no results rule loaded the scan decodes no plan and no root
// module, reads none of their files and lists none of their rows, as main does; with
// one, it decodes each, reading each file once in each inspection, the module a root
// calls included, but a directory in a module the scan fetched, which is never a root.
func TestScopedInventory(t *testing.T) {
	dir := t.TempDir()
	files := planFiles(t)
	for _, f := range [][2]string{
		{"a", `resource "terraform_data" "x" {}` + "\n" + `module "m" { source = "../mod" }` + "\n"},
		{"b", `resource "terraform_data" "x" {}` + "\n"},
		{"mod", `resource "terraform_data" "y" {}` + "\n"},
	} {
		root := f[0]
		path := filepath.Join(dir, root, "main.tf")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(f[1]), 0o600))
		files = append(files, &model.FileMetadata{
			ID: root, FilePath: path, Kind: model.KindTerraform, Document: model.Document{"id": root},
		})
	}
	for _, tc := range []struct {
		name    string
		queries []model.QueryMetadata
		rows    []string
		// fetched, when set, is the directory of a module the scan fetched.
		fetched string
	}{
		{"legacy rule only", []model.QueryMetadata{legacyQuery}, nil, ""},
		{"results rule loaded", scopedQueries[:1], []string{
			"aws_security_group.x plan.json:14",
			"terraform_data.x " + filepath.Join(dir, "a", "main.tf") + ":1",
			"module.m.terraform_data.y " + filepath.Join(dir, "mod", "main.tf") + ":1",
			"terraform_data.x " + filepath.Join(dir, "b", "main.tf") + ":1",
		}, ""},
		{"a fetched module is no root", scopedQueries[:1], []string{
			"aws_security_group.x plan.json:14",
			"terraform_data.x " + filepath.Join(dir, "a", "main.tf") + ":1",
			"module.m.terraform_data.y " + filepath.Join(dir, "mod", "main.tf") + ":1",
		}, filepath.Join(dir, "b")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink, counter := &rowSink{}, &readCounter{reads: map[string]int{}}
			ins := newTestInspector(t, inspectorOpts{queries: tc.queries, inventory: sink, fs: counter})
			if tc.fetched != "" {
				ins.SetPlatformHook(stubExternalPathHook{prefix: tc.fetched})
			}
			for range 2 {
				clear(counter.reads)
				_, err := ins.Inspect(context.Background(), "scan", files, []string{"Terraform"})
				require.NoError(t, err)
				if tc.rows == nil {
					assert.Empty(t, counter.reads, "no root module is read")
					continue
				}
				assert.Contains(t, counter.reads, filepath.Join(dir, "a", "main.tf"))
				assert.Contains(t, counter.reads, filepath.Join(dir, "mod", "main.tf"))
				for path, n := range counter.reads {
					assert.Equal(t, 1, n, path)
				}
			}
			assert.Equal(t, tc.rows, sink.rows)
		})
	}
}

// countingHook is a platform hook that counts its evaluations.
type countingHook struct{ prepared int }

func (h *countingHook) PrepareEval(context.Context, *PlatformEvalRequest) (*PlatformEvalPlan, error) {
	h.prepared++
	return &PlatformEvalPlan{}, nil
}

func (h *countingHook) IsExternalPath(string) bool { return false }

// A scan whose rules for the platforms of its files are all results rules does
// not evaluate the documents as main does: its results rules read the units
// they decode. Main's evaluation still runs beside a legacy rule, for an
// inventory, whose Terraform rows it lists, and when the documents outlive
// the payload for its export. The results rules find the same either way.
func TestScopedRulesAloneSkipMainEvaluation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.tf")
	require.NoError(t, os.WriteFile(path, []byte("resource \"aws_security_group\" \"x\" {\n  name = \"x\"\n}\n"), 0o600))
	named := scopedQuery("named", `	dd.value(r, "attrs", ["name"]) == "x"
	result := dd_output.format(r, ["name"], null)`)
	for _, tc := range []struct {
		name      string
		queries   []model.QueryMetadata
		inventory InventorySink
		keepDocs  bool
		prepared  int
	}{
		{"beside a legacy rule", []model.QueryMetadata{named, legacyQuery}, nil, false, 1},
		{"with an inventory", []model.QueryMetadata{named}, &rowSink{}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ins := newTestInspector(t, inspectorOpts{queries: tc.queries, inventory: tc.inventory})
			hook := &countingHook{}
			ins.SetPlatformHook(hook)
			ins.releaseDocumentsAfterPayload = !tc.keepDocs
			files := model.FileMetadatas{{
				ID: "main", FilePath: path, Kind: model.KindTerraform, Document: model.Document{"id": "main"},
			}}
			vulns, err := ins.Inspect(context.Background(), "scan", files, []string{"Terraform"})
			require.NoError(t, err)
			assert.Equal(t, tc.prepared, hook.prepared)
			var found []string
			for _, v := range vulns {
				if v.QueryID == "named" {
					found = append(found, fmt.Sprintf("%s:%d", v.SearchKey, v.Line))
				}
			}
			assert.Len(t, found, 1)
			assert.Empty(t, ins.GetFailedQueries())
			assert.Equal(t, tc.keepDocs, files[0].Document != nil, "the documents are released unless kept")
		})
	}
}

// readCounter counts the reads of each path that reach the disk.
type readCounter struct {
	vfs.DiskFS
	mu    sync.Mutex
	reads map[string]int
}

func (c *readCounter) count(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads[filepath.Clean(name)]++
}

func (c *readCounter) ReadFile(name string) ([]byte, error) {
	c.count(name)
	return c.DiskFS.ReadFile(name)
}

func (c *readCounter) ReadDir(name string) ([]fs.DirEntry, error) {
	c.count(name)
	return c.DiskFS.ReadDir(name)
}

// bigPlan returns the plan of scopedPlan with its security group copied n times.
func bigPlan(t testing.TB, n int) string {
	t.Helper()
	test.RequireConformancePlans(t)
	raw, err := os.ReadFile(scopedPlan)
	require.NoError(t, err)
	var p map[string]any
	require.NoError(t, json.Unmarshal(raw, &p))
	root := p["planned_values"].(map[string]any)["root_module"].(map[string]any)
	resource := root["resources"].([]any)[0].(map[string]any)
	change := p["resource_changes"].([]any)[0].(map[string]any)
	var resources, changes []any
	for i := range n {
		addr := fmt.Sprintf("aws_security_group.x%d", i)
		r, c := maps.Clone(resource), maps.Clone(change)
		r["address"], r["name"], c["address"], c["name"] = addr, fmt.Sprintf("x%d", i), addr, fmt.Sprintf("x%d", i)
		resources, changes = append(resources, r), append(changes, c)
	}
	root["resources"], p["resource_changes"] = resources, changes
	out, err := json.MarshalIndent(p, "", "  ")
	require.NoError(t, err)
	return string(out)
}

func BenchmarkScopedPlanUnit(b *testing.B) {
	files := model.FileMetadatas{{ID: "plan", FilePath: "plan.json", Kind: model.KindTerraformPlan, OriginalData: bigPlan(b, 2000)}}
	ins := newTestInspector(b, inspectorOpts{queries: scopedQueries[:2], numWorkers: 4})
	for b.Loop() {
		if _, err := ins.Inspect(context.Background(), "scan", files, []string{"Terraform"}); err != nil {
			b.Fatal(err)
		}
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
// library, with validatedBy as its proof of validation.
type policySource struct {
	stubQueriesSource
	policy      string
	validatedBy string
}

func (s *policySource) GetQueryLibrary(ctx context.Context, platform string) (source.RegoLibraries, error) {
	if platform == PolicyLibrary {
		return source.RegoLibraries{LibraryCode: s.policy, LibraryInputData: "{}", ValidatedBy: s.validatedBy}, nil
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

// The rule loader validates every results rule and the policy library, but
// those that carry the proof the validator gives for their content: a proof of
// other content, of another build's contract, or none at all, is validated.
func TestScopedValidatorSkipsWhatItProved(t *testing.T) {
	const policy = "package datadog.policy\n"
	proof := func(content, policy string, library bool) string {
		return fmt.Sprintf("%t:%s:%s", library, policy, content)
	}
	proved := scopedQuery("proved", `	result := dd_output.format(r, [], null) # proved`)
	proved.ValidatedBy = proof(proved.Content, policy, false)
	stale := scopedQuery("stale", `	result := dd_output.format(r, [], null) # stale`)
	stale.ValidatedBy = proof(proved.Content, policy, false)
	unproved := scopedQuery("unproved", `	result := dd_output.format(r, [], null) # unproved`)
	// A rule's proof binds the library it was validated with.
	otherPolicy := scopedQuery("other-policy", `	result := dd_output.format(r, [], null) # other-policy`)
	otherPolicy.ValidatedBy = proof(otherPolicy.Content, "", false)
	for _, tc := range []struct {
		name, libraryProof string
		want               []string
	}{
		{"proved library", proof(policy, "", true), []string{"stale", "unproved", "other-policy"}},
		{"library proved as a rule", proof(policy, "", false), []string{"stale", "unproved", "other-policy", "library"}},
		{"unproved library", "", []string{"stale", "unproved", "other-policy", "library"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var validated []string
			validate := func(_ context.Context, content, _ string, library bool) []string {
				mu.Lock()
				defer mu.Unlock()
				name := "library"
				if !library {
					name = strings.Fields(content[strings.LastIndex(content, "# ")+2:])[0]
				}
				validated = append(validated, name)
				return nil
			}
			src := &policySource{
				stubQueriesSource: stubQueriesSource{queries: []model.QueryMetadata{proved, stale, unproved, otherPolicy}},
				policy:            policy,
				validatedBy:       tc.libraryProof,
			}
			ins := newTestInspector(t, inspectorOpts{querySource: src,
				scopedValidator: ScopedValidator{Validate: validate, Proof: proof}})
			assert.Len(t, ins.scopedRules, 4, "the rules load")
			assert.ElementsMatch(t, tc.want, validated)
		})
	}
}

// A results finding takes the name, description and link of its rule's
// metadata, and main's defaults for what the metadata misses, as a legacy
// finding does.
func TestScopedFindingMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		metadata map[string]any
		want     model.Vulnerability
	}{
		"given": {
			metadata: map[string]any{
				"id": "given", "queryName": "Given name", "descriptionUrl": "https://example.invalid/rule",
				"descriptionID": "d1", "experimental": "true", "severity": "HIGH",
			},
			want: model.Vulnerability{QueryName: "Given name", QueryURI: "https://example.invalid/rule", DescriptionID: "d1", Experimental: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := scopedQuery(name, `	dd.value(r, "attrs", ["timeouts", 0, "create"]) == "5m"
	result := dd_output.format(r, ["timeouts", 0, "create"], null)`)
			q.Metadata = tc.metadata
			ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{q}})
			vulns, err := ins.Inspect(context.Background(), "scan", planFiles(t), []string{"Terraform"})
			require.NoError(t, err)
			require.Len(t, vulns, 1)
			v := vulns[0]
			got := model.Vulnerability{QueryName: v.QueryName, QueryURI: v.QueryURI, DescriptionID: v.DescriptionID, Experimental: v.Experimental}
			assert.Equal(t, tc.want, got)
		})
	}
}
