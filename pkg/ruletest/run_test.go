package ruletest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
)

// ruleSource is a query source of one rule and no Rego library: the rules of
// these tests import none.
type ruleSource struct{ query model.QueryMetadata }

func (s ruleSource) GetQueries(context.Context, *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return []model.QueryMetadata{s.query}, nil
}

func (ruleSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	return source.RegoLibraries{LibraryCode: "package generic." + platform + "\n", LibraryInputData: "{}"}, nil
}

func options(dir, platform, content string) *Options {
	query := model.QueryMetadata{
		InputData: "{}",
		Query:     "DatadogPolicy",
		Content:   content,
		Platform:  platform,
		Metadata:  map[string]any{"id": strings.ToLower(platform) + "-test-rule", "platform": platform},
	}
	return &Options{
		Query:             query,
		Dir:               dir,
		Libraries:         ruleSource{query},
		Validator:         scan.ScopedContract(),
		ResourcePlatforms: map[string]struct{}{platform: {}},
	}
}

func TestValidateResultShape(t *testing.T) {
	enabled := map[string]struct{}{}
	for _, p := range platforms.Supported {
		enabled[p] = struct{}{}
	}
	complete := map[string]any{"documentId": "d", "searchKey": "k", "resourceType": "t", "resourceName": "n", "remediation": "r", "remediationType": "addition"}
	assert.Empty(t, ValidateResultShape(complete, "Terraform", enabled))
	assert.Empty(t, ValidateResultShape(map[string]any{"documentId": "d", "searchKey": "k"}, "Common", nil),
		"a platform that names no resource needs no resourceType, and the presentation fields are optional")
	assert.Contains(t, ValidateResultShape(map[string]any{"documentId": "d"}, "Common", nil), `Result missing required field "searchKey"`)
	for platform := range enabled {
		assert.Contains(t, ValidateResultShape(map[string]any{"documentId": "d", "searchKey": "k"}, platform, enabled),
			`Result missing required field "resourceType" for platform "`+platform+`"`)
	}
	half := map[string]any{"documentId": "d", "searchKey": "k", "resourceType": "t", "resourceName": "n", "remediation": "r"}
	assert.Contains(t, ValidateResultShape(half, "Terraform", enabled),
		"Result has remediation/remediationType only on one side; both must be set together")
}

func TestEvaluateReportsQueryErrorAsMismatch(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "positive1")
	require.NoError(t, os.WriteFile(sample, []byte("FROM scratch\nADD backup.tar /\n"), 0o600))
	// The engine reports a rule it cannot compile through its failed queries,
	// not by failing the scan.
	res, err := Evaluate(t.Context(), options(dir, "Dockerfile", "package datadog\n\nDatadogPolicy contains result if {\n\t??? not rego ???\n}\n"), []string{sample}, false)
	require.NoError(t, err)
	assert.Empty(t, res.Findings)
	assert.NotEmpty(t, res.ShapeErrs, "a query error is a mismatch, not silent empty findings")
}

// configMapRule is a Kubernetes rule that reports the document pick selects.
func configMapRule(pick string) string {
	return "package datadog\n\nDatadogPolicy contains result if {\n\t" + pick + "\n\tresult := {\n" +
		"\t\t\"documentId\": doc.id,\n\t\t\"resourceType\": doc.kind,\n\t\t\"resourceName\": doc.metadata.name,\n" +
		"\t\t\"searchKey\": sprintf(\"metadata.name={{%s}}\", [doc.metadata.name]),\n\t}\n}\n"
}

func TestRunBothOrdersFlagsRuleThatDependsOnDocumentOrder(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for _, name := range []string{"positive1", "positive2"} {
		f := filepath.Join(dir, name+".yaml")
		require.NoError(t, os.WriteFile(f, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: "+name+"\n"), 0o600))
		files = append(files, f)
	}
	_, shape, err := runBothOrders(t.Context(), options(dir, "Kubernetes", configMapRule("doc := input.document[0]")), files)
	require.NoError(t, err)
	assert.NotEmpty(t, shape, "a rule that picks input.document[0] fails the reversed run")

	res, shape, err := runBothOrders(t.Context(), options(dir, "Kubernetes",
		configMapRule("[_, i] := min({[d.file, j] | some j, d in input.document})\n\tdoc := input.document[i]")), files)
	findings := res.Findings
	require.NoError(t, err)
	assert.Empty(t, shape, "a rule that picks by file path finds the same in both orders")
	require.Len(t, findings, 1)
	assert.Equal(t, "positive1.yaml", findings[0].FileName)
}

func TestRunBothOrdersComparesFindingsByPath(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for _, env := range []string{"dev", "prod"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, env), 0o700))
		f := filepath.Join(dir, env, "positive.yaml")
		// The same name and content: only the directory tells the findings apart.
		require.NoError(t, os.WriteFile(f, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"), 0o600))
		files = append(files, f)
	}
	res, shape, err := runBothOrders(t.Context(), options(dir, "Kubernetes", configMapRule("doc := input.document[0]")), files)
	findings := res.Findings
	require.NoError(t, err)
	assert.NotEmpty(t, shape, "a finding that moves from dev/positive.yaml to prod/positive.yaml fails the check")
	require.Len(t, findings, 1)
	assert.Equal(t, "positive.yaml", findings[0].FileName, "findings keep the file name the expected results use")
}

func TestStageTerraformGroups(t *testing.T) {
	plan := []byte(`{"format_version": "1.2", "planned_values": {}}`)
	var files []File
	for _, name := range []string{
		"positive1.tf", "positive1.json", "positive_x_main.tf", "positive_x_plan.json",
		"positive2.json", "positive_expected_result.json", "positive3_providers.tf", "positive3_resources.tf", "positive3.json",
		"local_module/modules/child/positive_child.tf", "local_module/positive_local_module.tf",
		"local_module/positive_local_module.json", "local_module/positive_other.json",
		"several/positive_a.tf", "several/positive_a_plan.json", "several/positive_b.json",
		"negative1.tf",
	} {
		content := []byte("")
		if strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, "positive_expected") {
			content = plan
		}
		files = append(files, File{Name: name, Content: content})
	}
	dir, groups, err := StageTerraform(t.Context(), files, "positive")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	type summary struct{ Key, Root, Path, Twin string }
	var got []summary
	for _, g := range groups {
		s := summary{Key: g.Key, Path: g.Path, Twin: g.Twin}
		if g.Root != "" {
			s.Root, err = filepath.Rel(dir, g.Root)
			require.NoError(t, err)
		}
		got = append(got, s)
	}
	assert.Equal(t, []summary{
		{Key: "positive1.tf", Root: "positive1.tf", Path: ".", Twin: "positive1.json"},
		{Key: "positive_x_main.tf", Root: "positive_x_main.tf", Path: ".", Twin: "positive_x_plan.json"},
		{Key: "positive2.json"},
		{Key: "positive3", Root: "positive3", Path: ".", Twin: "positive3.json"},
		// The shallowest directory with configuration is the root, and the
		// plan named after its configuration is its twin.
		{Key: "sub_local_module", Root: filepath.Join("sub_local_module", "local_module"), Path: "local_module", Twin: "local_module/positive_local_module.json"},
		// Neither plan is named after the configuration.
		{Key: "sub_several", Root: filepath.Join("sub_several", "several"), Path: "several"},
	}, got)
	assert.Equal(t, []string{"local_module/positive_local_module.tf"}, groups[4].Configs)
	assert.Equal(t, []string{"several/positive_a_plan.json", "several/positive_b.json"}, groups[5].Plans)

	sets := ScanSets(groups)
	require.Len(t, sets, 2, "the groups with a root share a scan, a group of plans only is scanned alone")
	assert.Equal(t, []string{filepath.Join(dir, "positive2.json", "positive2.json")}, sets[1])
}

func TestStageTerraformScansOnlyCalledModules(t *testing.T) {
	files := []File{
		{Name: "positive1.tf", Content: []byte("module \"used\" {\n  source = \"./modules/used\"\n}\n")},
		{Name: "modules/used/main.tf", Content: []byte("")},
		{Name: "modules/unused/main.tf", Content: []byte("")},
	}
	dir, groups, err := StageTerraform(t.Context(), files, "positive")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.Len(t, groups, 1)
	root := filepath.Join(dir, "positive1.tf")
	assert.Equal(t, []string{filepath.Join(root, "positive1.tf"), filepath.Join(root, "modules", "used", "main.tf")}, groups[0].Files,
		"an uncalled sibling module is written but not scanned as a root of its own")
	assert.FileExists(t, filepath.Join(root, "modules", "unused", "main.tf"))

	// A group in a subdirectory calls its modules from the directory of its
	// configuration.
	files = []File{
		{Name: "grp/positive1.tf", Content: []byte("module \"x\" {\n  source = \"../modules/x\"\n}\n")},
		{Name: "modules/x/main.tf", Content: []byte("")},
	}
	dir, groups, err = StageTerraform(t.Context(), files, "positive")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.Len(t, groups, 1)
	root = filepath.Join(dir, "sub_grp")
	assert.Equal(t, []string{filepath.Join(root, "grp", "positive1.tf"), filepath.Join(root, "modules", "x", "main.tf")}, groups[0].Files)
}

func TestRunFixturesChecksBothPolarities(t *testing.T) {
	configMap := func(name string) File {
		return File{Name: name + ".yaml", Content: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n")}
	}
	opts := options("", "Kubernetes", configMapRule("some doc in input.document"))
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "positive1.yaml"), configMap("positive1").Content, 0o600))
	res, _, err := runBothOrders(t.Context(), options(dir, "Kubernetes", configMapRule("some doc in input.document")),
		[]string{filepath.Join(dir, "positive1.yaml")})
	expected := res.Findings
	require.NoError(t, err)
	require.Len(t, expected, 1)

	mismatches, err := RunFixtures(t.Context(), opts, []File{configMap("positive1"), configMap("negative1")}, expected)
	require.NoError(t, err)
	require.Len(t, mismatches, 1, "a finding of a negative fixture fails the rule")
	assert.Contains(t, mismatches[0], "negative1.yaml")

	mismatches, err = RunFixtures(t.Context(), opts, []File{configMap("positive1")}, expected)
	require.NoError(t, err)
	assert.Equal(t, []string{"No negative* sample files found"}, mismatches)
}

func TestRunFixturesFailsSilentPositive(t *testing.T) {
	rule := `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some b in input.resources.aws_s3_bucket
	dd.value(b, "attrs", ["bucket"]) == "public"
	result := dd_output.format(b, ["bucket"], null)
}
`
	bucket := func(name, value string) File {
		return File{Name: name + ".tf", Content: []byte("resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"" + value + "\"\n}\n")}
	}
	files := []File{bucket("positive1", "public"), bucket("positive2", "private"), bucket("negative1", "private")}
	expected := []Finding{{FileName: "positive1.tf", Line: 2}}
	mismatches, err := RunFixtures(t.Context(), options("", "Terraform", rule), files, expected)
	require.NoError(t, err)
	assert.Contains(t, mismatches, "Positive fixture positive2.tf gives no finding",
		"a positive that gives no finding fails, though the findings of all positives match")
	assert.NotContains(t, mismatches, "Positive fixture positive1.tf gives no finding")
}
