package test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	testhelpers "github.com/DataDog/datadog-iac-scanner/test"
)

// scopedRulesDir holds the seed results rules: each a query.rego, its metadata.json
// and fixtures under test/<positive|negative>/: a main.tf and the plan Terraform
// wrote from it (make conformance-plans).
const scopedRulesDir = "testdata/scoped_rules"

// scopedRuleFindings is every finding the seed rules give on their fixtures, as
// "<rule name> <fixture plan> <line> plan <change action>", the SARIF rule id
// being the rule's name. The negative fixtures give none. A data source the
// plan read has no change.
var scopedRuleFindings = []string{
	"Seed ebs_volume_unencrypted ebs_volume_unencrypted/test/positive/plan.json 16 plan create",
	"Seed iam_policy_document_any_action iam_policy_document_any_action/test/positive/plan.json 95 plan",
	"Seed s3_bucket_acl_public_read s3_bucket_acl_public_read/test/positive/plan.json 15 plan create",
	"Seed security_group_ingress_open security_group_ingress_open/test/positive/plan.json 18 plan create",
}

// scopedRuleConfigFindings is every finding the seed rules give on the main.tf of
// their fixtures, on the line that writes the value the rule read.
var scopedRuleConfigFindings = []string{
	"Seed ebs_volume_unencrypted ebs_volume_unencrypted/test/positive/main.tf 17",
	"Seed iam_policy_document_any_action iam_policy_document_any_action/test/positive/main.tf 16",
	"Seed s3_bucket_acl_public_read s3_bucket_acl_public_read/test/positive/main.tf 16",
	"Seed security_group_ingress_open security_group_ingress_open/test/positive/main.tf 21",
}

// scopedRuleMergedFindings are the findings of the main.tf of the fixtures
// scanned with their plans: each of scopedRuleConfigFindings, found in both,
// with the change action of the plan.
var scopedRuleMergedFindings = []string{
	"Seed ebs_volume_unencrypted ebs_volume_unencrypted/test/positive/main.tf 17 hcl+plan create",
	"Seed iam_policy_document_any_action iam_policy_document_any_action/test/positive/main.tf 16 hcl+plan",
	"Seed s3_bucket_acl_public_read s3_bucket_acl_public_read/test/positive/main.tf 16 hcl+plan create",
	"Seed security_group_ingress_open security_group_ingress_open/test/positive/main.tf 21 hcl+plan create",
}

// suppressedConfigs are roots with an unencrypted aws_ebs_volume, each under a
// comment of the scanner: a block ignored, the line of encrypted ignored, a whole
// file ignored, and ebs_volume_unencrypted disabled in the file.
var suppressedConfigs = map[string]string{
	"suppressed/block/main.tf": "# dd-iac-scan ignore-block\n" + unencryptedVolume,
	"suppressed/line/main.tf":  strings.Replace(unencryptedVolume, "  encrypted", "  # dd-iac-scan ignore-line\n  encrypted", 1),
	"suppressed/file/main.tf":  "# dd-iac-scan ignore\n\n" + unencryptedVolume,
	"suppressed/rule/main.tf":  "# dd-iac-scan disable=seed-ebs_volume_unencrypted\n" + unencryptedVolume,
}

const unencryptedVolume = `resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 8
  encrypted         = false
}
`

// suppressedConfigFindings are the findings of suppressedConfigs: suppressed in
// source, or dropped with a whole file ignored, as legacy findings are.
var suppressedConfigFindings = []string{
	"Seed ebs_volume_unencrypted suppressed/block/main.tf 5 suppressed",
	"Seed ebs_volume_unencrypted suppressed/line/main.tf 5 suppressed",
	"Seed ebs_volume_unencrypted suppressed/rule/main.tf 5 suppressed",
}

// plannedModules is a conformance case: a root with an unencrypted
// aws_ebs_volume, one with a count of two, and calls of a module declaring
// one, once and with a count of two, and the plan Terraform made from it
// (make conformance-plans).
const plannedModules = "../../testdata/conformance/12/PL_merge_module_calls"

// plannedModulesFindings are the findings of plannedModules scanned with its
// plan: each one the root alone gives, at the line of the root or at the
// source of the module call, once per instance of a call, merged with the
// plan's finding of the same instance, which gives its change action. The
// instances of the counted resource are one finding, as for the root alone.
var plannedModulesFindings = []string{
	"Seed ebs_volume_unencrypted planned/main.tf 8 hcl+plan create",
	"Seed ebs_volume_unencrypted planned/main.tf 15 hcl+plan create",
	"Seed ebs_volume_unencrypted planned/main.tf 19 hcl+plan create",
	"Seed ebs_volume_unencrypted planned/main.tf 23 hcl+plan create",
	"Seed ebs_volume_unencrypted planned/main.tf 23 hcl+plan create",
}

// plannedModulesPlanFindings are the findings of the plan of plannedModules
// scanned alone: one per instance, each on its line of the plan, the instances
// of a count or of module calls told apart as main tells the resources of a
// plan apart.
var plannedModulesPlanFindings = []string{
	"Seed ebs_volume_unencrypted planned/plan.json 17 plan create",
	"Seed ebs_volume_unencrypted planned/plan.json 47 plan create",
	"Seed ebs_volume_unencrypted planned/plan.json 76 plan create",
	"Seed ebs_volume_unencrypted planned/plan.json 109 plan create",
	"Seed ebs_volume_unencrypted planned/plan.json 143 plan create",
	"Seed ebs_volume_unencrypted planned/plan.json 177 plan create",
}

// refusedPlan is a plan of Terraform 0.x, whose format_version the decoder refuses:
// an unencrypted aws_ebs_volume that ebs_volume_unencrypted would find were the
// plan decoded.
const refusedPlan = `{"format_version":"0.1","terraform_version":"0.12.31","configuration":{},` +
	`"planned_values":{"root_module":{"resources":[{"address":"aws_ebs_volume.old","mode":"managed",` +
	`"type":"aws_ebs_volume","name":"old","provider_name":"aws","values":{"encrypted":false,"size":1}}]}},` +
	`"resource_changes":[]}`

// Test_E2EScopedRulesOnPlans is the rules acceptance of the scoped contract (L8): the
// seed rules run as a production scan runs them, from an offline bundle through the
// Datadog source, with the release flags on, Regal and the schema paths validating
// each rule, and their findings read from the SARIF report. Plans need no module
// download, so the scan has no remote modules. A plan the scan cannot decode is not
// silent: the results rules count as failed to execute, so they are not in Rules.
func Test_E2EScopedRulesOnPlans(t *testing.T) {
	entries, err := os.ReadDir(scopedRulesDir)
	require.NoError(t, err)
	var rules []*datadog.Rule
	for _, e := range entries {
		rules = append(rules, seedRule(t, e.Name()))
	}
	for _, tc := range []struct {
		name     string
		files    []string
		extra    map[string]string
		vars     string
		rules    int
		findings []string
	}{
		{"a refused plan beside them", []string{"plan.json"}, map[string]string{"refused/plan.json": refusedPlan}, "", 0, scopedRuleFindings},
		{"configurations with suppression comments", []string{"main.tf"}, suppressedConfigs, "", len(rules),
			append(slices.Clone(scopedRuleConfigFindings), suppressedConfigFindings...)},
		{"plans of configurations that call modules", []string{"plan.json"},
			map[string]string{"planned/plan.json": caseFiles(t, plannedModules, "planned")["planned/plan.json"]}, "", len(rules),
			append(slices.Clone(scopedRuleFindings), plannedModulesPlanFindings...)},
		// A plan merged with its root has the findings of the root alone, each
		// with the plan's change action. The plans and the configurations are
		// inspected apart, and the rules count once for both.
		{"configurations that call modules, with their plans", []string{"main.tf", "plan.json"},
			caseFiles(t, plannedModules, "planned"), "", len(rules),
			append(slices.Clone(scopedRuleMergedFindings), plannedModulesFindings...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata, got := scanSeedFixtures(t, rules, tc.files, tc.extra, tc.vars)
			assert.Equal(t, tc.rules, metadata.Stats.Rules, "the results rules that ran on every unit")
			assert.ElementsMatch(t, tc.findings, got)
		})
	}
}

// caseFiles returns the files of the conformance case in dir, its JSON twin
// left out, at their paths under to.
func caseFiles(t *testing.T, dir, to string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for rel, content := range testhelpers.ConformanceCase(t, dir, testhelpers.CaseOptions{}) {
		files[to+"/"+rel] = content
	}
	return files
}

// scanSeedFixtures scans the files of the fixtures of the seed rules, by name, and
// the files of extra by path, with rules and, when vars is set, the variables file
// of extra at that path, and returns the scan's metadata and its
// findings as "<rule name> <file> <line>", with " suppressed" for a finding
// suppressed in source, and for a finding a plan gives, its detection sources
// joined with "+" and its change action, if the plan has one.
func scanSeedFixtures(t *testing.T, rules []*datadog.Rule, files []string, extra map[string]string, vars string,
) (scan.ScanMetadata, []string) {
	t.Helper()
	testhelpers.RequireConformancePlans(t)
	plans := t.TempDir()
	copySeedFixtures(t, rules, []string{"positive", "negative"}, files, plans)
	for rel, content := range extra {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(plans, rel)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(plans, rel), []byte(content), 0o600))
	}
	metadata, sarif := scanSeeds(t, rules, plans, vars)
	var got []string
	for _, r := range gjson.GetBytes(sarif, "runs.0.results").Array() {
		loc := r.Get("locations.0.physicalLocation")
		uri := strings.TrimPrefix(loc.Get("artifactLocation.uri").String(), filepath.ToSlash(plans)+"/")
		finding := r.Get("ruleId").String() + " " + uri + " " + loc.Get("region.startLine").String()
		if r.Get("suppressions.#").Int() > 0 {
			finding += " suppressed"
		}
		resource := r.Get("properties.iac_resource")
		var sources []string
		for _, s := range resource.Get("detection_sources").Array() {
			sources = append(sources, s.String())
		}
		if slices.Contains(sources, "plan") {
			finding += " " + strings.Join(sources, "+")
			if action := resource.Get("change.action").String(); action != "" {
				finding += " " + action
			}
		}
		got = append(got, finding)
	}
	return metadata, got
}

// copySeedFixtures copies the files, by name, of the fixtures of rules into
// dir, at their paths under scopedRulesDir.
func copySeedFixtures(t *testing.T, rules []*datadog.Rule, fixtures, files []string, dir string) {
	t.Helper()
	for _, r := range rules {
		for _, fixture := range fixtures {
			for _, name := range files {
				rel := filepath.Join(r.Name, "test", fixture, name)
				raw, err := os.ReadFile(filepath.Join(scopedRulesDir, rel))
				require.NoError(t, err)
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, rel), raw, 0o600))
			}
		}
	}
}

// scanSeeds scans plans with rules and, when vars is set, the variables file
// at that path of plans, and returns the scan's metadata and its SARIF report.
func scanSeeds(t *testing.T, rules []*datadog.Rule, plans, vars string) (scan.ScanMetadata, []byte) {
	t.Helper()
	dir := t.TempDir()
	rulesPath, librariesPath := filepath.Join(dir, "rules.json"), filepath.Join(dir, "libraries.json")
	writeJSON(t, rulesPath, &datadog.Ruleset{ID: "default-ruleset", Name: "Default", Rules: rules})
	writeJSON(t, librariesPath, map[string]datadog.Library{
		"common":    {ID: "common", RegoCode: "package generic.common\n"},
		"terraform": {ID: "terraform", RegoCode: "package generic.terraform\n"},
	})
	client, err := datadog.NewLocalFileClient(rulesPath, librariesPath)
	require.NoError(t, err)

	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{plans}
	params.RepoPath = plans
	params.OutputPath = t.TempDir()
	params.OutputName = "result"
	if vars != "" {
		params.TerraformVarsPath = filepath.Join(plans, vars)
	}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	params.ShouldScanTfPlans, params.ShouldScanTerragrunt = true, true
	params.SCIInfo = model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash"}}
	metadata, err := executeScan(ctx, params, scan.WithQuerySourceFactory(
		func(_ context.Context, platforms []string) (source.QueriesSource, error) {
			return source.NewDatadogSource(client, source.WithWantedPlatforms(platforms))
		},
	))
	require.NoError(t, err)

	sarif, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
	require.NoError(t, err)
	return metadata, sarif
}

// Test_E2EScopedRuleFixes is the acceptance of the fixes of the results rules
// (S7): each seed rule proposes a fix, which the scan of the main.tf of its
// positive fixture renders as a SARIF fix. Applied, the fix gives the main.tf
// of its fixed fixture, which make conformance-plans plans, so Terraform
// validates it, and a scan of what it gives finds nothing.
func Test_E2EScopedRuleFixes(t *testing.T) {
	testhelpers.RequireConformancePlans(t)
	entries, err := os.ReadDir(scopedRulesDir)
	require.NoError(t, err)
	var rules []*datadog.Rule
	for _, e := range entries {
		rules = append(rules, seedRule(t, e.Name()))
	}
	dir := t.TempDir()
	copySeedFixtures(t, rules, []string{"positive"}, []string{"main.tf"}, dir)
	_, sarif := scanSeeds(t, rules, dir, "")
	results := gjson.GetBytes(sarif, "runs.0.results").Array()
	require.Len(t, results, len(rules))
	for _, r := range results {
		require.Equal(t, int64(1), r.Get("fixes.#").Int(), "the fixes of %s", r.Get("ruleId"))
		for _, change := range r.Get("fixes.0.artifactChanges").Array() {
			applySARIFChange(t, dir, change)
		}
	}
	for _, r := range rules {
		got, err := os.ReadFile(filepath.Join(dir, r.Name, "test", "positive", "main.tf"))
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join(scopedRulesDir, r.Name, "test", "fixed", "main.tf"))
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got), "the fixed configuration of %s", r.Name)
	}
	_, sarif = scanSeeds(t, rules, dir, "")
	assert.Empty(t, gjson.GetBytes(sarif, "runs.0.results").Array(), "the findings of the fixed configurations")
}

// applySARIFChange writes the replacements of change, a SARIF artifactChange,
// into the file of its artifact location, relative to the scanned dir. Lines
// and columns count from 1, and columns count bytes.
func applySARIFChange(t *testing.T, dir string, change gjson.Result) {
	t.Helper()
	path := filepath.FromSlash(change.Get("artifactLocation.uri").String())
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	src, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := []int{0}
	for i, b := range src {
		if b == '\n' {
			lines = append(lines, i+1)
		}
	}
	offset := func(line, col int64) int {
		require.Positive(t, line)
		require.LessOrEqual(t, int(line), len(lines))
		return lines[line-1] + int(col) - 1
	}
	replacements := change.Get("replacements").Array()
	// From the last to the first, so the offsets of the others hold.
	slices.Reverse(replacements)
	for _, rep := range replacements {
		region := rep.Get("deletedRegion")
		start := offset(region.Get("startLine").Int(), region.Get("startColumn").Int())
		end := offset(region.Get("endLine").Int(), region.Get("endColumn").Int())
		require.LessOrEqual(t, start, end)
		src = slices.Concat(src[:start], []byte(rep.Get("insertedContent.text").String()), src[end:])
	}
	require.NoError(t, os.WriteFile(path, src, 0o600))
}

// seedRule reads the rule of the directory name of scopedRulesDir.
func seedRule(t *testing.T, name string) *datadog.Rule {
	t.Helper()
	query, err := os.ReadFile(filepath.Join(scopedRulesDir, name, "query.rego"))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(scopedRulesDir, name, "metadata.json"))
	require.NoError(t, err)
	var meta struct{ ID, QueryName, Severity, Category, DescriptionText string }
	require.NoError(t, json.Unmarshal(raw, &meta))
	return &datadog.Rule{
		ID: meta.ID, Name: name, ShortDescription: meta.QueryName, Description: meta.DescriptionText,
		Platform: "Terraform", Type: "rego", RegoQuery: query, Severity: meta.Severity, Category: meta.Category,
		IsPublished: true,
	}
}
