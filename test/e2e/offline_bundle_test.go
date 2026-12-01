package test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/console"
	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	testhelpers "github.com/DataDog/datadog-iac-scanner/test"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// offlineBundleRule is a self-contained rule (no library helpers) that flags an
// aws_s3_bucket resource with versioning explicitly disabled.
const offlineBundleRule = `package datadog

import rego.v1

DatadogPolicy contains result if {
	some name, i
	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.versioning.enabled == false

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s].versioning", [name]),
	}
}
`

// Test_E2EOfflineBundle exercises the same code path as `scan
// --offline-bundle-path`: it writes stub rules.json/libraries.json files in the
// format `fetch-bundle` produces, loads them via datadog.NewLocalFileClient, and
// runs a scan against them through a DatadogSource, asserting the offline
// pipeline finds the expected violation without any network access.
func Test_E2EOfflineBundle(t *testing.T) {
	metadata := scanWithOfflineBundle(t, filepath.Join("fixtures", "no-exclusions.tf"), "Terraform", "terraform",
		&datadog.Rule{
			ID:               "terraform-s3-bucket-versioning-disabled",
			Name:             "s3-bucket-versioning-disabled",
			ShortDescription: "S3 bucket versioning disabled",
			Description:      "S3 bucket versioning disabled",
			Platform:         "Terraform",
			Type:             "rego",
			RegoQuery:        []byte(offlineBundleRule),
			Severity:         "HIGH",
			Category:         "Best Practices",
			IsPublished:      true,
		})

	require.Equal(t, 1, metadata.Stats.Files, "the fixture file should have been scanned")
	require.Equal(t, 1, metadata.Stats.Violations, "the offline bundle's rule should have fired exactly once")
	require.Contains(t, metadata.Stats.ViolationBreakdowns["HIGH"], "terraform-s3-bucket-versioning-disabled")
}

// templateConditionRule flags the jobs of a document that have a condition.
const templateConditionRule = `package datadog

import rego.v1

DatadogPolicy contains result if {
	some i, j
	input.document[i].jobs[j].condition == "succeeded()"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "job",
		"resourceName": sprintf("%d", [j]),
		"searchKey": sprintf("jobs[%d].condition", [j]),
	}
}
`

// Test_E2ETemplateReferences scans the reproduction of scans that ran out of
// memory: templates that each include the previous one ten times, six levels
// deep, so that a million paths lead to the innermost template. Copying the
// content of each reference made the scan grow with the number of paths.
func Test_E2ETemplateReferences(t *testing.T) {
	const fanout, depth = 10, 6
	for name, tt := range map[string]struct {
		header         string
		filename       string
		wantFiles      int
		wantViolations int
	}{
		// condition: once matched the on: of a workflow.
		"azure pipelines templates are not workflows": {},
		"canonical Azure entrypoint stays native": {
			filename:  "azure-pipelines.yml",
			wantFiles: 1,
		},
		"workflow templates": {
			header: "on: push\n",
			// Every template, and the root that includes the outermost one.
			wantFiles:      depth + 2,
			wantViolations: depth + 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			outermost, err := testhelpers.WriteTemplateChain(dir, fanout, depth, tt.header)
			require.NoError(t, err)
			filename := tt.filename
			if filename == "" {
				filename = "pipeline.yml"
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, filename),
				[]byte(fmt.Sprintf("%sjobs:\n  - template: %s\n", tt.header, filepath.Base(outermost))), 0o600))

			metadata := scanWithOfflineBundle(t, dir, "CICD", "cicd", &datadog.Rule{
				ID:               "cicd-job-condition",
				Name:             "job-condition",
				ShortDescription: "Job with a condition",
				Description:      "Job with a condition",
				Platform:         "CICD",
				Type:             "rego",
				RegoQuery:        []byte(templateConditionRule),
				Severity:         "LOW",
				Category:         "Best Practices",
				IsPublished:      true,
			})

			require.Equal(t, tt.wantFiles, metadata.Stats.Files)
			require.Equal(t, tt.wantViolations, metadata.Stats.Violations)
		})
	}
}

// scanWithOfflineBundle scans path, restricted to the platform of the rule,
// with a bundle made of that rule and stub libraries (the common one and
// library), as `fetch-bundle` would write, with no network access.
func scanWithOfflineBundle(t *testing.T, path, rulePlatform, library string, rule *datadog.Rule) scan.ScanMetadata {
	t.Helper()
	metadata, _ := scanWithOfflineBundleOutput(t, path, rulePlatform, library, rule)
	return metadata
}

func scanWithOfflineBundleOutput(t *testing.T, path, rulePlatform, library string, rule *datadog.Rule) (scan.ScanMetadata, string) {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	librariesPath := filepath.Join(dir, "libraries.json")
	writeJSON(t, rulesPath, &datadog.Ruleset{ID: "default-ruleset", Name: "Default", Rules: []*datadog.Rule{rule}})
	writeJSON(t, librariesPath, map[string]datadog.Library{
		"common": {ID: "common", RegoCode: "package generic.common\n"},
		library:  {ID: library, RegoCode: "package generic." + library + "\n"},
	})

	client, err := datadog.NewLocalFileClient(rulesPath, librariesPath)
	require.NoError(t, err)

	params, ctx := scan.GetDefaultParameters(context.Background(), "")
	params.Path = []string{path}
	params.OutputPath = t.TempDir()
	params.Platform = []string{strings.ToLower(rulePlatform)}
	params.FlagEvaluator = featureflags.NewLocalEvaluator()
	params.SCIInfo = model.SCIInfo{
		DiffAware:            model.DiffAware{Enabled: false},
		RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "test/url", CommitSHA: "test/hash", Branch: "test/branch"},
	}

	metadata, err := console.ExecuteScan(ctx, params, scan.WithQuerySourceFactory(
		func(_ context.Context, paramsPlatforms []string) (source.QueriesSource, error) {
			return source.NewDatadogSource(client, source.WithWantedPlatforms(paramsPlatforms))
		},
	))
	require.NoError(t, err)
	return metadata, params.OutputPath
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

// Exercise the legacy rule input across equivalent executable shell forms.
// The fixture rule consumes facts, not shell text or scanner-private types.
func Test_E2ECIExecutableCommands(t *testing.T) {
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
    some doc in input.document
    some job in doc.jobs
    some step_index, step in job.steps
    step._parsed_run.parse_ok == true
    some cmd in step._parsed_run.commands
    cmd.command == "audit_cmd"
    result := {"documentId": doc.id, "resourceType": "github_action",
        "resourceName": "build", "searchKey": sprintf("jobs.build.steps.%d.run", [step_index])}
}`
	for _, runner := range []string{"ubuntu-latest", "self-hosted", "${{ matrix.os }}"} {
		for _, tc := range []struct {
			script string
			want   int
		}{
			{`audit_cmd "$PAYLOAD" >> "$GITHUB_ENV"`, 1},
			{`audit_cmd | tee log`, 1},
			{`{ audit_cmd; } >log`, 1},
			{`echo $(audit_cmd) >log`, 1},
			{`echo "audit_cmd"`, 0},
			{`# audit_cmd`, 0},
			{"audit_cmd\nprintf \"unterminated", 1},
		} {
			t.Run(runner+"/"+tc.script, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "ci.yaml")
				content := fmt.Sprintf("on: push\njobs:\n  build:\n    runs-on: '%s'\n    steps:\n      - run: %q\n", runner, tc.script)
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				metadata := scanWithOfflineBundle(t, path, "CICD", "cicd", &datadog.Rule{
					ID: "ci-executable-command", Name: "Executable command", ShortDescription: "Executable command",
					Platform: "CICD", Type: "rego", RegoQuery: []byte(query), Severity: "LOW", IsPublished: true,
				})
				require.Equal(t, tc.want, metadata.Stats.Violations)
			})
		}
	}
}

// Parser recovery must not disable existing rule gates for valid GitHub syntax.
func Test_E2ECIExpressionFacts(t *testing.T) {
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
    some doc in input.document
    some step_index, step in doc.jobs.build.steps
    some expression in step._parsed_expressions_run
    expression.parse_ok == true
    expression.has_secrets_expansion == true
    result := {"documentId": doc.id, "resourceType": "github_action",
        "resourceName": "build", "searchKey": sprintf("jobs.build.steps.%d.run", [step_index])}
}`
	for _, tc := range []struct {
		expression string
		want       int
	}{
		{"${{ format('{0}{1}', toJSON(secrets), join(github.event.commits[*].message, ',')) }}", 1},
		{"${{ format('{0}{1}', join(github.event.commits[*].message, ','), toJSON(secrets)) }}", 1},
		{"${{ format('{0}{1}', toJSON(secrets), join(github.event.commits.*.message, ',')) }}", 1},
		{"${{ format('{0}{1}', 'toJSON(secrets)', join(github.event.commits[*].message, ',')) }}", 0},
		{"${{ format('{0}{1}', toJSON(secrets.TOKEN), join(github.event.commits[*].message, ',')) }}", 0},
		{"${{ toJSON(secrets)", 0},
		{"${{ toJSON(secrets) && 'unfinished }}", 0},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ci.yml")
			content := fmt.Sprintf("on: push\njobs: {build: {runs-on: ubuntu-latest, steps: [{run: %q}]}}", "echo "+tc.expression)
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			metadata := scanWithOfflineBundle(t, path, "CICD", "cicd", &datadog.Rule{
				ID: "ci-expression-facts", Name: "Expression facts", ShortDescription: "Expression facts",
				Platform: "CICD", Type: "rego", RegoQuery: []byte(query), Severity: "LOW", IsPublished: true,
			})
			require.Equal(t, tc.want, metadata.Stats.Violations)
		})
	}
}

func Test_E2EActionFilenamePreservesKubernetesFindings(t *testing.T) {
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
    some doc in input.document
    doc.spec.containers[0].securityContext.privileged == true
    result := {"documentId": doc.id, "resourceType": "Pod", "resourceName": doc.metadata.name,
        "searchKey": "spec.containers.0.securityContext.privileged"}
}`
	for _, filename := range []string{"pod.yaml", "action.yaml", "action.yml"} {
		t.Run(filename, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), filename)
			require.NoError(t, os.WriteFile(path, []byte("apiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec:\n  containers:\n    - name: app\n      image: app\n      securityContext: {privileged: true}\n"), 0o600))
			metadata := scanWithOfflineBundle(t, path, "Kubernetes", "k8s", &datadog.Rule{
				ID: "k8s-privileged", Name: "Privileged container", ShortDescription: "Privileged container",
				Platform: "Kubernetes", Type: "rego", RegoQuery: []byte(query), Severity: "HIGH", IsPublished: true,
			})
			require.Equal(t, 1, metadata.Stats.Violations)
		})
	}
}

// The same rule consumes inline and aliased declarations. Neither a mapping,
// list, list item nor scalar alias may hide an unsafe step or taint a safe one.
func Test_E2ECIYAMLAliasEquivalence(t *testing.T) {
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
    some doc in input.document
    some name, job in doc.jobs
    some index, step in job.steps
    some expression in step._parsed_expressions_run
    expression.parse_ok == true
    expression.has_secrets_expansion == true
    result := {"documentId": doc.id, "resourceType": "github_action",
        "resourceName": name, "searchKey": sprintf("jobs.%s.steps.%d.run", [name, index])}
}`
	for _, script := range []string{"echo safe", "echo ${{ toJSON(secrets) }}"} {
		for _, reuse := range []string{
			"  second: *job\n",
			"  second: {runs-on: ubuntu-latest, steps: *steps}\n",
			"  second: {runs-on: ubuntu-latest, steps: [*step]}\n",
			"  second: {runs-on: ubuntu-latest, steps: [{run: *script}]}\n",
			fmt.Sprintf("  second: {runs-on: ubuntu-latest, steps: [{run: %q}]}\n", script),
		} {
			t.Run(script+reuse, func(t *testing.T) {
				content := fmt.Sprintf("on: push\njobs:\n  first: &job\n    runs-on: ubuntu-latest\n"+
					"    steps: &steps\n      - &step\n        run: &script %q\n%s", script, reuse)
				path := filepath.Join(t.TempDir(), "ci.yaml")
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				metadata := scanWithOfflineBundle(t, path, "CICD", "cicd", &datadog.Rule{
					ID: "ci-alias-secret-expansion", Name: "Alias secret expansion", ShortDescription: "Alias secret expansion",
					Platform: "CICD", Type: "rego", RegoQuery: []byte(query), Severity: "LOW", IsPublished: true,
				})
				want := 0
				if strings.Contains(script, "toJSON") {
					want = 2
				}
				require.Equal(t, want, metadata.Stats.Violations)
			})
		}
	}
}

// Pin self-contained rules and inspect the actual SARIF, so scanner-side
// normalization and lazy marker loading cannot erase alias provenance.
func Test_E2EYAMLAliasFindingLocationsAndSuppressions(t *testing.T) {
	const cfn = "Resources:\n  Public: &bucket\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: PublicReadWrite\n  PublicCopy: *bucket\n  Internal:\n    Type: AWS::S3::Bucket\n    Properties:\n      # dd-iac-scan ignore-line\n      AccessControl: Private\n"
	const compose = "x-common: &common\n  privileged: true\n  network_mode: host\nservices:\n  control: {privileged: false}\n  # dd-iac-scan ignore-block\n  legacy:\n    <<: *common\n  active:\n    <<: *common\n"
	const mixed = "x-common: &common {network_mode: host}\nservices:\n  web:\n    <<:\n      - *common\n      - # dd-iac-scan ignore-line\n        privileged: true\n  active: {privileged: true}\n"
	const selector = "app: &app app\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  # dd-iac-scan ignore-line\n  name: *app\nspec:\n  replicas: 2\n"
	for _, tc := range []struct {
		platform, filename, source, query, unsafe, safe string
		want                                            map[int]bool
	}{
		{"CloudFormation", "stack.yaml", cfn, `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 some name, bucket in doc.Resources
 bucket.Properties.AccessControl == "PublicReadWrite"
 result := {"documentId": doc.id, "resourceType": "AWS::S3::Bucket", "resourceName": name,
 "searchKey": sprintf("Resources.%s.Properties.AccessControl",[name])}
}`, "PublicReadWrite", "Private", map[int]bool{5: false, 6: false}},
		{"CloudFormation", "selector-stack.yaml", cfn, `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 some name, bucket in doc.Resources
 bucket.Properties.AccessControl == "PublicReadWrite"
 result := {"documentId": doc.id, "resourceType": "AWS::S3::Bucket", "resourceName": name,
 "searchKey": sprintf("Resources.%s.Properties.AccessControl={{PublicReadWrite}}",[name])}
}`, "PublicReadWrite", "Private", map[int]bool{5: false, 6: false}},
		{"Kubernetes", "deployment.yaml", selector, `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 doc.spec.replicas == 2
 result := {"documentId": doc.id, "resourceType": "Deployment", "resourceName": "app",
 "searchKey": "metadata.name={{app}}.spec.replicas"}
}`, "replicas: 2", "replicas: 3", map[int]bool{8: false}},
		{"DockerCompose", "compose-mixed.yaml", mixed, `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 some name, service in doc.services
 service.privileged == true
 result := {"documentId": doc.id, "resourceType": "service", "resourceName": name,
 "searchKey": sprintf("services.%s.privileged",[name])}
}`, "true", "false", map[int]bool{7: true, 8: false}},
		{"DockerCompose", "docker-compose.yaml", compose, `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 some name, service in doc.services
 service.privileged == true
 result := {"documentId": doc.id, "resourceType": "service", "resourceName": name,
 "searchKey": sprintf("services.%s.privileged",[name])}
}`, "true", "false", map[int]bool{8: true, 10: false}},
	} {
		for _, safe := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/safe=%v", tc.platform, safe), func(t *testing.T) {
				content := tc.source
				if safe {
					content = strings.ReplaceAll(content, tc.unsafe, tc.safe)
				}
				directory, err := os.MkdirTemp(".", "alias-report-")
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, os.RemoveAll(directory)) })
				path := filepath.Join(directory, tc.filename)
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				library := strings.ToLower(tc.platform)
				if tc.platform == "Kubernetes" {
					library = "k8s"
				}
				_, output := scanWithOfflineBundleOutput(t, path, tc.platform, library, &datadog.Rule{
					ID: "yaml-alias-test", Name: "Alias test", ShortDescription: "Alias test", Platform: tc.platform,
					Type: "rego", RegoQuery: []byte(tc.query), Severity: "HIGH", IsPublished: true,
				})
				report, err := os.ReadFile(filepath.Join(output, "kics-result.sarif"))
				require.NoError(t, err)
				results := gjson.GetBytes(report, "runs.0.results").Array()
				if safe {
					require.Empty(t, results)
					return
				}
				require.Len(t, results, len(tc.want))
				seen := make(map[int]bool)
				for _, result := range results {
					line := int(result.Get("locations.0.physicalLocation.region.startLine").Int())
					expected, ok := tc.want[line]
					require.True(t, ok, "unexpected finding location %d", line)
					require.False(t, seen[line], "duplicate finding at %d", line)
					seen[line] = true
					require.Equal(t, expected, len(result.Get("suppressions").Array()) > 0, "line %d", line)
				}
			})
		}
	}
}

func Test_E2EYAMLAliasPartialAnalysis(t *testing.T) {
	var aliases strings.Builder
	aliases.WriteString("v0: &v0 [one,two,three,four,five,six,seven,eight,nine,ten]\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&aliases, "v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
	}
	const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: test}\nspec: {hostNetwork: true}\n"
	const duplicate = "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {labels: &labels {app: test}, annotations: *labels}\ndata: {key: first, key: last}\n"
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 doc.spec.hostNetwork == true
 result := {"documentId": doc.id, "resourceType": "Pod", "resourceName": "test", "searchKey": "spec.hostNetwork"}
}`
	for _, tc := range []struct {
		name, source string
		incomplete   bool
		line         int
	}{
		{"same document", aliases.String() + pod, true, 13},
		{"later document", pod + "---\n" + aliases.String(), true, 4},
		{"duplicate keys", pod + duplicate, false, 4},
		{"literal star", pod + "wildcard: '*'\n# *comment\n", false, 4},
	} {
		for _, mode := range []string{"unsafe", "safe", "suppressed"} {
			t.Run(fmt.Sprintf("%s/%s", tc.name, mode), func(t *testing.T) {
				directory, err := os.MkdirTemp(".", "alias-partial-")
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, os.RemoveAll(directory)) })
				content := tc.source
				if mode == "safe" {
					content = strings.ReplaceAll(content, "hostNetwork: true", "hostNetwork: false")
				}
				line := tc.line
				if mode == "suppressed" {
					content = strings.ReplaceAll(content, "spec: {hostNetwork:", "# dd-iac-scan ignore-line\nspec: {hostNetwork:")
					line++
				}
				path := filepath.Join(directory, "pod.yaml")
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				_, output := scanWithOfflineBundleOutput(t, path, "Kubernetes", "k8s", &datadog.Rule{
					ID: "yaml-alias-partial-analysis", Name: "Alias partial analysis", ShortDescription: "Offline scanner test", Platform: "Kubernetes", Type: "rego", Severity: "HIGH", RegoQuery: []byte(query), IsPublished: true,
				})
				raw, err := os.ReadFile(filepath.Join(output, "kics-result.sarif"))
				require.NoError(t, err)
				report := gjson.ParseBytes(raw)
				results := report.Get("runs.0.results").Array()
				if mode == "safe" {
					require.Empty(t, results)
				} else {
					require.Len(t, results, 1)
					require.Equal(t, int64(line), results[0].Get("locations.0.physicalLocation.region.startLine").Int())
					require.Equal(t, mode == "suppressed", len(results[0].Get("suppressions").Array()) > 0)
				}
				notifications := report.Get("runs.0.invocations.0.toolExecutionNotifications").Array()
				if tc.incomplete {
					require.NotEmpty(t, notifications)
					require.False(t, report.Get("runs.0.invocations.0.executionSuccessful").Bool())
					require.Contains(t, notifications[0].Get("message.text").String(), "analysis is incomplete")
				} else {
					require.Empty(t, notifications)
				}
			})
		}
	}
}

// Mirror the existing CI rule provider path guard with a self-contained rule.
func Test_E2EAzureGitHubPathIsolation(t *testing.T) {
	const query = `package datadog
import rego.v1
DatadogPolicy contains result if {
 some doc in input.document
 contains(doc._path, "/.github/")
 some key, job in doc.jobs
 job.container == "node:latest"
 result := {"documentId":doc.id,"resourceType":"job","resourceName":sprintf("%v",[key]),
 "searchKey":sprintf("jobs.%v.container",[key])}
}`
	const azure = "trigger: [main]\npool: {vmImage: ubuntu-latest}\njobs:\n  - job: build\n    container: node:latest\n    steps:\n      - script: echo ok\n"
	const github = "on: push\njobs: {build: {container: 'node:latest', steps: [{run: echo ok}]}}\n"
	for _, tc := range []struct {
		path, content   string
		files, findings int
	}{
		{"azure-pipelines.yml", azure, 1, 0},
		{"ci/azure-pipelines.yaml", azure, 1, 0},
		{".github/azure-pipelines.yml", azure, 0, 0},
		{".github/workflows/sub/azure-pipelines.yml", azure, 0, 0},
		{"nested/.github/tools/azure-pipelines.yaml", azure, 0, 0},
		{".github-extra/azure-pipelines.yml", azure, 1, 0},
		{".github/workflows/azure-pipelines.yml", azure, 1, 1},
		{".github/azure-pipelines.yml", github, 1, 1},
		{".github/workflows/sub/azure-pipelines.yml", github, 1, 1},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.path, tc.findings), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), filepath.FromSlash(tc.path))
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
			metadata := scanWithOfflineBundle(t, path, "CICD", "cicd", &datadog.Rule{
				ID: "ci-provider-path", Name: "CI provider path", ShortDescription: "CI provider path",
				Platform: "CICD", Type: "rego", RegoQuery: []byte(query), Severity: "LOW", IsPublished: true,
			})
			require.Equal(t, tc.files, metadata.Stats.Files)
			require.Equal(t, tc.findings, metadata.Stats.Violations)
		})
	}
}
