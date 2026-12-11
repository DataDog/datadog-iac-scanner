/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	reportModel "github.com/DataDog/datadog-iac-scanner/pkg/report/model"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const displayNameAclRule = `package datadog

DatadogPolicy contains result if {
	some label, i
	bucket := input.document[i].resource.aws_s3_bucket[label]
	bucket.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": bucket.bucket,
		"searchKey": sprintf("aws_s3_bucket[%s].acl", [label]),
	}
}
`

func TestInspect_ModuleAttribution_EndToEndSARIF(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "bucket")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	modPath := filepath.Join(modDir, "main.tf")

	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "bucket" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`), 0o644))
	require.NoError(t, os.WriteFile(modPath, []byte(`
variable "acl" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = "customer-bucket"
  acl    = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "acl_rule",
		Content:     displayNameAclRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "acl-rule"},
		Aggregation: 1,
	}}

	ins := newTestInspector(t, inspectorOpts{
		queries:       queries,
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Len(t, vulns, 1)
	require.Equal(t, "customer-bucket", vulns[0].ResourceName)

	summary := model.CreateSummary(context.Background(), model.Counters{}, vulns, "test", nil, root, model.SCIInfo{})
	require.Len(t, summary.Queries, 1)
	require.Len(t, summary.Queries[0].Files, 1)
	require.NotNil(t, summary.Queries[0].Files[0].ModuleAttribution)

	report := reportModel.NewSarifReport()
	err = report.BuildSarifIssue(context.Background(), &summary.Queries[0], model.SCIInfo{})
	require.NoError(t, err)

	raw, err := json.Marshal(report)
	require.NoError(t, err)

	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
							EndLine   int `json:"endLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Runs, 1)
	require.Len(t, doc.Runs[0].Results, 1)

	result := doc.Runs[0].Results[0]
	require.Equal(t, "stack/main.tf", result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, 4, result.Locations[0].PhysicalLocation.Region.StartLine, "narrowed to the acl argument")
	require.Equal(t, 4, result.Locations[0].PhysicalLocation.Region.EndLine)

	moduleRaw, ok := result.Properties["module"]
	require.True(t, ok)
	var module struct {
		Source         *string `json:"source"`
		SourceType     string  `json:"source_type"`
		DependencyType string  `json:"dependency_type"`
		CodeLocation   struct {
			Filename    string `json:"filename"`
			LineStart   int    `json:"line_start"`
			LineEnd     int    `json:"line_end"`
			ColumnStart int    `json:"column_start"`
			ColumnEnd   int    `json:"column_end"`
		} `json:"code_location"`
		ModulePath []struct {
			Name         string `json:"name"`
			Source       string `json:"source"`
			SourceType   string `json:"source_type"`
			CodeLocation struct {
				Filename  string `json:"filename"`
				LineStart int    `json:"line_start"`
				LineEnd   int    `json:"line_end"`
			} `json:"code_location"`
		} `json:"module_path"`
	}
	require.NoError(t, json.Unmarshal(moduleRaw, &module))
	require.Nil(t, module.Source, "local module files are named from the scanned repository")
	require.Equal(t, "local", module.SourceType)
	require.Equal(t, "direct", module.DependencyType)
	require.Equal(t, "modules/bucket/main.tf", module.CodeLocation.Filename)
	require.Equal(t, 8, module.CodeLocation.LineStart, "narrowed to the flagged attribute")
	require.Equal(t, 8, module.CodeLocation.LineEnd)
	require.Positive(t, module.CodeLocation.ColumnStart)
	require.Greater(t, module.CodeLocation.ColumnEnd, module.CodeLocation.ColumnStart)
	require.Len(t, module.ModulePath, 1)
	require.Equal(t, "bucket", module.ModulePath[0].Name)
	require.Equal(t, "modules/bucket", module.ModulePath[0].Source)
	require.Equal(t, "local", module.ModulePath[0].SourceType)
	require.Equal(t, "stack/main.tf", module.ModulePath[0].CodeLocation.Filename)
	require.Equal(t, 2, module.ModulePath[0].CodeLocation.LineStart)
	require.Equal(t, 5, module.ModulePath[0].CodeLocation.LineEnd)
}

// A downloaded package can contain entry points other than the //subdir the
// repository calls. Those directories must never instantiate resources on
// their own, even when they call another module in the same package.
func TestInspect_RemotePackageOnlyReportsReachableCalls(t *testing.T) {
	for _, uncalled := range []string{"", "gcp"} {
		t.Run("uncalled/"+uncalled, func(t *testing.T) {
			repo, pkg := t.TempDir(), t.TempDir()
			const source = "git::https://example.com/modules.git//selected?ref=v1"
			unusedSource := "../unused-child"
			if uncalled == "" {
				unusedSource = "./unused-child"
			}
			paths := []string{
				writeCallerFixture(t, pkg, "selected/main.tf", `module "child" { source = "./child" }`),
				writeCallerFixture(t, pkg, "selected/child/main.tf", `variable "name" {}
resource "aws_s3_bucket" "reachable" { acl = "public-read" }
`),
				writeCallerFixture(t, pkg, filepath.Join(uncalled, "main.tf"), `module "unused" { source = "`+unusedSource+`" }`),
				writeCallerFixture(t, pkg, "unused-child/main.tf", `resource "aws_s3_bucket" "unreachable" { acl = "public-read" }`),
			}
			ins, hook := newTestInspectorWithHook(t, inspectorOpts{
				queries: []model.QueryMetadata{
					{Query: "acl_rule", Content: aclRule, InputData: "{}", Platform: "terraform",
						Metadata: map[string]interface{}{"id": "acl-rule", "platform": "Terraform"}, Aggregation: 1},
					{Query: "variable_rule", Content: variableTypeRule, InputData: "{}", Platform: "terraform",
						Metadata: map[string]interface{}{"id": "variable-rule", "platform": "Terraform"}, Aggregation: 1},
				},
				repoPath: repo, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
			})
			provenance := map[string]RemoteModuleProvenance{}
			for _, stack := range []string{"stack-a", "stack-b"} {
				caller := writeCallerFixture(t, repo, stack+"/main.tf", `module "selected" { source = "`+source+`" }`)
				paths = append(paths, caller)
				key := RemoteModuleKey(filepath.Dir(caller), source, "")
				provenance[key] = RemoteModuleProvenance{
					Source: source, SourceType: moduleSourceTypeGit,
					ModuleRoot: filepath.Join(pkg, "selected"), PackageRoot: pkg,
				}
			}
			hook.SetRemoteModules(provenance)
			hook.SetExternalModulePaths([]string{pkg})
			var files model.FileMetadatas
			for _, path := range paths {
				files = append(files, parseTerraform(t, path)...)
			}
			ctx := context.Background()
			findings, err := ins.Inspect(ctx, "test", files, []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, findings, 4, "one resource and one file finding per scanned call")
			summary := model.CreateSummary(ctx, model.Counters{}, findings, "test", nil, repo, model.SCIInfo{})
			report := reportModel.NewSarifReport()
			for i := range summary.Queries {
				err = report.BuildSarifIssue(ctx, &summary.Queries[i], model.SCIInfo{})
				require.NoError(t, err)
			}
			raw, err := json.Marshal(report)
			require.NoError(t, err)
			var doc struct {
				Runs []struct {
					Results []struct {
						Locations []struct {
							PhysicalLocation struct {
								ArtifactLocation struct{ URI string } `json:"artifactLocation"`
							} `json:"physicalLocation"`
						} `json:"locations"`
					} `json:"results"`
				} `json:"runs"`
			}
			require.NoError(t, json.Unmarshal(raw, &doc))
			require.Len(t, doc.Runs[0].Results, 4)
			uris := map[string]int{}
			for _, result := range doc.Runs[0].Results {
				uris[result.Locations[0].PhysicalLocation.ArtifactLocation.URI]++
			}
			require.Equal(t, map[string]int{"stack-a/main.tf": 2, "stack-b/main.tf": 2}, uris)
			require.NotContains(t, string(raw), pkg, "the module cache never appears in SARIF")
		})
	}
}

// The reporting contract must survive syntax and path representation changes:
// the same instantiated resources reach the same repository calls.
func TestInspect_ModuleLocationsAcrossFormatsAndRoots(t *testing.T) {
	const hclModule = `variable "acl" { type = string }
resource "aws_s3_bucket" "first" {
  bucket = "display-first"
  acl = var.acl
}
resource "aws_s3_bucket" "second" {
  bucket = "display-second"
  acl = var.acl
}
data "aws_s3_bucket" "first" {
  bucket = "display-data"
  acl = var.acl
}
`
	const jsonModule = `{
  "variable": {"acl": {"type": "string"}},
  "resource": {
    "aws_s3_bucket": {
      "first": {"bucket": "display-first", "acl": "${var.acl}"},
      "second": {"bucket": "display-second", "acl": "${var.acl}"}
    }
  },
  "data": {"aws_s3_bucket": {"first": {"bucket": "display-data", "acl": "${var.acl}"}}}
}`
	const rule = `package datadog
DatadogPolicy contains result if {
  some i, name
  some kind in {"resource", "data"}
  bucket := input.document[i][kind].aws_s3_bucket[name]
  bucket.acl == "public-read"
  result := {
    "documentId": input.document[i].id,
    "resourceType": "aws_s3_bucket",
    "resourceName": bucket.bucket,
    "searchKey": sprintf("%s.aws_s3_bucket[%s].acl", [kind, name]),
  }
}`
	keyFormats := []string{
		"%s.aws_s3_bucket[%s].acl",
		"%s.aws_s3_bucket.%s.acl",
		"%s.aws_s3_bucket[{{%s}}].acl",
		"%s.aws_s3_bucket.{{%s}}.acl",
		`%s.aws_s3_bucket["%s"].acl`,
	}
	var queries []model.QueryMetadata
	for i, format := range keyFormats {
		id := fmt.Sprintf("acl-%d", i)
		content := strings.Replace(rule, `"%s.aws_s3_bucket[%s].acl"`, strconv.Quote(format), 1)
		queries = append(queries, model.QueryMetadata{Query: id, Content: content, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": id, "platform": "Terraform"}, Aggregation: 1})
	}
	formats := []struct{ caller, module string }{
		{".tf", ".tf"}, {".tofu", ".tofu"}, {".tf.json", ".tf.json"}, {".tofu.json", ".tofu.json"},
		{".tf", ".tf.json"}, {".tf.json", ".tf"},
	}
	for _, format := range formats {
		for _, external := range []bool{false, true} {
			for _, rootForm := range []string{"absolute", "dot", "relative"} {
				name := format.caller + "-to-" + format.module + "/" + rootForm
				if external {
					name += "/fetched"
				}
				t.Run(name, func(t *testing.T) {
					base := t.TempDir()
					repo := filepath.Join(base, "repo")
					moduleDir := filepath.Join(repo, "modules", "bucket")
					source := "../modules/bucket"
					if external {
						moduleDir = filepath.Join(base, "cache", "bucket")
						source = "git::https://example.com/bucket.git"
					}
					body := hclModule
					if strings.HasSuffix(format.module, ".json") {
						body = jsonModule
					}
					moduleFile := writeCallerFixture(t, moduleDir, "main"+format.module, body)
					files := parseTerraform(t, moduleFile)
					remoteModules := map[string]RemoteModuleProvenance{}
					for _, stack := range []string{"stack-a", "stack-b"} {
						caller := `module "bucket" {
  source = "` + source + `"
  acl = "public-read"
}
resource "aws_s3_bucket" "root" {
  bucket = "display-root"
  acl = "public-read"
}`
						if strings.HasSuffix(format.caller, ".json") {
							caller = `{
  "module": {"bucket": {"source": "` + source + `", "acl": "public-read"}},
  "resource": {"aws_s3_bucket": {"root": {"bucket": "display-root", "acl": "public-read"}}}
}`
						}
						path := writeCallerFixture(t, repo, stack+"/main"+format.caller, caller)
						files = append(files, parseTerraform(t, path)...)
						remoteModules[RemoteModuleKey(filepath.Dir(path), source, "")] = RemoteModuleProvenance{ModuleRoot: moduleDir, PackageRoot: moduleDir}
					}
					repoPath := repo
					switch rootForm {
					case "dot":
						t.Chdir(repo)
						repoPath = "."
					case "relative":
						t.Chdir(base)
						repoPath = "repo/../repo"
					}
					ins, hook := newTestInspectorWithHook(t, inspectorOpts{
						repoPath: repoPath, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
						queries: queries,
					})
					if external {
						hook.SetRemoteModules(remoteModules)
						hook.SetExternalModulePaths([]string{moduleDir})
					}
					ctx := context.Background()
					findings, err := ins.Inspect(ctx, "test", files, []string{"terraform"})
					require.NoError(t, err)
					require.Empty(t, ins.GetFailedQueries())
					require.Equal(t, 8*len(queries), len(findings), "every key spelling retains three instantiated findings and one root finding per caller")
					counts := map[string]int{}
					for _, finding := range findings {
						counts[finding.ResourceName]++
						if finding.ModuleCallChain != "" {
							require.NotNil(t, finding.ReportLocation)
							require.Contains(t, []string{"stack-a/main" + format.caller, "stack-b/main" + format.caller}, finding.ReportLocation.Filename)
						}
					}
					require.Equal(t, map[string]int{
						"display-root": 2 * len(queries), "display-first": 2 * len(queries),
						"display-second": 2 * len(queries), "display-data": 2 * len(queries),
					}, counts)
					summary := model.CreateSummary(ctx, model.Counters{}, findings, "test", nil, repoPath, model.SCIInfo{})
					absolute := model.CreateSummary(ctx, model.Counters{}, findings, "test", nil, repo, model.SCIInfo{})
					require.Equal(t, absolute, summary, "report paths and fingerprints cannot depend on root spelling")
					report := reportModel.NewSarifReport()
					for i := range summary.Queries {
						err = report.BuildSarifIssue(ctx, &summary.Queries[i], model.SCIInfo{})
						require.NoError(t, err)
					}
					raw, err := json.Marshal(report)
					require.NoError(t, err)
					require.Equal(t, 8*len(queries), strings.Count(string(raw), `"partialFingerprints"`), "every retained finding reaches SARIF")
				})
			}
		}
	}
}

func TestInspect_ModuleAttributionNestedAttributeKeys(t *testing.T) {
	repo := t.TempDir()
	moduleFile := writeCallerFixture(t, repo, "modules/bucket/main.tf", `variable "name" { type = string }
resource "aws_s3_bucket" "this" {
  bucket = "display-name"
  tags = {
    Name = var.name
  }
}
`)
	files := parseTerraform(t, moduleFile)
	for _, stack := range []string{"stack-a", "stack-b"} {
		path := writeCallerFixture(t, repo, stack+"/main.tf", `module "bucket" {
  source = "../modules/bucket"
  name = "insecure"
}
`)
		files = append(files, parseTerraform(t, path)...)
	}
	var queries []model.QueryMetadata
	for i, key := range []string{"tags.Name", "tags.{{Name}}"} {
		id := fmt.Sprintf("nested-%d", i)
		queries = append(queries, model.QueryMetadata{
			Query: id, InputData: "{}", Platform: "terraform", Aggregation: 1,
			Metadata: map[string]interface{}{"id": id, "platform": "Terraform"},
			Content: `package datadog
DatadogPolicy contains result if {
  some i, label
  bucket := input.document[i].resource.aws_s3_bucket[label]
  bucket.tags.Name == "insecure"
  result := {
    "documentId": input.document[i].id,
    "resourceType": "aws_s3_bucket",
    "resourceName": bucket.bucket,
    "searchKey": "` + key + `",
  }
}`,
		})
	}
	ins := newTestInspector(t, inspectorOpts{
		repoPath: repo, queries: queries, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	ctx := context.Background()
	findings, err := ins.Inspect(ctx, "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Equal(t, 4, len(findings), "both nested key spellings retain both deduplicated callers")
	callers := map[string]int{}
	for _, finding := range findings {
		require.Equal(t, "display-name", finding.ResourceName)
		require.NotNil(t, finding.ReportLocation)
		require.Equal(t, 3, finding.ReportLocation.LineStart, "the caller's name argument controls the value")
		callers[finding.ReportLocation.Filename]++
	}
	require.Equal(t, map[string]int{"stack-a/main.tf": 2, "stack-b/main.tf": 2}, callers)
	summary := model.CreateSummary(ctx, model.Counters{}, findings, "test", nil, repo, model.SCIInfo{})
	report := reportModel.NewSarifReport()
	for i := range summary.Queries {
		err = report.BuildSarifIssue(ctx, &summary.Queries[i], model.SCIInfo{})
		require.NoError(t, err)
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	require.Equal(t, 4, strings.Count(string(raw), `"partialFingerprints"`))
}

// Migrating a rule from the document contract to the scoped contract must not
// change what a finding is identified by: each SARIF result keeps its
// location and partial fingerprint, so a muted finding stays muted. Every case
// pairs a legacy rule with its scoped equivalent and runs both over the same
// tree: declarations of a local module called more than once, declarations
// reached only through a remote package, data sources, and Plan declarations
// that share a name across modules.
func TestInspect_ScopedRulesKeepLegacyFindingIdentity(t *testing.T) {
	const legacyVariableRule = `package datadog
DatadogPolicy contains result if {
	some name, i
	v := input.document[i].variable[name]
	not v.type
	result := {
		"documentId": input.document[i].id,
		"resourceType": "variable",
		"resourceName": name,
		"searchKey": sprintf("variable[%s]", [name]),
	}
}
`
	const scopedVariableRule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some v in input.resources["terraform.variable"]
	dd.is_absent(v, ["type"])
	result := dd_output.format(v, [], null)
}
`
	const legacyOutputRule = `package datadog
DatadogPolicy contains result if {
	some name, i
	o := input.document[i].output[name]
	not o.description
	result := {
		"documentId": input.document[i].id,
		"resourceType": "output",
		"resourceName": name,
		"searchKey": sprintf("output[%s]", [name]),
	}
}
`
	const legacyPlanOutputRule = `package datadog
DatadogPolicy contains result if {
	some i, name
	o := input.document[i].configuration.root_module.outputs[name]
	not o.description
	result := {
		"documentId": input.document[i].id,
		"resourceType": "output",
		"resourceName": name,
		"searchKey": sprintf("output[%s]", [name]),
	}
}
DatadogPolicy contains result if {
	some i
	[path, call] := walk(input.document[i].configuration.root_module)
	count(path) > 1
	path[count(path) - 2] == "module_calls"
	callPath := concat(".", [path[j + 1] | some j, elem in path; elem == "module_calls"])
	some name
	o := call.module.outputs[name]
	not o.description
	result := {
		"documentId": input.document[i].id,
		"resourceType": "output",
		"resourceName": sprintf("%s.%s", [callPath, name]),
		"searchKey": sprintf("output[%s]", [name]),
	}
}
`
	const scopedOutputRule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some o in input.resources["terraform.output"]
	dd.is_absent(o, ["description"])
	result := dd_output.format(o, [], null)
}
`
	const legacyDataRule = `package datadog
DatadogPolicy contains result if {
	some name, i
	ami := input.document[i].data.aws_ami[name]
	ami.most_recent == true
	result := {
		"documentId": input.document[i].id,
		"resourceType": "data.aws_ami",
		"resourceName": name,
		"searchKey": sprintf("data.aws_ami[%s].most_recent", [name]),
	}
}
`
	const scopedDataRule = `package datadog
import data.datadog.output as dd_output
results contains result if {
	some ami in input.resources["data.aws_ami"]
	ami.attrs.most_recent == true
	result := dd_output.format(ami, ["most_recent"], null)
}
`
	const remoteSource = "git::https://example.com/modules.git//shared?ref=v1"

	// One tree serves every rule: the fingerprint of a finding in the remote
	// package depends on where that package was fetched to.
	repo, pkg := t.TempDir(), t.TempDir()
	hclPaths := []string{
		writeCallerFixture(t, repo, "stack/main.tf", `
variable "region" {}
module "a" { source = "../modules/local" }
module "b" { source = "../modules/local" }
module "remote" { source = "`+remoteSource+`" }
`),
		writeCallerFixture(t, repo, "modules/local/variables.tf", `variable "name" {}
variable "typed" { type = string }
`),
		writeCallerFixture(t, repo, "modules/local/outputs.tf", `output "id" { value = "x" }
`),
		writeCallerFixture(t, repo, "modules/local/main.tf", `data "aws_ami" "latest" {
  most_recent = true
}
`),
		writeCallerFixture(t, pkg, "shared/main.tf", `variable "remote_name" {}
`),
	}
	// Each scan gets freshly parsed files: an inspection consumes the file
	// metadata it is given.
	hclFiles := func() model.FileMetadatas {
		var files model.FileMetadatas
		for _, path := range hclPaths {
			files = append(files, parseTerraform(t, path)...)
		}
		return files
	}
	planPath := writeCallerFixture(t, repo, "plan/tfplan.json", `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "terraform_data.x", "mode": "managed", "type": "terraform_data", "name": "x", "values": {}}
  ]}},
  "configuration": {"root_module": {
    "outputs": {"out": {"expression": {"constant_value": "root"}}},
    "module_calls": {"wrapper": {"source": "./wrapper", "module": {
      "outputs": {"out": {"expression": {"constant_value": "wrapper"}}},
      "module_calls": {"child": {"source": "./child", "module": {
        "outputs": {"out": {"expression": {"constant_value": "child"}}}
      }}}
    }}}
  }}
}
`)
	planFiles := func() model.FileMetadatas {
		content, err := os.ReadFile(planPath)
		require.NoError(t, err)
		parser := &jsonParser.Parser{}
		docs, ok := parser.ParseUnannotated(content, planPath)
		require.True(t, ok)
		lineDocs, ok := parser.ParseLineInfo(content, planPath)
		require.True(t, ok)
		return model.FileMetadatas{{
			ID: uuid.NewString(), ScanID: "test", Document: docs[0], LineInfoDocument: lineDocs[0],
			OriginalData: string(content), Kind: model.KindTerraformPlan, FilePath: planPath,
			LinesOriginalData: scanUtils.SplitLines(string(content)),
		}}
	}

	type sarifIdentity struct {
		URI, Fingerprint string
		Line             int
	}
	scan := func(t *testing.T, rule string, files model.FileMetadatas, withLines bool) []sarifIdentity {
		t.Helper()
		ins, hook := newTestInspectorWithHook(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "rule", Content: rule, InputData: "{}", Platform: "terraform",
				Metadata: map[string]interface{}{"id": "identity-rule", "platform": "Terraform"}, Aggregation: 1}},
			repoPath: repo, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		hook.SetRemoteModules(map[string]RemoteModuleProvenance{
			RemoteModuleKey(filepath.Join(repo, "stack"), remoteSource, ""): {
				Source: remoteSource, SourceType: moduleSourceTypeGit,
				ModuleRoot: filepath.Join(pkg, "shared"), PackageRoot: pkg,
			},
		})
		hook.SetExternalModulePaths([]string{pkg})
		ctx := context.Background()
		findings, err := ins.Inspect(ctx, "test", files, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())
		// A scan keeps one finding per identity, as the scan pipeline does.
		findings = model.FirstFindingPerIdentity(findings)
		summary := model.CreateSummary(ctx, model.Counters{}, findings, "test", nil, repo, model.SCIInfo{})
		report := reportModel.NewSarifReport()
		for i := range summary.Queries {
			require.NoError(t, report.BuildSarifIssue(ctx, &summary.Queries[i], model.SCIInfo{}))
		}
		raw, err := json.Marshal(report)
		require.NoError(t, err)
		var doc struct {
			Runs []struct {
				Results []struct {
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct{ URI string } `json:"artifactLocation"`
							Region           struct {
								StartLine int `json:"startLine"`
							} `json:"region"`
						} `json:"physicalLocation"`
					} `json:"locations"`
					PartialFingerprints map[string]string `json:"partialFingerprints"`
				} `json:"results"`
			} `json:"runs"`
		}
		require.NoError(t, json.Unmarshal(raw, &doc))
		var ids []sarifIdentity
		for _, r := range doc.Runs[0].Results {
			loc := r.Locations[0].PhysicalLocation
			id := sarifIdentity{URI: loc.ArtifactLocation.URI, Fingerprint: r.PartialFingerprints["DATADOG_FINGERPRINT"]}
			if withLines {
				id.Line = loc.Region.StartLine
			}
			ids = append(ids, id)
		}
		slices.SortFunc(ids, func(a, b sarifIdentity) int {
			return cmp.Or(cmp.Compare(a.URI, b.URI), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Fingerprint, b.Fingerprint))
		})
		return ids
	}

	for _, tc := range []struct {
		name           string
		legacy, scoped string
		plan           bool
		wantURIs       []string
	}{
		{
			name:   "variables of the root, a local module called twice, and a remote package",
			legacy: legacyVariableRule, scoped: scopedVariableRule,
			wantURIs: []string{"modules/local/variables.tf", "stack/main.tf", "stack/main.tf"},
		},
		{
			name:   "outputs of a local module called twice",
			legacy: legacyOutputRule, scoped: scopedOutputRule,
			wantURIs: []string{"modules/local/outputs.tf"},
		},
		{
			name:   "data source in a local module called twice",
			legacy: legacyDataRule, scoped: scopedDataRule,
			wantURIs: []string{"stack/main.tf", "stack/main.tf"},
		},
		{
			// Plan line resolution differs between the two contracts; the
			// lines of Plan findings are locked by the Plan locator tests.
			name:   "Plan outputs sharing a name across nested modules",
			legacy: legacyPlanOutputRule, scoped: scopedOutputRule, plan: true,
			wantURIs: []string{"plan/tfplan.json", "plan/tfplan.json", "plan/tfplan.json"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := hclFiles
			if tc.plan {
				files = planFiles
			}
			legacy := scan(t, tc.legacy, files(), !tc.plan)
			var uris []string
			for _, id := range legacy {
				uris = append(uris, id.URI)
			}
			require.Equal(t, tc.wantURIs, uris, "the legacy rule's report is the reference")
			require.Equal(t, legacy, scan(t, tc.scoped, files(), !tc.plan),
				"the scoped rule must report the same locations and fingerprints")
		})
	}
}
