/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// aclRule fires when an aws_s3_bucket has acl == "public-read". It only matches
// after a module is instantiated with that concrete value.
const aclRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s].acl", [name]),
	}
}
`

const dynamicBlockRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	instance := input.document[i].resource.google_sql_database_instance[name]
	instance.settings.dynamic.ip_configuration.content.private_network == "projects/test/global/networks/private"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "google_sql_database_instance",
		"resourceName": name,
		"searchKey": sprintf("google_sql_database_instance[%s].settings.dynamic.ip_configuration", [name]),
	}
}
`

func parseTerraform(t *testing.T, path string) model.FileMetadatas {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)

	_, docs, ignore, resolved, err := terraformParser.NewDefault().Parse(context.Background(), content, path, 15)
	require.NoError(t, err)

	var out model.FileMetadatas
	for _, doc := range docs {
		out = append(out, &model.FileMetadata{
			ID:                uuid.NewString(),
			ScanID:            "test",
			Document:          doc,
			LineInfoDocument:  doc,
			OriginalData:      string(content),
			Kind:              model.KindTerraform,
			FilePath:          path,
			LinesIgnore:       ignore,
			ResolvedFiles:     resolved,
			LinesOriginalData: scanUtils.SplitLines(string(content)),
		})
	}
	return out
}

// TestInspect_InstantiatesModuleAndFindsResolvedValue verifies end-to-end that a
// module called with acl = "public-read" is instantiated so the value-specific
// rule fires and the finding is reported at the module's resource definition file.
func TestInspect_InstantiatesModuleAndFindsResolvedValue(t *testing.T) {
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
  acl = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "acl_rule",
		Content:     aclRule,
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
	require.Empty(t, ins.GetFailedQueries(), "no query should fail")

	require.Len(t, vulns, 1, "expected exactly one finding from the instantiated module")
	v := vulns[0]
	require.Equal(t, "aws_s3_bucket", v.ResourceType)
	require.Equal(t, "main.tf", filepath.Base(v.FileName))
	require.Equal(t, modPath, v.FileName, "finding should be reported at the module resource definition")
	require.Greater(t, v.Line, 0, "line should be detected in the module file")
	require.NotNil(t, v.ModuleAttribution)
	require.Equal(t, "stack/main.tf", v.ModuleAttribution.CallSite.Filename)
	require.Equal(t, "direct", v.ModuleAttribution.DependencyType)
	require.Len(t, v.ModuleAttribution.ModulePath, 1)
	require.Equal(t, "bucket", v.ModuleAttribution.ModulePath[0].Name)
	require.Equal(t, "modules/bucket", v.ModuleAttribution.ModulePath[0].Source)
	require.Equal(t, "modules/bucket/main.tf", v.ModuleAttribution.ModuleCodeLocation.Filename)
	require.Equal(t, 4, v.ModuleAttribution.CallSite.LineStart, "narrowed to the acl argument")
	require.Equal(t, 4, v.ModuleAttribution.CallSite.LineEnd)
}

func TestInspect_ModuleEvaluationPreservesDynamicBlockLabels(t *testing.T) {
	root := t.TempDir()
	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "sql")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	modPath := filepath.Join(modDir, "main.tf")
	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "sql" {
  source          = "../modules/sql"
  private_network = "projects/test/global/networks/private"
}
`), 0o644))
	require.NoError(t, os.WriteFile(modPath, []byte(`
variable "private_network" {
  type = string
}

variable "ip_configurations" {}

resource "google_sql_database_instance" "this" {
  settings {
    dynamic "ip_configuration" {
      for_each = var.ip_configurations
      content {
        private_network = var.private_network
      }
    }
  }
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query:       "dynamic_block_rule",
			Content:     dynamicBlockRule,
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    map[string]interface{}{"id": "dynamic-block-rule"},
			Aggregation: 1,
		}},
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Len(t, vulns, 1)
	require.Equal(t, modPath, vulns[0].FileName)
	require.NotNil(t, vulns[0].ModuleAttribution)
}

func TestModuleInstantiationSummary_LoggedAtInfoLevel(t *testing.T) {
	root := t.TempDir()
	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "bucket")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "main.tf"), []byte(`
module "bucket" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(modDir, "main.tf"), []byte(`
variable "acl" { type = string }
resource "aws_s3_bucket" "this" { acl = var.acl }
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, filepath.Join(rootDir, "main.tf"))...)
	files = append(files, parseTerraform(t, filepath.Join(modDir, "main.tf"))...)

	queries := []model.QueryMetadata{{
		Query: aclRule, InputData: "{}", Platform: "terraform",
		Metadata: map[string]interface{}{"id": "acl-rule"}, Aggregation: 1,
	}}

	hook := NewOrchestrator()

	var logs bytes.Buffer
	ctx := zerolog.New(&logs).Level(zerolog.InfoLevel).WithContext(context.Background())
	hook.instantiateLocalModules(ctx, files, root, vfs.DiskFS{}, nil, engine.RuleTargetedResourceTypes(queries), nil)

	out := logs.String()
	if !strings.Contains(out, "tfeval: module instantiation summary") {
		t.Fatalf("expected info-level summary, got %q", out)
	}
	if !strings.Contains(out, `"level":"info"`) {
		t.Fatalf("expected the summary to log at info level, got %q", out)
	}
	if !strings.Contains(out, `"module_resources_instantiated":`) {
		t.Fatalf("expected structured instantiation count, got %q", out)
	}
	if !strings.Contains(out, `"module_root_count":`) {
		t.Fatalf("expected root count in summary, got %q", out)
	}
	if strings.Contains(out, `"level":"warn"`) {
		t.Fatalf("expected no warn for an untruncated instantiation, got %q", out)
	}
}

// Two roots call the same module with the same inputs: expect two findings and two distinct ModuleCallChain values.
func TestInspect_TwoCallersGetDistinctCallChains(t *testing.T) {
	root := t.TempDir()

	modDir := filepath.Join(root, "modules", "bucket")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "stack-a"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "stack-b"), 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	aPath := filepath.Join(root, "stack-a", "main.tf")
	bPath := filepath.Join(root, "stack-b", "main.tf")
	modPath := filepath.Join(modDir, "main.tf")

	require.NoError(t, os.WriteFile(aPath, []byte(`
module "bucket" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`), 0o644))
	require.NoError(t, os.WriteFile(bPath, []byte(`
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
  acl = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, aPath)...)
	files = append(files, parseTerraform(t, bPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:     "acl_rule",
		Content:   aclRule,
		InputData: "{}",
		Platform:  "terraform",
		// "Terraform" is what puts the call chain in the finding identity, as the
		// Terraform rules do. Without it the two callers are one finding.
		Metadata:    map[string]interface{}{"id": "acl-rule", "platform": "Terraform"},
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
	require.Empty(t, ins.GetFailedQueries())

	// Both callers pass the same (bad) value, yet we expect one finding per caller,
	// each attributed to the module body but with a distinct call chain.
	require.Len(t, vulns, 2, "expected one finding per module caller")
	chains := map[string]bool{}
	for _, v := range vulns {
		require.Equal(t, modPath, v.FileName, "findings should be reported at the module resource definition")
		require.NotEmpty(t, v.ModuleCallChain, "instantiated finding must carry a module call chain")
		chains[v.ModuleCallChain] = true
	}
	require.Len(t, chains, 2, "the two callers must produce distinct module call chains")
}

// aggregateCountRule fires when two or more aws_s3_bucket resources exist in the scan.
const aggregateCountRule = `package datadog

DatadogPolicy contains result if {
	buckets := [name | input.document[_].resource.aws_s3_bucket[name]]
	count(buckets) >= 2

	result := {
		"documentId": input.document[0].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": "multiple",
		"searchKey": "aws_s3_bucket",
	}
}
`

// Distinct module instances in one root (bucket_a vs bucket_b) are not merged;
// an aggregate rule still sees both buckets. Does not exercise cross-root dedup.
func TestInspect_WithinConfigDistinctModuleInstancesNotMerged(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "bucket")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	modPath := filepath.Join(modDir, "main.tf")

	// bucket_a and bucket_b share inputs but differ in module address (part of the dedup key).
	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "bucket_a" {
  source = "../modules/bucket"
  acl    = "public-read"
}

module "bucket_b" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`), 0o644))
	require.NoError(t, os.WriteFile(modPath, []byte(`
variable "acl" {
  type = string
}

resource "aws_s3_bucket" "this" {
  acl = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "aggregate_count_rule",
		Content:     aggregateCountRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "aggregate-count-rule"},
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
	require.Empty(t, ins.GetFailedQueries())

	require.Len(t, vulns, 1, "aggregate rule must see both bucket instances and fire")
}

// variableTypeRule fires on a variable declaration that has no type, mirroring
// real rules that match non-resource blocks (variable/output/data/locals).
const variableTypeRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	var_block := input.document[i].variable[name]
	not var_block.type

	result := {
		"documentId": input.document[i].id,
		"resourceType": "variable",
		"resourceName": name,
		"searchKey": sprintf("variable[%s]", [name]),
	}
}
`

// TestInspect_PreservesNonResourceBlocksInModuleBody verifies that suppressing a
// called module body keeps its non-resource blocks scannable: a rule matching a
// typeless variable in the module file still fires, while the module's resource
// is only reported once (via the instantiated synthetic doc, not the body file).
func TestInspect_PreservesNonResourceBlocksInModuleBody(t *testing.T) {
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
}

resource "aws_s3_bucket" "this" {
  acl = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "variable_type_rule",
		Content:     variableTypeRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "variable-type-rule"},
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
	require.Empty(t, ins.GetFailedQueries())

	require.Len(t, vulns, 1, "typeless variable in the suppressed module body should still be reported")
	require.Equal(t, "variable", vulns[0].ResourceType)
	require.Equal(t, modPath, vulns[0].FileName, "variable finding should be reported in the module body file")
}

// legacyAclRule mimics the two-branch pattern used in the real rules repo:
// one branch scans the resource directly, and one uses the module call-site
// (the legacy get_module_equivalent_key pattern, simplified here to just
// match module[name].acl). With the flag on we must get exactly one finding,
// not two, because the module call-site block is stripped from the payload.
const legacyAclRule = `package datadog

# resource branch: fires on a directly-declared or instantiated aws_s3_bucket
DatadogPolicy contains result if {
	some name, i
	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s].acl", [name]),
	}
}

# legacy module branch: fires on the module call-site block when acl is passed directly
DatadogPolicy contains result if {
	some name, i
	mod := input.document[i].module[name]
	mod.acl == "public-read"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "module",
		"resourceName": name,
		"searchKey": sprintf("module[%s].acl", [name]),
	}
}
`

// TestInspect_NoDoubleFindings_WithLegacyModuleBranch verifies that a rule with
// both a resource branch and a legacy module branch produces exactly one finding.
// The module call-site block is stripped from the payload so the legacy branch skips.
func TestInspect_NoDoubleFindings_WithLegacyModuleBranch(t *testing.T) {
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
  acl = var.acl
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "legacy_acl_rule",
		Content:     legacyAclRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "legacy-acl-rule"},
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
	require.Empty(t, ins.GetFailedQueries())

	// Exactly one finding: the resource branch fires on the instantiated doc.
	// The legacy module branch does NOT fire because the module key is stripped.
	require.Len(t, vulns, 1, "legacy module branch must not fire alongside instantiated resource (no double-findings)")
	require.Equal(t, "aws_s3_bucket", vulns[0].ResourceType, "finding must come from the resource branch, not the module branch")
}

// sgNotUsedRule fires when an aws_security_group is not referenced anywhere in the document.
const sgNotUsedRule = `package datadog

DatadogPolicy contains result if {
	some i, doc in input.document
	some sgName, _ in doc.resource.aws_security_group

	not sg_is_used(sgName, doc)

	result := {
		"documentId":   input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": sgName,
		"searchKey":    sprintf("aws_security_group[%s]", [sgName]),
	}
}

sg_is_used(sgName, doc) if {
	[_, value] := walk(doc)
	value.security_group_id == sprintf("aws_security_group.%s.id", [sgName])
}

sg_is_used(sgName, doc) if {
	[_, value] := walk(doc)
	some v in value.vpc_security_group_ids
	v == sprintf("aws_security_group.%s.id", [sgName])
}
`

// A rule that decides by looking at one whole document sees a module's files
// separately, exactly as it sees the files of any other directory. Giving
// instantiated documents a cross-file view their inline equivalents do not have
// would both change findings depending on where code lives and tie every
// document to the call it came from, which is what makes deduplication
// collapse on repositories with many roots.
func TestInspect_CrossFileModuleRefsMatchInlineBehaviour(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "app")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	sgPath := filepath.Join(modDir, "sg.tf")
	instancePath := filepath.Join(modDir, "instance.tf")

	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "app" {
  source = "../modules/app"
}
`), 0o644))

	require.NoError(t, os.WriteFile(sgPath, []byte(`
resource "aws_security_group" "web" {
  name = "web-sg"
}
`), 0o644))

	require.NoError(t, os.WriteFile(instancePath, []byte(`
resource "aws_instance" "app" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  vpc_security_group_ids = ["aws_security_group.web.id"]
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, sgPath)...)
	files = append(files, parseTerraform(t, instancePath)...)

	queries := []model.QueryMetadata{{
		Query:       "sg_not_used_rule",
		Content:     sgNotUsedRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "sg-not-used"},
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
	require.Empty(t, ins.GetFailedQueries())

	inline := inlineEquivalentFindings(t, root, sgNotUsedRule)
	require.Len(t, vulns, inline,
		"a module's cross-file references must be seen exactly as the same code inlined would be")
	require.Len(t, vulns, 1, "one document per file, so the sibling reference is not visible")
}

// inlineEquivalentFindings scans the same two files as a plain directory, with
// no module call, and reports how many findings the rule produces.
func inlineEquivalentFindings(t *testing.T, root, rule string) int {
	t.Helper()
	dir := filepath.Join(root, "inline")
	require.NoError(t, os.MkdirAll(dir, 0o755))

	sgPath := filepath.Join(dir, "sg.tf")
	instancePath := filepath.Join(dir, "instance.tf")
	require.NoError(t, os.WriteFile(sgPath, []byte(`
resource "aws_security_group" "web" {
  name = "web-sg"
}
`), 0o644))
	require.NoError(t, os.WriteFile(instancePath, []byte(`
resource "aws_instance" "app" {
  ami                    = "ami-12345678"
  vpc_security_group_ids = ["aws_security_group.web.id"]
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, sgPath)...)
	files = append(files, parseTerraform(t, instancePath)...)

	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query:       "sg_not_used_rule",
			Content:     rule,
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    map[string]interface{}{"id": "sg-not-used"},
			Aggregation: 1,
		}},
		repoPath:      dir,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	return len(vulns)
}

func TestInspect_CrossFileUnusedSGStillFires(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "app")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	sgPath := filepath.Join(modDir, "sg.tf")
	instancePath := filepath.Join(modDir, "instance.tf")

	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "app" {
  source = "../modules/app"
}
`), 0o644))

	require.NoError(t, os.WriteFile(sgPath, []byte(`
resource "aws_security_group" "web" {
  name = "web-sg"
}
`), 0o644))

	require.NoError(t, os.WriteFile(instancePath, []byte(`
resource "aws_instance" "app" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, sgPath)...)
	files = append(files, parseTerraform(t, instancePath)...)

	queries := []model.QueryMetadata{{
		Query:       "sg_not_used_rule",
		Content:     sgNotUsedRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "sg-not-used"},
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
	require.Empty(t, ins.GetFailedQueries())

	require.Len(t, vulns, 1, "genuinely unused SG must still be reported")
	require.Equal(t, "aws_security_group", vulns[0].ResourceType)
}

// Two roots calling the same module with the same inputs resolve to identical
// content, so they share one evaluated document — but each call site still gets
// its own finding, since a fix has to be applied per deployment.
func TestInspect_IdenticalCallsShareADocumentAndReportEveryCallSite(t *testing.T) {
	root := t.TempDir()

	modDir := filepath.Join(root, "modules", "net")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "stack-a"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "stack-b"), 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	aPath := filepath.Join(root, "stack-a", "main.tf")
	bPath := filepath.Join(root, "stack-b", "main.tf")
	sgPath := filepath.Join(modDir, "sg.tf")
	instancePath := filepath.Join(modDir, "instance.tf")

	require.NoError(t, os.WriteFile(aPath, []byte(`
module "net" { source = "../modules/net" }
`), 0o644))
	require.NoError(t, os.WriteFile(bPath, []byte(`
module "net" { source = "../modules/net" }
`), 0o644))

	require.NoError(t, os.WriteFile(sgPath, []byte(`
resource "aws_security_group" "firewall" {
  name = "firewall-sg"
}
`), 0o644))

	require.NoError(t, os.WriteFile(instancePath, []byte(`
resource "aws_instance" "server" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  vpc_security_group_ids = ["aws_security_group.firewall.id"]
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, aPath)...)
	files = append(files, parseTerraform(t, bPath)...)
	files = append(files, parseTerraform(t, sgPath)...)
	files = append(files, parseTerraform(t, instancePath)...)

	queries := []model.QueryMetadata{{
		Query:     "sg_not_used_rule",
		Content:   sgNotUsedRule,
		InputData: "{}",
		Platform:  "terraform",
		// "Terraform" puts the call chain in the finding identity, as the
		// Terraform rules do. Without it the two callers are one finding.
		Metadata:    map[string]interface{}{"id": "sg-not-used", "platform": "Terraform"},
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
	require.Empty(t, ins.GetFailedQueries())

	require.Len(t, vulns, 2, "one finding per call site")
	chains := []string{vulns[0].ModuleCallChain, vulns[1].ModuleCallChain}
	require.ElementsMatch(t,
		[]string{"stack-a/main.tf|module.net", "stack-b/main.tf|module.net"},
		chains,
		"each call site must keep its own attribution after deduplication")
}

func TestInspect_CountExpansionBothInstancesScanned(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "buckets")
	require.NoError(t, os.MkdirAll(rootDir, 0o755))
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootPath := filepath.Join(rootDir, "main.tf")
	modPath := filepath.Join(modDir, "main.tf")

	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "buckets" {
  source = "../modules/buckets"
  acl    = "public-read"
}
`), 0o644))
	// Only the second instance is public: a finding proves that instance was
	// evaluated and scanned. Both instances raise the same finding identity,
	// which the scan reports once, so counting findings would prove nothing.
	require.NoError(t, os.WriteFile(modPath, []byte(`
variable "acl" {
  type = string
}

resource "aws_s3_bucket" "replica" {
  count  = 2
  bucket = "bucket-${count.index}"
  acl    = count.index == 1 ? var.acl : "private"
}
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "acl_rule",
		Content:     aclRule,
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
	require.Empty(t, ins.GetFailedQueries())

	require.Len(t, vulns, 1, "the second count-expanded instance must be scanned")
	require.Equal(t, "replica", vulns[0].ResourceName)
	require.Equal(t, "stack/main.tf|module.buckets", vulns[0].ModuleCallChain)
}

// TestInspect_SharedBaseStoresConcurrentReads runs multiple queries on one platform
// with several workers so shared baseStores are read concurrently (-race).
func TestInspect_SharedBaseStoresConcurrentReads(t *testing.T) {
	root := t.TempDir()
	rootPath := filepath.Join(root, "main.tf")
	require.NoError(t, os.WriteFile(rootPath, []byte(`
resource "aws_s3_bucket" "this" {
  acl = "public-read"
}
`), 0o644))

	files := parseTerraform(t, rootPath)

	const numQueries = 8
	queries := make([]model.QueryMetadata, 0, numQueries)
	for i := 0; i < numQueries; i++ {
		queries = append(queries, model.QueryMetadata{
			Query:       fmt.Sprintf("acl_rule_%d", i),
			Content:     aclRule,
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    map[string]interface{}{"id": fmt.Sprintf("acl-rule-%d", i)},
			Aggregation: 1,
		})
	}

	ins := newTestInspector(t, inspectorOpts{
		queries:    queries,
		repoPath:   root,
		numWorkers: 4,
		vb:         DefaultVulnerabilityBuilder,
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, numQueries)
}

// TestInspect_LocalModuleEvalWithFlagEnabled confirms that local module evaluation
// runs when the feature flag is on and synthetic docs are injected for resolved modules.
func TestInspect_LocalModuleEvalWithFlagEnabled(t *testing.T) {
	root := t.TempDir()
	rootPath := filepath.Join(root, "main.tf")
	modDir := filepath.Join(root, "modules", "s3")
	require.NoError(t, os.MkdirAll(modDir, 0o755))
	modPath := filepath.Join(modDir, "main.tf")

	require.NoError(t, os.WriteFile(rootPath, []byte(`
module "s3" {
  source = "./modules/s3"
  acl    = "public-read"
}
`), 0o644))
	require.NoError(t, os.WriteFile(modPath, []byte(`
variable "acl" {}
resource "aws_s3_bucket" "this" { acl = var.acl }
`), 0o644))

	var files model.FileMetadatas
	files = append(files, parseTerraform(t, rootPath)...)
	files = append(files, parseTerraform(t, modPath)...)

	queries := []model.QueryMetadata{{
		Query:       "acl_rule",
		Content:     aclRule,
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
	require.Empty(t, ins.GetFailedQueries())
	require.NotEmpty(t, vulns, "rule should fire on resolved module resource")
}

// A resource whose count is off by the module's own default is dropped from
// the module file's document, so the scan may hold no other resource a rule
// can match. The module call that turns it on must still be evaluated, with
// count read from the call's inputs, whatever syntax the module is written in.
func TestInspect_ModuleCallEnablesResourceOffByDefault(t *testing.T) {
	native := func(header, count string) string {
		return `
variable "enable" {
  type    = bool
  default = false
}

` + header + ` {
  count = ` + count + `
  acl   = "public-read"
}
`
	}
	const jsonVariables = `"variable": {"enable": {"type": "bool", "default": false}},`
	const callerBody = `
  source = "../modules/bucket"
  enable = true
`
	type caller struct{ file, src, label string }
	nativeCaller := func(label string) caller {
		return caller{"main.tf", "\nmodule \"" + label + "\" {" + callerBody + "}\n", label}
	}
	jsonCaller := func(label string) caller {
		return caller{"main.tf.json", `{"module": {"` + label + `": {"source": "../modules/bucket", "enable": true}}}`, label}
	}
	// A module label starting with an underscore is still a call.
	callers := map[string]caller{
		"native caller named _bucket": nativeCaller("_bucket"),
		"JSON caller named _bucket":   jsonCaller("_bucket"),
	}
	cases := []struct{ name, file, module string }{
		{"directly", "main.tf", native(`resource "aws_s3_bucket" "this"`, "var.enable ? 1 : 0")},
		{
			"comments between the header tokens", "main.tf",
			native(`resource /* bucket */ "aws_s3_bucket" /* name */ "this"`, "var.enable ? 1 : 0"),
		},
		{"JSON", "main.tf.json", `{
  ` + jsonVariables + `
  "resource": {"aws_s3_bucket": {"this": {"count": "${var.enable ? 1 : 0}", "acl": "public-read"}}}
}`},
		{"JSON with an escaped block key", "main.tf.json", `{
  ` + jsonVariables + `
  "\u0072esource": {"aws_s3_bucket": {"this": {"\u0063ount": "${var.enable ? 1 : 0}", "acl": "public-read"}}}
}`},
		{"JSON blocks in arrays", "main.tf.json", `{
  ` + jsonVariables + `
  "resource": [{"aws_s3_bucket": [{"this": {"count": "${var.enable ? 1 : 0}", "acl": "public-read"}}]}]
}`},
		{"native caller named _bucket", "main.tf", native(`resource "aws_s3_bucket" "this"`, "var.enable ? 1 : 0")},
		{
			"JSON caller named _bucket", "main.tf.json", `{
  ` + jsonVariables + `
  "resource": {"aws_s3_bucket": {"this": {"count": "${var.enable ? 1 : 0}", "acl": "public-read"}}}
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			rootDir := filepath.Join(root, "stack")
			modDir := filepath.Join(root, "modules", "bucket")
			require.NoError(t, os.MkdirAll(rootDir, 0o755))
			require.NoError(t, os.MkdirAll(modDir, 0o755))
			caller, ok := callers[tc.name]
			if !ok {
				caller = nativeCaller("bucket")
			}
			rootPath := filepath.Join(rootDir, caller.file)
			modPath := filepath.Join(modDir, tc.file)
			require.NoError(t, os.WriteFile(rootPath, []byte(caller.src), 0o644))
			require.NoError(t, os.WriteFile(modPath, []byte(tc.module), 0o644))

			var files model.FileMetadatas
			files = append(files, parseTerraform(t, rootPath)...)
			modFiles := parseTerraform(t, modPath)
			files = append(files, modFiles...)
			vulns := inspectACL(t, root, files, aclRuleID)
			require.Len(t, vulns, 1, "the call turns the resource on")
			require.Equal(t, "stack/"+caller.file+"|module."+caller.label, vulns[0].ModuleCallChain)
			require.Equal(t, modPath, vulns[0].FileName, "detected at the module's block")
			require.Equal(t, lineOf(t, tc.module, "public-read"), vulns[0].Line)
			requireCalledFrom(t, vulns[0], "stack/"+caller.file, "modules/bucket/"+tc.file)
			requireReportedLikeNormalPath(t, root, files, aclRuleID, vulns)
		})
	}

	// The engine names a module finding after its block, without the instance
	// key, so the same call creating the first instance only shows that the
	// finding comes from the second one.
	t.Run("two instances, only the second insecure", func(t *testing.T) {
		const module = `
variable "n" {
  type    = number
  default = 0
}

resource "aws_s3_bucket" "this" {
  count = var.n
  acl   = count.index == 1 ? "public-read" : "private"
}
`
		scan := func(n string, alwaysOn bool) (string, model.FileMetadatas, []model.Vulnerability) {
			root := t.TempDir()
			files := parseDroppingFixture(t, root, map[string]string{
				"stack/main.tf":          "\nmodule \"bucket\" {\n  source = \"../modules/bucket\"\n  n      = " + n + "\n}\n",
				"modules/bucket/main.tf": module,
			})
			if alwaysOn {
				files = append(files, parseAlwaysTargeted(t, root)...)
			}
			return root, files, inspectACL(t, root, files, aclRuleID)
		}
		_, _, firstOnly := scan("1", true)
		require.Empty(t, firstOnly, "the first instance alone is not flagged, though the gate is open")

		root, files, vulns := scan("2", false)
		require.Len(t, vulns, 1, "one finding, on the second instance")
		require.Equal(t, filepath.Join(root, "modules", "bucket", "main.tf"), vulns[0].FileName)
		require.Equal(t, lineOf(t, module, "public-read"), vulns[0].Line)
		require.Equal(t, "stack/main.tf|module.bucket", vulns[0].ModuleCallChain)
		requireCalledFrom(t, vulns[0], "stack/main.tf", "modules/bucket/main.tf")
		require.Equal(t, 3, vulns[0].ModuleAttribution.CallSite.LineStart, "no argument sets acl: the source line")
		requireReportedLikeNormalPath(t, root, files, aclRuleID, vulns)
	})

	t.Run("an ignored caller alongside one that reports", func(t *testing.T) {
		root := t.TempDir()
		const module = `
variable "enable" {
  type    = bool
  default = false
}

variable "acl" {
  type = string
}

resource "aws_s3_bucket" "this" {
  count = var.enable ? 1 : 0
  acl   = var.acl
}
`
		files := parseDroppingFixture(t, root, map[string]string{
			"stack-a/main.tf": `
module "bucket" {
  source = "../modules/bucket"
  enable = true
  # dd-iac-scan ignore-line
  acl    = "public-read"
}
`,
			"stack-b/main.tf": `
module "bucket" {
  source = "../modules/bucket"
  enable = true
  acl    = "public-read"
}
`,
			"modules/bucket/main.tf": module,
		})
		vulns := inspectACL(t, root, files, aclRuleIDByCaller)
		require.Len(t, vulns, 2, "one finding per caller, the ignored one kept as suppressed")
		var reported []model.Vulnerability
		for _, v := range vulns {
			require.Equal(t, filepath.Join(root, "modules", "bucket", "main.tf"), v.FileName)
			require.Equal(t, lineOf(t, module, "var.acl"), v.Line)
			require.NotNil(t, v.ModuleAttribution)
			if v.IsSuppressed {
				requireCalledFrom(t, v, "stack-a/main.tf", "modules/bucket/main.tf")
				require.Equal(t, model.SuppressionJustificationIgnoreComment, v.SuppressionJustification)
				continue
			}
			reported = append(reported, v)
		}
		require.Len(t, reported, 1)
		require.Equal(t, "stack-b/main.tf|module.bucket", reported[0].ModuleCallChain)
		requireCalledFrom(t, reported[0], "stack-b/main.tf", "modules/bucket/main.tf")
		require.Equal(t, 5, reported[0].ModuleAttribution.CallSite.LineStart, "narrowed to the acl argument")
		requireReportedLikeNormalPath(t, root, files, aclRuleIDByCaller, vulns)
	})
}

// A root that calls no module can also hold a targeted block only its source
// shows: the parser drops a block whose count it computes as zero, while
// Terraform converts a variable's default to its declared type first. The root
// is still evaluated, so the instance Terraform creates is scanned, and a block
// Terraform does not create stays without a finding.
func TestInspect_RootResourceDroppedFromDocument(t *testing.T) {
	cases := []struct {
		name, src string
		findings  int
		// gateOpen adds parseAlwaysTargeted, so that no finding means
		// none on the instances Terraform creates.
		gateOpen bool
	}{
		{
			name: "created once the default takes its declared type",
			src: `
variable "n" {
  type    = string
  default = 1
}

resource "aws_s3_bucket" "this" {
  count = var.n == "1" ? 1 : 0
  acl   = "public-read"
}
`,
			findings: 1,
		},
		{
			name: "not created by Terraform either",
			src: `
variable "enable" {
  type    = bool
  default = false
}

resource "aws_s3_bucket" "this" {
  count = var.enable ? 1 : 0
  acl   = "public-read"
}
`,
			findings: 0,
		},
		{
			name: "created twice, only the second instance insecure",
			src: `
variable "n" {
  type    = string
  default = 2
}

resource "aws_s3_bucket" "this" {
  count = var.n == "2" ? 2 : 0
  acl   = count.index == 1 ? "public-read" : "private"
}
`,
			findings: 1,
		},
		{
			// The control of the case above: its first instance alone.
			name: "created once, only a second instance would be insecure",
			src: `
variable "n" {
  type    = string
  default = 1
}

resource "aws_s3_bucket" "this" {
  count = var.n == "1" ? 1 : 0
  acl   = count.index == 1 ? "public-read" : "private"
}
`,
			findings: 0,
			gateOpen: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "main.tf")
			require.NoError(t, os.WriteFile(path, []byte(tc.src), 0o644))
			files := parseTerraform(t, path)
			if tc.gateOpen {
				files = append(files, parseAlwaysTargeted(t, root)...)
			}
			vulns := inspectACL(t, root, files, aclRuleID)
			require.Len(t, vulns, tc.findings)
			if tc.findings == 0 {
				return
			}
			for _, v := range vulns {
				require.Equal(t, path, v.FileName)
				require.Equal(t, lineOf(t, tc.src, "public-read"), v.Line)
				require.Empty(t, v.ModuleCallChain, "a root resource has no caller")
				require.Nil(t, v.ModuleAttribution)
			}
			requireReportedLikeNormalPath(t, root, files, aclRuleID, vulns)
		})
	}
}

// aclRuleID identifies aclRule. aclRuleIDByCaller also puts the call chain in
// the finding identity, as the Terraform rules do, so that two callers of one
// module get a finding each.
var (
	aclRuleID         = map[string]interface{}{"id": "acl-rule"}
	aclRuleIDByCaller = map[string]interface{}{"id": "acl-rule", "platform": "Terraform"}
)

// inspectACL scans files, under the repository root, with aclRule.
func inspectACL(t *testing.T, root string, files model.FileMetadatas, metadata map[string]interface{}) []model.Vulnerability {
	t.Helper()
	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query:       "acl_rule",
			Content:     aclRule,
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    metadata,
			Aggregation: 1,
		}},
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	return vulns
}

// parseDroppingFixture writes files (repository-relative path to content)
// under root, parses them, and checks that the parser drops every targeted
// block they hold.
func parseDroppingFixture(t *testing.T, root string, files map[string]string) model.FileMetadatas {
	t.Helper()
	var parsed model.FileMetadatas
	for rel, src := range files {
		parsed = append(parsed, parseTerraform(t, writeCallerFixture(t, root, rel, src))...)
	}
	return parsed
}

// parseAlwaysTargeted writes, in a directory of its own under root, a
// targeted resource aclRule does not flag, and parses it. Its document
// declares a targeted type, so a scan holding it opens the gate from the
// parsed documents: the evaluation path taken before the source fallback.
func parseAlwaysTargeted(t *testing.T, root string) model.FileMetadatas {
	t.Helper()
	return parseTerraform(t, writeCallerFixture(t, root, "always/main.tf", `
resource "aws_s3_bucket" "always" {
  acl = "private"
}
`))
}

// requireReportedLikeNormalPath checks that the findings a scan of files
// recovered through the source fallback are reported, fingerprint included,
// as the normal evaluation path reports them: the same scan with
// parseAlwaysTargeted.
func requireReportedLikeNormalPath(
	t *testing.T, root string, files model.FileMetadatas, metadata map[string]interface{}, recovered []model.Vulnerability,
) {
	t.Helper()
	normal := inspectACL(t, root, append(slices.Clone(files), parseAlwaysTargeted(t, root)...), metadata)
	want, got := reportedFindings(t, root, normal), reportedFindings(t, root, recovered)
	require.Len(t, got, len(recovered))
	for _, f := range got {
		require.NotEmpty(t, f.Fingerprint)
	}
	require.Equal(t, want, got)
}

// reportedFindings returns the summary entries of vulns, in report order,
// without the fields that name a parsed document, which differ between two
// scans of the same files.
func reportedFindings(t *testing.T, root string, vulns []model.Vulnerability) []model.VulnerableFile {
	t.Helper()
	summary := model.CreateSummary(context.Background(), model.Counters{}, vulns, "test", nil, root, model.SCIInfo{})
	var out []model.VulnerableFile
	for _, q := range summary.Queries {
		for _, f := range q.Files {
			f.FileID = ""
			f.ResourceOccurrences = nil
			out = append(out, f)
		}
	}
	return out
}

// requireCalledFrom checks that v is attributed to the module call in the
// repository-relative file callSite, and reported there, while its module
// code is in moduleFile.
func requireCalledFrom(t *testing.T, v model.Vulnerability, callSite, moduleFile string) {
	t.Helper()
	require.NotNil(t, v.ModuleAttribution)
	require.Equal(t, callSite, filepath.ToSlash(v.ModuleAttribution.CallSite.Filename))
	require.Equal(t, moduleFile, filepath.ToSlash(v.ModuleAttribution.ModuleCodeLocation.Filename))
	require.NotNil(t, v.ReportLocation)
	require.Equal(t, callSite, filepath.ToSlash(v.ReportLocation.Filename), "reported at the caller")
}

// lineOf returns the 1-based line of the only line of src holding text.
func lineOf(t *testing.T, src, text string) int {
	t.Helper()
	line := 0
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, text) {
			require.Zero(t, line, "text is on one line only")
			line = i + 1
		}
	}
	require.NotZero(t, line)
	return line
}

// Exercise the existing rule interface against evaluated root instances. Each
// positive expansion has a private first instance so a finding proves later
// instances were projected, rather than just the declaration scanned once.
func TestInspect_RootResourceInstances(t *testing.T) {
	for _, tc := range []struct {
		name, config, tfvars string
		files                map[string]string
		want                 int
	}{
		{name: "literal", config: `resource "aws_s3_bucket" "b" { acl = "public-read" }`, want: 1},
		{name: "locals and defaults", config: `
variable "acl" { default = "PUBLIC-READ" }
locals { acl = lower(var.acl) }
resource "aws_s3_bucket" "b" { acl = local.acl }
`, want: 1},
		{name: "cross-file inputs", config: `resource "aws_s3_bucket" "b" { acl = local.acl }`,
			files: map[string]string{"inputs.tf": `
variable "acl" { default = "PUBLIC-READ" }
locals { acl = lower(var.acl) }
`}, want: 1},
		{name: "resource reference", config: `
resource "aws_s3_bucket" "source" {
  bucket = "2"
  acl = "private"
}
resource "aws_s3_bucket" "b" {
  count = tonumber(aws_s3_bucket.source.bucket)
  acl = count.index == 1 ? "public-read" : "private"
}
`, want: 1},
		{name: "module output", config: `
module "settings" { source = "./settings" }
resource "aws_s3_bucket" "b" { acl = module.settings.acl }
`, files: map[string]string{"settings/main.tf": `output "acl" { value = "public-read" }`}, want: 1},
		{name: "automatic variable file", config: `
variable "acl" { default = "private" }
resource "aws_s3_bucket" "b" { acl = var.acl }
`, tfvars: `acl = "public-read"`, want: 1},
		{name: "count", config: `resource "aws_s3_bucket" "b" {
  count = 2
  acl = count.index == 1 ? "public-read" : "private"
}`, want: 1},
		{name: "count both instances", config: `resource "aws_s3_bucket" "b" {
  count = 2
  acl = "public-read"
}`, want: 2},
		{name: "for_each", config: `resource "aws_s3_bucket" "b" {
  for_each = { a = "private", z = "public-read" }
  acl = each.key == "z" ? each.value : "private"
}`, want: 1},
		{name: "for_each both instances", config: `resource "aws_s3_bucket" "b" {
  for_each = { a = "public-read", z = "public-read" }
  acl = each.value
}`, want: 2},
		{name: "zero count", config: `resource "aws_s3_bucket" "b" {
  count = 0
  acl = "public-read"
}`},
		{name: "empty for_each", config: `resource "aws_s3_bucket" "b" {
  for_each = {}
  acl = "public-read"
}`},
		{name: "unknown count invariant", config: `
variable "n" {}
resource "aws_s3_bucket" "b" {
  count = var.n
  acl = "public-read"
}`, want: 1},
		{name: "unknown count dependent", config: `
variable "n" {}
resource "aws_s3_bucket" "b" {
  count = var.n
  acl = count.index == 1 ? "public-read" : "private"
}`},
		{name: "unknown for_each dependent", config: `
variable "buckets" {}
resource "aws_s3_bucket" "b" {
  for_each = var.buckets
  acl = each.value
}`},
		{name: "terraform json", config: `{
  "variable": {"acl": {"default": "public-read"}},
  "resource": {"aws_s3_bucket": {"b": {
    "count": 2,
    "acl": "${count.index == 1 ? var.acl : \"private\"}"
  }}}
}`, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			filename := "main.tf"
			if tc.name == "terraform json" {
				filename += ".json"
			}
			path := writeFile(t, root, filename, tc.config)
			if tc.tfvars != "" {
				writeFile(t, root, "terraform.tfvars", tc.tfvars)
			}
			files := parseTerraform(t, path)
			for name, content := range tc.files {
				support := writeFile(t, filepath.Dir(filepath.Join(root, name)), filepath.Base(name), content)
				files = append(files, parseTerraform(t, support)...)
			}
			ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
				queries: []model.QueryMetadata{{Query: "acl", Content: aclRule, Platform: "terraform", Aggregation: 1}},
			})
			vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, vulns, tc.want)
			for _, v := range vulns {
				require.Equal(t, "b", v.ResourceName)
				require.Empty(t, v.ModuleCallChain, "root findings must retain their identity")
				attribute := "acl ="
				if tc.name == "terraform json" {
					attribute = `"acl":`
				}
				line := 1 + strings.Count(tc.config[:strings.LastIndex(tc.config, attribute)], "\n")
				require.Equal(t, line, v.Line, "the finding must point at the written attribute")
			}
			if tc.want == 2 {
				require.Equal(t, model.FindingIdentity(&vulns[0]), model.FindingIdentity(&vulns[1]),
					"instances of one written declaration keep distinct raw results while reporting the same declaration identity")
			}
		})
	}
}

func TestInspect_RootDataInstances(t *testing.T) {
	const rule = `package datadog
DatadogPolicy contains result if {
  some name, i
  input.document[i].data.local_file[name].filename == "public"
  result := {
    "documentId": input.document[i].id,
    "resourceType": "data.local_file",
    "resourceName": name,
    "searchKey": sprintf("data.local_file[%s].filename", [name]),
  }
}`
	for _, tc := range []struct {
		name, expansion, filename string
		want                      int
	}{
		{"count", "count = 2", `count.index == 1 ? "public" : "private"`, 1},
		{"for_each", `for_each = { a = "private", z = "public" }`, "each.value", 1},
		{"zero", "count = 0", `"public"`, 0},
		{"empty", "for_each = {}", `"public"`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := writeFile(t, root, "main.tf", fmt.Sprintf("data \"local_file\" \"f\" {\n%s\nfilename = %s\n}", tc.expansion, tc.filename))
			ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
				queries: []model.QueryMetadata{{Query: "data", Content: rule, Platform: "terraform", Aggregation: 1}},
			})
			vulns, err := ins.Inspect(t.Context(), "test", parseTerraform(t, path), []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, vulns, tc.want)
		})
	}
}

func TestInspect_RootExpandedDataOverrideSource(t *testing.T) {
	for _, tc := range []struct {
		name, expansion, overrideValue, address, resourceType, searchPrefix string
	}{
		{"count unqualified", "count = 2", `count.index == 1 ? "public" : "private"`, "data.local_file.f[1]", "local_file", "local_file"},
		{"for_each unqualified", `for_each = { a = "private", z = "public" }`, `each.key == "z" ? "public" : "private"`, `data.local_file.f["z"]`, "local_file", "local_file"},
		{"count qualified", "count = 2", `count.index == 1 ? "public" : "private"`, "data.local_file.f[1]", "data.local_file", "data.local_file"},
		{"for_each qualified", `for_each = { a = "private", z = "public" }`, `each.key == "z" ? "public" : "private"`, `data.local_file.f["z"]`, "data.local_file", "data.local_file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			main := writeFile(t, root, "main.tf", fmt.Sprintf(`data "local_file" "f" {
  %s
  filename = "private"
}
`, tc.expansion))
			override := writeFile(t, root, "override.tf", fmt.Sprintf(`data "local_file" "f" {
  filename = %s
}
`, tc.overrideValue))
			rule := fmt.Sprintf(`package datadog
DatadogPolicy contains result if {
  some i, name
  input.document[i].data.local_file[name].filename == "public"
  result := {
    "documentId": input.document[i].id,
    "resourceType": %q,
    "resourceName": name,
    "searchKey": sprintf("%s[%%s].filename", [name]),
  }
}`, tc.resourceType, tc.searchPrefix)
			ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
				queries:   []model.QueryMetadata{{Query: "data-override", Content: rule, Platform: "terraform", Aggregation: 1}},
				inventory: &collectingSink{},
			})
			files := append(parseTerraform(t, main), parseTerraform(t, override)...)
			vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, vulns, 1)
			require.Equal(t, "f", vulns[0].ResourceName)
			require.Equal(t, "override.tf", filepath.Base(vulns[0].FileName))
			require.Equal(t, 2, vulns[0].Line)
			require.Len(t, vulns[0].ResourceOccurrences, 1)
			require.Equal(t, tc.address, vulns[0].ResourceOccurrences[0].Terraform.Address)
		})
	}
}

func TestInspect_RootGoogleIAMPolicyDataDuplicateGuard(t *testing.T) {
	const rule = `package datadog
options := {"user:", "allUsers", "allAuthenticatedUsers"}
DatadogPolicy contains result if {
  some i, name
  policy := input.document[i].data.google_iam_policy[name]
  some optio in options
  check_member(policy.binding, optio)
  valid_role(policy.binding)
  result := {"documentId": input.document[i].id, "resourceType": "google_iam_policy", "resourceName": name, "searchKey": sprintf("google_iam_policy[%s].binding.role", [name])}
}
DatadogPolicy contains result if {
  some i in input.document
  some resourceType, resourcesOfType in i.resource
  some name, resource in resourcesOfType
  is_string(resource.policy_data)
  startswith(resource.policy_data, "{")
  policy := json.unmarshal(resource.policy_data)
  some binding in policy.bindings
  some optio in options
  check_member(binding, optio)
  valid_role(binding)
  not reported_at_data_block(i, binding, optio)
  result := {"documentId": i.id, "resourceType": resourceType, "resourceName": name, "searchKey": sprintf("%s[%s].policy_data", [resourceType, name])}
}
reported_at_data_block(doc, binding, optio) if {
  not doc._dd_tfplan_meta
  some policy in doc.data.google_iam_policy
  is_object(policy.binding)
  policy.binding.role == binding.role
  check_member(policy.binding, optio)
}
check_member(resource, prefix) if {
  some member in resource.members
  startswith(member, prefix)
}
valid_role(resource) if {
  is_string(resource.role)
  resource.role != ""
}
`
	root := t.TempDir()
	path := writeFile(t, root, "main.tf", `data "google_iam_policy" "positive" {
  binding {
    role = "roles/apigee.runtimeAgent"
    members = ["user:jane@example.com"]
  }
}
resource "google_project_iam_policy" "positive" {
  project = "your-project-id"
  policy_data = data.google_iam_policy.positive.policy_data
}
`)
	ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
		queries: []model.QueryMetadata{{Query: "iam", Content: rule, Platform: "terraform", Aggregation: 1}},
	})
	vulns, err := ins.Inspect(t.Context(), "test", parseTerraform(t, path), []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 1, "the applied policy must be suppressed when the sibling data policy has the same binding")
	require.Equal(t, "google_iam_policy", vulns[0].ResourceType)
}

func TestInspect_AmbiguousRootStillProjectsCalledModule(t *testing.T) {
	root := t.TempDir()
	main := writeFile(t, root, "main.tf", `resource "aws_s3_bucket" "duplicate" { acl = "private" }
module "child" { source = "./child" }
`)
	duplicate := writeFile(t, root, "duplicate.tf", `resource "aws_s3_bucket" "duplicate" { acl = "private" }`)
	child := writeFile(t, filepath.Join(root, "child"), "main.tf", `resource "aws_s3_bucket" "from_child" { acl = "public-read" }`)
	files := append(parseTerraform(t, main), parseTerraform(t, duplicate)...)
	files = append(files, parseTerraform(t, child)...)
	ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
		queries: []model.QueryMetadata{{Query: "acl", Content: aclRule, Platform: "terraform", Aggregation: 1}},
	})
	vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 1, "ambiguous root declarations must keep their legacy input while valid child instances remain projected")
	require.Equal(t, "from_child", vulns[0].ResourceName)
	require.Contains(t, vulns[0].ModuleCallChain, "module.child")
}

func TestInspect_CrossFileDuplicateStillProjectsUniqueRootResources(t *testing.T) {
	root := t.TempDir()
	a := writeFile(t, root, "a.tf", `
variable "acl" { default = "public-read" }
resource "aws_s3_bucket" "dup" { acl = "private" }
resource "aws_s3_bucket" "unique_a" { acl = var.acl }
`)
	b := writeFile(t, root, "b.tf", `
locals {
  dup_acl = aws_s3_bucket.dup.acl
}
resource "aws_s3_bucket" "dup" { acl = "public-read" }
resource "aws_s3_bucket" "depends_on_dup" {
  count = local.dup_acl == "private" ? 0 : 1
  acl   = "public-read"
}
`)
	files := append(parseTerraform(t, a), parseTerraform(t, b)...)
	ins := newTestInspector(t, inspectorOpts{
		repoPath: root,
		vb:       DefaultVulnerabilityBuilder,
		queries:  []model.QueryMetadata{{Query: "acl", Content: aclRule, Platform: "terraform", Aggregation: 1}},
	})
	vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	names := make([]string, 0, len(vulns))
	for _, v := range vulns {
		names = append(names, v.ResourceName)
	}
	require.Contains(t, names, "unique_a", "independent unique root resource must still project")
	require.Contains(t, names, "depends_on_dup", "resource depending on duplicate address must keep legacy fallback")
}

func TestInspect_RetainedModuleCallReceivesResolvedRootVars(t *testing.T) {
	const modRule = `package datadog
DatadogPolicy contains result if {
	some i, name
	m := input.document[i].module[name]
	m.public == true
	result := {
		"documentId": input.document[i].id,
		"resourceType": "module",
		"resourceName": name,
		"searchKey": sprintf("module[%s].public", [name]),
	}
}`
	root := t.TempDir()
	main := writeFile(t, root, "main.tf", `
variable "public" { default = false }
module "s3" {
  source = "terraform-aws-modules/s3-bucket/aws"
  public = var.public
}
`)
	writeFile(t, root, "terraform.tfvars", `public = true`)
	ins := newTestInspector(t, inspectorOpts{
		repoPath: root,
		vb:       DefaultVulnerabilityBuilder,
		queries:  []model.QueryMetadata{{Query: "mod_rule", Content: modRule, Platform: "terraform", Aggregation: 1}},
	})
	vulns, err := ins.Inspect(t.Context(), "test", parseTerraform(t, main), []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 1, "retained uninstantiated module call must receive resolved var.* arguments")
	require.Equal(t, "s3", vulns[0].ResourceName)
}

func TestInspect_RootCountFindingLinksOnlyAffectedInstance(t *testing.T) {
	const structuredAlias = `package datadog
DatadogPolicy contains result if {
  some i, name
  input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
  result := {"_dd_id": input.document[i].id, "path": ["resource", "aws_s3_bucket", name, "acl"], "resourceType": "aws_s3_bucket", "resourceName": "reported alias"}
}`
	const structuredWithoutDisplayFields = `package datadog
DatadogPolicy contains result if {
  some i, name
  input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
  result := {"_dd_id": input.document[i].id, "path": ["resource", "aws_s3_bucket", name, "acl"]}
}`
	for _, tc := range []struct {
		name, rule, config, override, wantName, wantFile string
		wantLine                                         int
	}{
		{name: "legacy bracket", rule: aclRule, wantName: "b"},
		{name: "legacy dotted", rule: strings.ReplaceAll(aclRule, "aws_s3_bucket[%s].acl", "aws_s3_bucket.%s.acl"), wantName: "b"},
		{name: "legacy alias", rule: `package datadog
DatadogPolicy contains result if {
  some i, name
  input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
  result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": "reported alias", "searchKey": sprintf("aws_s3_bucket.%s.acl", [name])}
}`, wantName: "reported alias"},
		{name: "structured alias", rule: structuredAlias, wantName: "reported alias"},
		{name: "structured without display fields", rule: structuredWithoutDisplayFields},
		{
			name: "override contribution",
			rule: aclRule,
			config: `resource "aws_s3_bucket" "b" {
  count = 2
  acl = "private"
}`,
			override: `resource "aws_s3_bucket" "b" {
  acl = count.index == 1 ? "public-read" : "private"
}`,
			wantName: "b", wantFile: "override.tf", wantLine: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			config := tc.config
			if config == "" {
				config = `resource "aws_s3_bucket" "b" {
  count = 2
  acl = count.index == 1 ? "public-read" : "private"
}
`
			}
			path := writeFile(t, root, "main.tf", config)
			overridePath := ""
			if tc.override != "" {
				overridePath = writeFile(t, root, "override.tf", tc.override)
			}
			ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
				queries:   []model.QueryMetadata{{Query: "acl", Content: tc.rule, Platform: "terraform", Aggregation: 1}},
				inventory: &collectingSink{},
			})
			files := parseTerraform(t, path)
			if overridePath != "" {
				files = append(files, parseTerraform(t, overridePath)...)
			}
			vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, vulns, 1)
			require.Equal(t, tc.wantName, vulns[0].ResourceName)
			if tc.wantFile != "" {
				require.Equal(t, tc.wantFile, filepath.Base(vulns[0].FileName))
				require.Equal(t, tc.wantLine, vulns[0].Line)
			}
			require.Len(t, vulns[0].ResourceOccurrences, 1)
			require.Equal(t, "aws_s3_bucket.b[1]", vulns[0].ResourceOccurrences[0].Terraform.Address)
		})
	}
}

func TestInspect_RootInstancesRetainSameFileContextOnce(t *testing.T) {
	root := t.TempDir()
	path := writeFile(t, root, "main.tf", `resource "aws_s3_bucket" "sibling" {
  bucket = "sibling"
  acl = "private"
}
resource "aws_s3_bucket" "b" {
  count = 2
  bucket = "counted"
  acl = count.index == 1 ? "public-read" : "private"
}
`)
	for _, tc := range []struct {
		name, rule string
		want       int
	}{
		{
			name: "later instance joins its singleton sibling",
			rule: `package datadog
DatadogPolicy contains result if {
  some i, name
  input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
  input.document[i].resource.aws_s3_bucket.sibling.bucket == "sibling"
  result := {"documentId": input.document[i].id, "resourceType": "aws_s3_bucket", "resourceName": name, "searchKey": sprintf("aws_s3_bucket[%s].acl", [name])}
}`,
			want: 1,
		},
		{
			name: "aggregate sees singleton once",
			rule: `package datadog
DatadogPolicy contains result if {
  documents := [doc.id | some doc in input.document; doc.resource.aws_s3_bucket.sibling.bucket == "sibling"]
  count(documents) == 1
  some doc in input.document
  doc.resource.aws_s3_bucket.sibling.bucket == "sibling"
  result := {"documentId": doc.id, "resourceType": "aws_s3_bucket", "resourceName": "sibling", "searchKey": "aws_s3_bucket.sibling.bucket"}
}`,
			want: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := parseTerraform(t, path)
			writtenID := files[0].ID
			ins := newTestInspector(t, inspectorOpts{repoPath: root, vb: DefaultVulnerabilityBuilder,
				queries: []model.QueryMetadata{{Query: "root-context", Content: tc.rule, Platform: "terraform", Aggregation: 1}},
			})
			vulns, err := ins.Inspect(t.Context(), "test", files, []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			require.Len(t, vulns, tc.want)
			if tc.name == "later instance joins its singleton sibling" {
				require.Equal(t, "b", vulns[0].ResourceName)
				require.Equal(t, 8, vulns[0].Line)
				require.Equal(t, writtenID, vulns[0].FileID, "root findings retain the original document identity")
				require.Empty(t, vulns[0].ModuleCallChain)
			}
		})
	}
}

func TestInspect_RootProviderDefaultTagsResolvedFromVariables(t *testing.T) {
	root := t.TempDir()
	providersPath := writeCallerFixture(t, root, "providers.tf", `
provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      Team = var.team_name
    }
  }
}
`)
	mainPath := writeCallerFixture(t, root, "main.tf", `
variable "team_name" {
  default = "security"
}
resource "aws_s3_bucket" "this" {
  bucket = "app-logs"
}
`)

	rule := `package datadog

DatadogPolicy contains result if {
	some doc in input.document
	doc.provider.aws.default_tags.tags.Team == "security"
	some doc2 in input.document
	some name, _ in doc2.resource.aws_s3_bucket
	result := {
		"documentId": doc2.id,
		"resourceType": "aws_s3_bucket",
		"resourceName": name,
		"searchKey": sprintf("aws_s3_bucket[%s]", [name]),
	}
}
`
	var files model.FileMetadatas
	files = append(files, parseTerraform(t, providersPath)...)
	files = append(files, parseTerraform(t, mainPath)...)

	ins := newTestInspector(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query:       "provider_tag_rule",
			Content:     rule,
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    map[string]interface{}{"id": "provider-tag-rule"},
			Aggregation: 1,
		}},
		repoPath:      root,
		vb:            DefaultVulnerabilityBuilder,
		flagEvaluator: featureflags.NewLocalEvaluator(),
	})

	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	require.Len(t, vulns, 1, "provider default_tags referencing var.team_name must resolve through tfeval")
}

func TestScopedContractEndToEnd(t *testing.T) {
	const versioningScopedRule = `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some bucket in input.resources.aws_s3_bucket
	refs := dd.referrers(bucket, "aws_s3_bucket_versioning", "bucket")
	not refs.open
	count(refs.possible) == 0
	not has_enabled_versioning(refs.confirmed)

	result := dd_output.format(bucket, [], null)
}

has_enabled_versioning(ids) if {
	some id in ids
	ver := input.resources.aws_s3_bucket_versioning[id]
	some cfg in dd.blocks(ver, ["versioning_configuration"])
	cfg.status == "Enabled"
}
`

	const partialPolicyScopedRule = `package datadog

import data.datadog.output as dd_output

results contains result if {
	some role in input.resources.aws_iam_role
	some stmt in role.computed.assume_role_policy_doc.Statement
	stmt.Effect == "Allow"
	"sts:AssumeRole" in stmt.Action

	result := dd_output.format(role, ["assume_role_policy"], null)
}
`

	t.Run("cross-resource join, cross-root isolation, coexistence, and inline suppression", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "mod"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "env", "prod"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "env", "dev"), 0o755))

		modPath := filepath.Join(root, "mod", "main.tf")
		require.NoError(t, os.WriteFile(modPath, []byte(`
resource "aws_s3_bucket" "child_bucket" {
  bucket = "child-bucket"
}
output "id" {
  value = aws_s3_bucket.child_bucket.id
}
`), 0o600))

		// prod: child bucket IS versioned via module output; local_bad is NOT versioned;
		// ignored_bad has an inline suppression; role has partial jsonencode policy.
		prodPath := filepath.Join(root, "env", "prod", "main.tf")
		require.NoError(t, os.WriteFile(prodPath, []byte(`
variable "unknown_arn" {}

module "m" {
  source = "../../mod"
}

resource "aws_s3_bucket_versioning" "child_ver" {
  bucket = module.m.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "local_bad" {
  bucket = "prod-unversioned"
  acl    = "public-read"
}

# dd-iac-scan ignore-block
resource "aws_s3_bucket" "ignored_bad" {
  bucket = "prod-ignored"
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.unknown_arn }
    }]
  })
}
`), 0o600))

		// dev: has its own aws_s3_bucket named "same_name" AND a sibling broken file
		// making scope_complete=false, so dev's absence check must fail closed.
		devPath := filepath.Join(root, "env", "dev", "main.tf")
		require.NoError(t, os.WriteFile(devPath, []byte(`
resource "aws_s3_bucket" "dev_bucket" {
  bucket = "dev-bucket"
}
`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "env", "dev", "broken.tf"), []byte(`resource "aws_s3_bucket" "x" {`), 0o600))

		var files model.FileMetadatas
		files = append(files, parseTerraform(t, modPath)...)
		files = append(files, parseTerraform(t, prodPath)...)
		files = append(files, parseTerraform(t, devPath)...)

		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{
				{
					Query:       "scoped_s3_versioning",
					Content:     versioningScopedRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "scoped-s3-versioning"},
					Aggregation: 1,
				},
				{
					Query:       "scoped_partial_policy",
					Content:     partialPolicyScopedRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "scoped-partial-policy"},
					Aggregation: 1,
				},
				{
					Query:       "legacy_acl_rule",
					Content:     aclRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "legacy-acl"},
					Aggregation: 1,
				},
			},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())

		byQuery := make(map[string][]model.Vulnerability)
		for _, v := range vulns {
			byQuery[v.QueryID] = append(byQuery[v.QueryID], v)
		}

		// Scoped versioning rule: prod's local_bad fires unsuppressed; ignored_bad is marked
		// IsSuppressed via `# dd-iac-scan ignore-block`; child_bucket is versioned via module ref;
		// dev_bucket fails closed on scope_complete=false.
		require.Len(t, byQuery["scoped-s3-versioning"], 2)
		byRes := make(map[string]model.Vulnerability, 2)
		for _, v := range byQuery["scoped-s3-versioning"] {
			byRes[v.ResourceName] = v
		}
		v := byRes["local_bad"]
		require.Equal(t, "aws_s3_bucket", v.ResourceType)
		require.Equal(t, prodPath, v.FileName)
		require.Greater(t, v.Line, 1)
		require.False(t, v.IsSuppressed)

		sup := byRes["ignored_bad"]
		require.True(t, sup.IsSuppressed)
		require.Equal(t, model.SuppressionJustificationIgnoreComment, sup.SuppressionJustification)

		// Partial jsonencode rule fires on app role with assume_role_policy path.
		require.Len(t, byQuery["scoped-partial-policy"], 1)
		require.Equal(t, "aws_iam_role", byQuery["scoped-partial-policy"][0].ResourceType)
		require.Equal(t, "app", byQuery["scoped-partial-policy"][0].ResourceName)

		// Legacy input.document rule still executes cleanly alongside scoped rules!
		require.Len(t, byQuery["legacy-acl"], 1)
		require.Equal(t, "local_bad", byQuery["legacy-acl"][0].ResourceName)
	})

	t.Run("identical scoped rule evaluates Terraform Plan JSON", func(t *testing.T) {
		root := t.TempDir()
		planPath := filepath.Join(root, "plan.json")
		planJSON := `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.good",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "good",
          "values": { "bucket": "good-bucket" }
        },
        {
          "address": "aws_s3_bucket_versioning.good_ver",
          "mode": "managed",
          "type": "aws_s3_bucket_versioning",
          "name": "good_ver",
          "values": {
            "bucket": "good-bucket",
            "versioning_configuration": [{ "status": "Enabled" }]
          }
        },
        {
          "address": "aws_s3_bucket.bad",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "bad",
          "values": { "bucket": "bad-bucket" }
        },
        {
          "address": "aws_s3_bucket.deleted",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "deleted",
          "values": { "bucket": "deleted-bucket" }
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_s3_bucket.deleted",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "deleted",
      "change": { "actions": ["delete"] }
    }
  ],
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket_versioning.good_ver",
          "mode": "managed",
          "type": "aws_s3_bucket_versioning",
          "name": "good_ver",
          "expressions": {
            "bucket": { "references": ["aws_s3_bucket.good.id", "aws_s3_bucket.good"] }
          }
        }
      ]
    }
  }
}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		planFile := &model.FileMetadata{
			ID:           uuid.NewString(),
			ScanID:       "test",
			Document:     model.Document{},
			OriginalData: planJSON,
			Kind:         model.KindTerraformPlan,
			FilePath:     planPath,
			LinesOriginalData: func() *[]string {
				lines := strings.Split(planJSON, "\n")
				return &lines
			}(),
		}

		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{
				Query:       "scoped_s3_versioning",
				Content:     versioningScopedRule,
				InputData:   "{}",
				Platform:    "terraform",
				Metadata:    map[string]interface{}{"id": "scoped-s3-versioning"},
				Aggregation: 1,
			}},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())
		require.Len(t, vulns, 1, "only unversioned active bucket 'bad' must fire (good is versioned, deleted is skipped)")
		require.Equal(t, "aws_s3_bucket", vulns[0].ResourceType)
		require.Equal(t, "bad", vulns[0].ResourceName)
	})

	t.Run("data-source-only rule with import input.resources, deposed plan delete, partial list unknown, and multi-module plan identity", func(t *testing.T) {
		const dataImportRule = `package datadog
import data.datadog.output as dd_output
import input.resources as res

results contains result if {
	some ami in res["data.aws_ami"]
	ami.attrs.most_recent == true
	result := dd_output.format(ami, ["most_recent"], null)
}
`
		const sgRule = `package datadog
import data.datadog.output as dd_output

results contains result if {
	some sg in input.resources.aws_security_group
	some ing in sg.attrs.ingress
	"0.0.0.0/0" in ing.cidr_blocks
	result := dd_output.format(sg, ["ingress"], null)
}
`
		root := t.TempDir()
		planPath := filepath.Join(root, "plan.json")
		planJSON := `{
  "format_version": "1.2",
  "complete": true,
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "data.aws_ami.ubuntu",
          "mode": "data",
          "type": "aws_ami",
          "name": "ubuntu",
          "values": { "most_recent": true }
        },
        {
          "address": "aws_security_group.web",
          "mode": "managed",
          "type": "aws_security_group",
          "name": "web",
          "values": {
            "ingress": [{ "cidr_blocks": ["0.0.0.0/0"], "description": null }]
          }
        }
      ],
      "child_modules": [
        {
          "address": "module.a",
          "resources": [
            {
              "address": "module.a.aws_security_group.this",
              "mode": "managed",
              "type": "aws_security_group",
              "name": "this",
              "values": { "ingress": [{ "cidr_blocks": ["0.0.0.0/0"] }] }
            }
          ]
        },
        {
          "address": "module.b",
          "resources": [
            {
              "address": "module.b.aws_security_group.this",
              "mode": "managed",
              "type": "aws_security_group",
              "name": "this",
              "values": { "ingress": [{ "cidr_blocks": ["0.0.0.0/0"] }] }
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_security_group.web",
      "mode": "managed",
      "type": "aws_security_group",
      "name": "web",
      "deposed": "deadbeef",
      "change": { "actions": ["delete"] }
    },
    {
      "address": "aws_security_group.web",
      "mode": "managed",
      "type": "aws_security_group",
      "name": "web",
      "change": {
        "actions": ["create"],
        "after_unknown": { "ingress": [{ "description": true }] }
      }
    }
  ]
}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		planFile := &model.FileMetadata{
			ID:           uuid.NewString(),
			ScanID:       "test",
			Document:     model.Document{},
			OriginalData: planJSON,
			Kind:         model.KindTerraformPlan,
			FilePath:     planPath,
			LinesOriginalData: func() *[]string {
				lines := strings.Split(planJSON, "\n")
				return &lines
			}(),
		}

		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{
				{
					Query:       "data_import_rule",
					Content:     dataImportRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "data-import-rule"},
					Aggregation: 1,
				},
				{
					Query:       "sg_rule",
					Content:     sgRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "sg-rule", "defaultRuleId": "default-sg-rule"},
					Aggregation: 1,
				},
			},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())

		var dataFindings, sgFindings []model.Vulnerability
		for _, v := range vulns {
			switch v.QueryID {
			case "data-import-rule":
				dataFindings = append(dataFindings, v)
			case "sg-rule":
				sgFindings = append(sgFindings, v)
			}
		}
		require.Len(t, dataFindings, 1, "data-source-only scoped rule with import input.resources must fire")
		require.Len(t, sgFindings, 3, "active web SG (despite deposed delete + partial list unknown) and both module.a & module.b SGs must fire distinctly")
		require.Equal(t, "default-sg-rule", sgFindings[0].DefaultRuleID, "defaultRuleId metadata must be preserved on scoped findings")
		for _, f := range sgFindings {
			require.Greater(t, f.VulnerabilityLocation.Start.Line, 0, "plan findings must always carry a valid non-zero SARIF region")
		}
	})

	t.Run("plan cross-module refs, dotted instance keys, and deferred data source known fields", func(t *testing.T) {
		const deferredDataRule = `package datadog
import data.datadog.output as dd_output

results contains result if {
	some ami in input.resources["data.aws_ami"]
	ami.attrs.most_recent == true
	result := dd_output.format(ami, ["most_recent"], null)
}
`
		root := t.TempDir()
		planPath := filepath.Join(root, "plan.json")
		planJSON := `{
  "format_version": "1.2",
  "complete": true,
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.logs[\"prod.eu\"]",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "logs",
          "index": "prod.eu",
          "values": { "bucket": null }
        },
        {
          "address": "aws_s3_bucket.unversioned",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "unversioned",
          "values": { "bucket": "unv", "versioning": [] }
        }
      ],
      "child_modules": [
        {
          "address": "module.ver",
          "resources": [
            {
              "address": "module.ver.aws_s3_bucket_versioning.this",
              "mode": "managed",
              "type": "aws_s3_bucket_versioning",
              "name": "this",
              "values": {
                "bucket": null,
                "versioning_configuration": [{ "status": "Enabled" }]
              }
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_s3_bucket.unversioned",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "unversioned",
      "change": {
        "actions": ["create"],
        "after_unknown": { "versioning": true }
      }
    },
    {
      "address": "module.data_only.data.aws_ami.late",
      "module_address": "module.data_only",
      "mode": "data",
      "type": "aws_ami",
      "name": "late",
      "change": {
        "actions": ["read"],
        "after": { "most_recent": true, "id": null },
        "after_unknown": { "id": true }
      }
    }
  ],
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.unversioned",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "unversioned",
          "expressions": {
            "bucket": { "constant_value": "unv" }
          }
        }
      ],
      "module_calls": {
        "ver": {
          "expressions": {
            "bucket_id": { "references": ["aws_s3_bucket.logs[\"prod.eu\"].id"] }
          },
          "module": {
            "resources": [
              {
                "address": "aws_s3_bucket_versioning.this",
                "mode": "managed",
                "type": "aws_s3_bucket_versioning",
                "name": "this",
                "expressions": {
                  "bucket": { "references": ["var.bucket_id"] }
                }
              }
            ]
          }
        }
      }
    }
  }
}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		planFile := &model.FileMetadata{
			ID:           uuid.NewString(),
			ScanID:       "test",
			Document:     model.Document{},
			OriginalData: planJSON,
			Kind:         model.KindTerraformPlan,
			FilePath:     planPath,
			LinesOriginalData: func() *[]string {
				lines := strings.Split(planJSON, "\n")
				return &lines
			}(),
		}

		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{
				{
					Query:       "scoped_s3_versioning",
					Content:     versioningScopedRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "scoped-s3-versioning", "platform": "terraform"},
					Aggregation: 1,
				},
				{
					Query:       "deferred_data_rule",
					Content:     deferredDataRule,
					InputData:   "{}",
					Platform:    "terraform",
					Metadata:    map[string]interface{}{"id": "deferred-data-rule", "platform": "terraform"},
					Aggregation: 1,
				},
			},
			repoPath:      root,
			vb:            DefaultVulnerabilityBuilder,
			flagEvaluator: featureflags.NewLocalEvaluator(),
		})

		vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())

		var verFindings, dataFindings []model.Vulnerability
		for _, v := range vulns {
			switch v.QueryID {
			case "scoped-s3-versioning":
				verFindings = append(verFindings, v)
			case "deferred-data-rule":
				dataFindings = append(dataFindings, v)
			}
		}
		require.Len(t, verFindings, 1, "cross-module var.bucket_id -> aws_s3_bucket.logs[\"prod.eu\"] must protect logs and flag only unversioned")
		require.Equal(t, "unversioned", verFindings[0].ResourceName)
		require.Equal(t, "Terraform", verFindings[0].Platform, "platform casing must normalize to canonical Terraform")
		require.Len(t, dataFindings, 1, "deferred data source must preserve known after fields")
	})
}
