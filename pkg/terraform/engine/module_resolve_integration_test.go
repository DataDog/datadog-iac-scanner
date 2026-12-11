/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/google/uuid"
	tfjson "github.com/hashicorp/terraform-json"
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
	dd.linking_state(bucket, "aws_s3_bucket_versioning", ["bucket"]) != "unknown"
	not has_enabled_versioning(dd.linking(bucket, "aws_s3_bucket_versioning", ["bucket"]))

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

	// Terraform plans a resource or module disabled by `for_each = toset([])`
	// as empty planned_values and drops the constant for_each from
	// configuration: configuration never stands for an instance that is not
	// planned.
	t.Run("plan with empty planned values and a disabled resource or module", func(t *testing.T) {
		const anyResourceRule = `package datadog
import data.datadog.output as dd_output
results contains result if {
	some t in ["aws_s3_bucket", "terraform_data"]
	some r in input.resources[t]
	result := dd_output.format(r, [], null)
}
`
		for name, configuration := range map[string]string{
			"module": `{"root_module": {"module_calls": {"disabled": {
    "source": "./m",
    "expressions": {"name": {"constant_value": "x"}},
    "module": {
      "resources": [{"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
        "provider_config_key": "aws", "expressions": {"bucket": {"references": ["var.name"]}}, "schema_version": 0}],
      "variables": {"name": {}}
    }
  }}}}`,
			"root resource": `{"root_module": {"resources": [{"address": "terraform_data.x", "mode": "managed",
    "type": "terraform_data", "name": "x", "provider_config_key": "terraform",
    "expressions": {"input": {"constant_value": "insecure-value"}}, "schema_version": 0}]}}`,
		} {
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				planPath := filepath.Join(root, "plan.json")
				planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.15.2",
  "planned_values": {"root_module": {}},
  "configuration": ` + configuration + `
}`
				require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
				planFile := &model.FileMetadata{
					ID: uuid.NewString(), ScanID: "test", OriginalData: planJSON, Kind: model.KindTerraformPlan,
					FilePath: planPath, LinesOriginalData: scanUtils.SplitLines(planJSON),
				}
				ins := newTestInspector(t, inspectorOpts{
					queries: []model.QueryMetadata{{Query: "any", Content: anyResourceRule, InputData: "{}",
						Platform: "terraform", Metadata: map[string]interface{}{"id": "any-resource"}, Aggregation: 1}},
					repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
				})
				vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
				require.NoError(t, err)
				require.Empty(t, ins.GetFailedQueries())
				require.Empty(t, vulns, "a disabled resource does not exist")
			})
		}
	})

	// A plan holds no value for an attribute unknown until apply, so a finding
	// on one is reported on the attribute's after_unknown entry of its own
	// resource: not on the first line, nor on another resource's key of the
	// same name. Resources of the root and of a child module are covered.
	t.Run("plan finding on an attribute unknown until apply is on its resource", func(t *testing.T) {
		const rule = `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some r in input.resources.aws_sqs_queue
	dd.has_unknown(r, "attrs", ["arn"])
	result := dd_output.format(r, ["arn"], null)
}
results contains result if {
	some r in input.resources.aws_sqs_queue
	result := dd_output.format(r, [], null)
}
`
		root := t.TempDir()
		planPath := filepath.Join(root, "plan.json")
		planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.15.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {"address": "data.aws_sns_topic.t", "mode": "data", "type": "aws_sns_topic", "name": "t", "values": {"name": "t", "arn": null}},
        {"address": "aws_sqs_queue.root", "mode": "managed", "type": "aws_sqs_queue", "name": "root", "values": {"name": "root"}}
      ],
      "child_modules": [
        {
          "address": "module.child",
          "resources": [
            {
              "address": "module.child.aws_sqs_queue.q",
              "mode": "managed",
              "type": "aws_sqs_queue",
              "name": "q",
              "values": {"name": "q"}
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [
    {"address": "data.aws_sns_topic.t", "mode": "data", "type": "aws_sns_topic", "name": "t",
      "action_reason": "read_because_dependency_pending",
      "change": {"actions": ["read"], "after": {"name": "t", "arn": null}, "after_unknown": {"arn": true}}},
    {"address": "aws_sqs_queue.root", "mode": "managed", "type": "aws_sqs_queue", "name": "root",
      "change": {"actions": ["create"], "after": {"name": "root"}, "after_unknown": {"arn": true}}},
    {"address": "module.child.aws_sqs_queue.q", "module_address": "module.child",
      "mode": "managed", "type": "aws_sqs_queue", "name": "q",
      "change": {"actions": ["create"], "after": {"name": "q"}, "after_unknown": {"arn": true}}}
  ]
}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		parser := &jsonParser.Parser{}
		docs, ok := parser.ParseUnannotated([]byte(planJSON), planPath)
		require.True(t, ok)
		lineDocs, ok := parser.ParseLineInfo([]byte(planJSON), planPath)
		require.True(t, ok)
		planFile := &model.FileMetadata{
			ID: uuid.NewString(), ScanID: "test", Document: docs[0], LineInfoDocument: lineDocs[0],
			OriginalData: planJSON, Kind: model.KindTerraformPlan, FilePath: planPath,
			LinesOriginalData: scanUtils.SplitLines(planJSON),
		}
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "rule", Content: rule, InputData: "{}",
				Platform: "terraform", Metadata: map[string]interface{}{"id": "unknown-arn"}, Aggregation: 1}},
			repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())
		require.Len(t, vulns, 4)
		linesByQueue := map[string]map[int]bool{}
		for _, v := range vulns {
			if linesByQueue[v.ResourceName] == nil {
				linesByQueue[v.ResourceName] = map[int]bool{}
			}
			linesByQueue[v.ResourceName][v.Line] = true
		}
		require.Len(t, linesByQueue, 2)
		for queue, lines := range linesByQueue {
			name := queue[strings.LastIndex(queue, ".")+1:]
			var onUnknown int
			for l := range lines {
				require.NotEqual(t, 1, l)
				text := (*planFile.LinesOriginalData)[l-1]
				if strings.Contains(text, `"after_unknown": {"arn": true}`) {
					require.Contains(t, text, `"name": "`+name+`"`, "the finding on %s is on its own entry", queue)
					onUnknown++
				}
			}
			require.Equal(t, 1, onUnknown, "the arn finding on %s is on its after_unknown entry", queue)
		}
	})

	// A module that only passes inputs to outputs has no planned resources, so
	// Terraform leaves it out of planned_values. References through its outputs
	// must still resolve, or the referring attribute stays open for every
	// resource of the type.
	t.Run("plan references through a module without planned resources", func(t *testing.T) {
		root := t.TempDir()
		planPath := filepath.Join(root, "plan.json")
		planJSON := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.versioned", "mode": "managed", "type": "aws_s3_bucket", "name": "versioned", "values": {"bucket": "a"}},
    {"address": "aws_s3_bucket.unversioned", "mode": "managed", "type": "aws_s3_bucket", "name": "unversioned", "values": {"bucket": "b"}},
    {"address": "aws_s3_bucket_versioning.v", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "v",
     "values": {"versioning_configuration": [{"status": "Enabled"}]}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket_versioning.v", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "v",
     "change": {"actions": ["create"], "after_unknown": {"bucket": true}}}
  ],
  "configuration": {"root_module": {
    "resources": [
      {"address": "aws_s3_bucket_versioning.v", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "v",
       "expressions": {"bucket": {"references": ["module.pass.id", "module.pass"]}}}
    ],
    "module_calls": {"pass": {
      "source": "./pass",
      "expressions": {"bucket_id": {"references": ["aws_s3_bucket.versioned.id", "aws_s3_bucket.versioned"]}},
      "module": {
        "variables": {"bucket_id": {}},
        "outputs": {"id": {"expression": {"references": ["var.bucket_id"]}}}
      }
    }}
  }}
}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		planFile := &model.FileMetadata{
			ID: uuid.NewString(), ScanID: "test", OriginalData: planJSON, Kind: model.KindTerraformPlan, FilePath: planPath,
			LinesOriginalData: scanUtils.SplitLines(planJSON),
		}
		ins := newTestInspector(t, inspectorOpts{
			queries: []model.QueryMetadata{{Query: "versioning", Content: versioningScopedRule, InputData: "{}",
				Platform: "terraform", Metadata: map[string]interface{}{"id": "scoped-s3-versioning"}, Aggregation: 1}},
			repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
		})
		vulns, err := ins.Inspect(context.Background(), "test", model.FileMetadatas{planFile}, []string{"terraform"})
		require.NoError(t, err)
		require.Empty(t, ins.GetFailedQueries())
		var names []string
		for _, v := range vulns {
			names = append(names, v.ResourceName)
		}
		require.Equal(t, []string{"unversioned"}, names,
			"the bucket versioned through the module is resolved, and the other bucket is still reported")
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

	// A plan scanned with the HCL root it was made from takes the edges the
	// HCL evaluation confirms, so a rule that needs a confirmed link fires on
	// the plan, at the plan's line, as it fires on the HCL.
	t.Run("a plan built on its HCL root fires on the links the HCL confirms, in the plan file", func(t *testing.T) {
		const rule = `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some bucket in input.resources.aws_s3_bucket
	some id in dd.linking(bucket, "aws_s3_bucket_public_access_block", ["bucket"])
	input.resources.aws_s3_bucket_public_access_block[id].attrs.block_public_acls == false
	result := dd_output.format(bucket, ["bucket"], null)
}
`
		findings := func(t *testing.T, root string) []string {
			ins := newTestInspector(t, inspectorOpts{
				queries: []model.QueryMetadata{{
					Query: "public_acls_allowed", Content: rule, InputData: "{}", Platform: "terraform",
					Metadata: map[string]interface{}{"id": "public-acls-allowed"}, Aggregation: 1,
				}},
				repoPath: root, vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
			})
			vulns, err := ins.Inspect(context.Background(), "test", planOnHCLFiles(t, root, planOnHCLPlan), []string{"terraform"})
			require.NoError(t, err)
			require.Empty(t, ins.GetFailedQueries())
			var out []string
			for _, v := range vulns {
				rel, err := filepath.Rel(root, v.FileName)
				require.NoError(t, err)
				out = append(out, fmt.Sprintf("%s:%d %s", filepath.ToSlash(rel), v.Line, v.ResourceName))
			}
			slices.Sort(out)
			return out
		}

		// Scanned alone the plan's own link is certain too: the finding is the plan's.
		require.Equal(t, []string{"plans/app.tfplan.json:28 main"}, findings(t, t.TempDir()))

		root := t.TempDir()
		writePlanOnHCLFixture(t, root, "app")
		// The plan's finding is where the plan's own locator puts it, here the
		// bucket's configuration expression, as the plan file has no line-info
		// document.
		require.Equal(t, []string{
			"app/main.tf:12 main",
			"app/main.tf:45 archive",
			"plans/app.tfplan.json:28 main",
		}, findings(t, root))
	})
}

// TestScopedContractEdgeInvariants locks down key cross-producer invariants of
// the scoped rule contract across standalone JSON, Terraform Plan JSON, and HCL:
//  1. Standalone CDKTF/Terraform JSON files still produce scoped units when
//     FileMetadata.Document has been released (ReleaseDocumentsAfterPayload),
//     and report an incomplete scope when they call an unresolved module.
//  2. Plan JSON distinguishes configured nonconstant `{}` expressions (keeping
//     after_unknown) from explicit `"constant_value": null` (pruned) and
//     `UnknownConstantValue` references (never leaked into attrs, marked unknown).
//  3. HCL resource-less child modules emit variable/output declarations, which
//     are reported on their declaring file rather than through a module call.
//  4. Conditional `module` calls (unknown count/for_each) in both HCL and Plan
//     JSON emit inferred_referenced_by (not confirmed referenced_by) and mark
//     incomplete.types["terraform.module"].
func TestScopedContractEdgeInvariants(t *testing.T) {
	// A string template with an unknown part is unknown, never absent, in every
	// format. Its literal prefix stays matchable where the source carries the
	// template; a Plan only records that the value is unknown.
	t.Run("partial string templates are unknown, not absent", func(t *testing.T) {
		probe := func(name, cond string) model.QueryMetadata {
			return model.QueryMetadata{Query: name, InputData: "{}", Platform: "terraform", Aggregation: 1,
				Metadata: map[string]interface{}{"id": name},
				Content: `package datadog
import data.datadog.output as dd_output
import data.datadog.scoped as dd
results contains result if {
	some m in input.resources.google_project_iam_member
	` + cond + `
	result := dd_output.format(m, ["member"], null)
}
`}
		}
		queries := []model.QueryMetadata{
			probe("absent", `dd.is_absent(m, ["member"])`),
			probe("unknown", `dd.has_unknown(m, "attrs", ["member"])`),
			probe("prefix", `dd.starts_with(m, ["member"], "serviceAccount:")`),
		}
		const hcl = `resource "google_service_account" "sa" { account_id = "sa" }
resource "google_project_iam_member" "m" {
  role   = "roles/editor"
  member = "serviceAccount:${google_service_account.sa.email}"
}
`
		const tfJSON = `{"resource": {
  "google_service_account": {"sa": {"account_id": "sa"}},
  "google_project_iam_member": {"m": {
    "role": "roles/editor",
    "member": "serviceAccount:${google_service_account.sa.email}"
  }}
}}`
		const plan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "google_project_iam_member.m", "mode": "managed", "type": "google_project_iam_member", "name": "m",
     "values": {"role": "roles/editor"}}
  ]}},
  "resource_changes": [
    {"address": "google_project_iam_member.m", "mode": "managed", "type": "google_project_iam_member", "name": "m",
     "change": {"actions": ["create"], "after_unknown": {"member": true}}}
  ],
  "configuration": {"root_module": {"resources": [
    {"address": "google_project_iam_member.m", "mode": "managed", "type": "google_project_iam_member", "name": "m",
     "expressions": {"role": {"constant_value": "roles/editor"},
       "member": {"references": ["google_service_account.sa.email", "google_service_account.sa"]}}}
  ]}}
}`
		for _, tc := range []struct {
			name, file, content string
			want                []string
		}{
			{name: "HCL", file: "main.tf", content: hcl, want: []string{"prefix", "unknown"}},
			{name: "Terraform JSON", file: "main.tf.json", content: tfJSON, want: []string{"prefix", "unknown"}},
			{name: "Plan JSON", file: "plan.json", content: plan, want: []string{"unknown"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				path := writeFile(t, root, tc.file, tc.content)
				files := model.FileMetadatas{{
					ID: uuid.NewString(), ScanID: "test", OriginalData: tc.content, Kind: model.KindTerraformPlan,
					FilePath: path, LinesOriginalData: scanUtils.SplitLines(tc.content),
				}}
				if tc.file != "plan.json" {
					files = parseTerraform(t, path)
				}
				ins := newTestInspector(t, inspectorOpts{queries: queries, repoPath: root,
					vb: DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator()})
				vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
				require.NoError(t, err)
				require.Empty(t, ins.GetFailedQueries())
				var fired []string
				for _, v := range vulns {
					fired = append(fired, v.QueryID)
				}
				slices.Sort(fired)
				require.Equal(t, tc.want, fired)
			})
		}
	})

	t.Run("Plan declarations are located by their key path in configuration", func(t *testing.T) {
		// Each line-oriented hazard sits on a line of its own: a nested
		// "configuration" key starting a line inside planned_values, and an
		// unmatched brace inside a string ahead of the section that follows.
		const nested = `{
  "planned_values": {"root_module": {"resources": [{
    "values": {
      "configuration": {"root_module": {"outputs": {"out": {}}}}
    }
  }]}},
  "configuration": {
    "root_module": {
      "variables": {
        "brace": {"default": "}"},
        "quote": {"default": "a\"{"}
      },
      "outputs": {
        "out": {
          "expression": {"constant_value": {"outputs": "x"}}
        }
      },
      "module_calls": {
        "net": {
          "source": "./net",
          "module": {
            "variables": {
              "out": {
                "description": "same name, other module"
              }
            }
          }
        }
      }
    }
  }
}`
		for _, tc := range []struct {
			name, plan, kind, decl, cfgScope string
			path                             []any
			want                             int
		}{
			{name: "root output after nested configuration and braces in strings", plan: nested,
				kind: tfaddress.KindOutput, decl: "out", want: 14},
			{name: "leaf key inside the declaration", plan: nested,
				kind: tfaddress.KindOutput, decl: "out", path: []any{"expression"}, want: 15},
			{name: "missing leaf falls back to the declaration", plan: nested,
				kind: tfaddress.KindOutput, decl: "out", path: []any{"description"}, want: 14},
			{name: "module call", plan: nested, kind: tfaddress.KindModule, decl: "net", want: 19},
			{name: "module call argument", plan: nested,
				kind: tfaddress.KindModule, decl: "net", path: []any{"source"}, want: 20},
			{name: "same name declared in a child module", plan: nested,
				kind: tfaddress.KindVariable, decl: "out", cfgScope: "module.net", path: []any{"description"}, want: 24},
			{name: "variable with a brace in its default", plan: nested,
				kind: tfaddress.KindVariable, decl: "quote", want: 11},
			{name: "declaration absent from the root module", plan: nested,
				kind: tfaddress.KindVariable, decl: "out", want: -1},
			{name: "declaration of a module the plan does not call", plan: nested,
				kind: tfaddress.KindVariable, decl: "out", cfgScope: "module.other", want: -1},
			{name: "minified plan", plan: `{"configuration":{"root_module":{"outputs":{"out":{}}}}}`,
				kind: tfaddress.KindOutput, decl: "out", want: 1},
			{name: "empty section", plan: `{"configuration": {"root_module": {"outputs": {}}}}`,
				kind: tfaddress.KindOutput, decl: "out", want: -1},
			{name: "declaration past a truncation", plan: `{"configuration": {"root_module": {"outputs": {"a": {}, "out`,
				kind: tfaddress.KindOutput, decl: "out", want: -1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				file := &model.FileMetadata{OriginalData: tc.plan, LinesOriginalData: scanUtils.SplitLines(tc.plan)}
				got := resolvePlanConfigDeclLine(newPlanConfigKeyLines(file), tc.kind, tc.decl, tc.cfgScope, tc.path)
				require.Equal(t, tc.want, got)
			})
		}
	})

	// A literal Azure resource ID names a resource by its type, resource group
	// and name, whatever its subscription and case. Like any literal, it is a
	// confirmed link when it names one resource under the same provider
	// configuration, and a possible one otherwise (another provider alias, or
	// a plan without its configuration).
	t.Run("a literal Azure resource ID links to the resource it names", func(t *testing.T) {
		const sub = "/subscriptions/00000000-0000-0000-0000-000000000000"
		hcl := `
resource "azurerm_resource_group" "rg" {
  name     = "app-rg"
  location = "westeurope"
}

resource "azurerm_storage_account" "logs" {
  name                     = "applogs"
  resource_group_name      = "app-rg"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_subnet" "app" {
  name                 = "app"
  resource_group_name  = "app-rg"
  virtual_network_name = "app-vnet"
  address_prefixes     = ["10.0.1.0/24"]
}

resource "azurerm_storage_account_network_rules" "logs" {
  storage_account_id         = "` + sub + `/resourceGroups/APP-RG/providers/Microsoft.Storage/storageAccounts/AppLogs"
  default_action             = "Deny"
  virtual_network_subnet_ids = ["` + sub + `/resourceGroups/app-rg/providers/Microsoft.Network/virtualNetworks/app-vnet/subnets/app"]
}

resource "azurerm_storage_account_network_rules" "other_group" {
  storage_account_id = "` + sub + `/resourceGroups/other-rg/providers/Microsoft.Storage/storageAccounts/applogs"
  default_action     = "Deny"
}

provider "azurerm" {
  alias = "other"
  features {}
}

resource "azurerm_storage_account_network_rules" "other_provider" {
  provider           = azurerm.other
  storage_account_id = "` + sub + `/resourceGroups/app-rg/providers/Microsoft.Storage/storageAccounts/applogs"
  default_action     = "Deny"
}

resource "azurerm_management_lock" "rg" {
  name       = "rg-lock"
  scope      = "` + sub + `/resourceGroups/app-rg"
  lock_level = "CanNotDelete"
}
`
		root := t.TempDir()
		path := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(path, []byte(hcl), 0o600))
		plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
		})
		require.NoError(t, err)
		confirmed := map[string]map[string]map[string][]string{}
		inferred := map[string]map[string]map[string][]string{}
		require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			for id, r := range u.ByID {
				confirmed[id] = r.Refs
				inferred[id] = r.InferredRefs
			}
			return nil
		}))
		rules := confirmed["azurerm_storage_account_network_rules.logs"]
		require.Equal(t, []string{"azurerm_storage_account.logs"}, rules["azurerm_storage_account"]["storage_account_id"])
		require.Equal(t, []string{"azurerm_subnet.app"}, rules["azurerm_subnet"]["virtual_network_subnet_ids"])
		// `scope` does not name the resource group's type, so the link is possible only.
		require.Empty(t, confirmed["azurerm_management_lock.rg"]["azurerm_resource_group"]["scope"])
		require.Equal(t, []string{"azurerm_resource_group.rg"}, inferred["azurerm_management_lock.rg"]["azurerm_resource_group"]["scope"])
		require.Empty(t, confirmed["azurerm_storage_account_network_rules.other_group"]["azurerm_storage_account"], "another resource group")
		require.Empty(t, inferred["azurerm_storage_account_network_rules.other_group"]["azurerm_storage_account"], "another resource group")
		require.Empty(t, confirmed["azurerm_storage_account_network_rules.other_provider"]["azurerm_storage_account"], "another provider configuration")
		require.Equal(t, []string{"azurerm_storage_account.logs"}, inferred["azurerm_storage_account_network_rules.other_provider"]["azurerm_storage_account"]["storage_account_id"])

		planJSON := `{"format_version": "1.2", "planned_values": {"root_module": {"resources": [
  {"address": "azurerm_storage_account.logs", "mode": "managed", "type": "azurerm_storage_account", "name": "logs",
   "values": {"name": "applogs", "resource_group_name": "app-rg"}},
  {"address": "azurerm_storage_account_network_rules.logs", "mode": "managed", "type": "azurerm_storage_account_network_rules", "name": "logs",
   "values": {"storage_account_id": "` + sub + `/resourceGroups/App-RG/providers/Microsoft.Storage/storageAccounts/applogs", "default_action": "Deny"}},
  {"address": "azurerm_storage_account_network_rules.other_group", "mode": "managed", "type": "azurerm_storage_account_network_rules", "name": "other_group",
   "values": {"storage_account_id": "` + sub + `/resourceGroups/other-rg/providers/Microsoft.Storage/storageAccounts/applogs", "default_action": "Deny"}}
]}}}`
		planPath := filepath.Join(root, "plan.json")
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		planLines := strings.Split(planJSON, "\n")
		unit, ok := buildSinglePlanScopedUnit(context.Background(), &model.FileMetadata{
			ID: uuid.NewString(), ScanID: "test", OriginalData: planJSON, Kind: model.KindTerraformPlan,
			FilePath: planPath, LinesOriginalData: &planLines,
		}, root, nil)
		require.True(t, ok)
		byAddr := map[string]*engine.ScopedResource{}
		for _, r := range unit.ByID {
			byAddr[r.Type+"."+r.Name] = r
		}
		logsID := byAddr["azurerm_storage_account.logs"].ID
		require.Equal(t, []string{logsID}, byAddr["azurerm_storage_account_network_rules.logs"].InferredRefs["azurerm_storage_account"]["storage_account_id"])
		require.Empty(t, byAddr["azurerm_storage_account_network_rules.other_group"].InferredRefs["azurerm_storage_account"])
	})

	// An ID read anywhere in a data source's result names an object the data
	// source looked up: the reference links to the data source.
	t.Run("an ID read from a data source result links to the data source", func(t *testing.T) {
		const hcl = `
data "aws_vpcs" "default" {
  filter {
    name   = "is-default"
    values = ["true"]
  }
}

data "aws_subnets" "in_default" {
  filter {
    name   = "vpc-id"
    values = data.aws_vpcs.default.ids
  }
}

resource "aws_security_group" "nested" {
  name   = "nested"
  vpc_id = data.aws_vpcs.default.ids[0]
}

resource "aws_instance" "web" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  subnet_id     = data.aws_subnets.in_default.ids[0]
}

resource "aws_instance" "tagged" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  tags          = { filter = data.aws_vpcs.default.filter[0].name }
}
`
		root := t.TempDir()
		path := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(path, []byte(hcl), 0o600))
		plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
		})
		require.NoError(t, err)
		refs := map[string]map[string]map[string][]string{}
		require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			for _, id := range []string{"aws_security_group.nested", "aws_instance.web", "aws_instance.tagged"} {
				if r := u.ByID[id]; r != nil {
					refs[id] = r.Refs
				}
			}
			return nil
		}))
		require.Equal(t, []string{"data.aws_vpcs.default"}, refs["aws_security_group.nested"]["data.aws_vpcs"]["vpc_id"])
		require.Equal(t, []string{"data.aws_subnets.in_default"}, refs["aws_instance.web"]["data.aws_subnets"]["subnet_id"])
		require.Empty(t, refs["aws_instance.tagged"]["data.aws_vpcs"], "a filter name is not an ID")
	})

	// Kubernetes workloads name their pod spec and containers, so rules do not
	// each keep the path of the pod spec of every workload type.
	t.Run("kubernetes workloads list their containers", func(t *testing.T) {
		const hcl = `
resource "kubernetes_pod" "p" {
  metadata {
    name = "p"
  }
  spec {
    init_container {
      name  = "init"
      image = "busybox"
    }
    container {
      name  = "app"
      image = "nginx"
    }
  }
}

resource "kubernetes_deployment" "d" {
  metadata {
    name = "d"
  }
  spec {
    selector {
      match_labels = { app = "d" }
    }
    template {
      metadata {
        labels = { app = "d" }
      }
      spec {
        container {
          name  = "a"
          image = "nginx"
        }
        container {
          name  = "b"
          image = "nginx"
        }
      }
    }
  }
}

resource "kubernetes_cron_job" "c" {
  metadata {
    name = "c"
  }
  spec {
    schedule = "*/5 * * * *"
    job_template {
      metadata {}
      spec {
        template {
          metadata {}
          spec {
            container {
              name  = "job"
              image = "busybox"
            }
          }
        }
      }
    }
  }
}
`
		root := t.TempDir()
		path := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(path, []byte(hcl), 0o600))
		plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
		})
		require.NoError(t, err)
		got := map[string]string{}
		require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			for _, id := range []string{"kubernetes_pod.p", "kubernetes_deployment.d", "kubernetes_cron_job.c"} {
				if r := u.ByID[id]; r != nil {
					b, _ := json.Marshal(map[string]any{"spec": r.Computed["pod_spec_path"], "containers": r.Computed["containers"]})
					got[id] = string(b)
				}
			}
			return nil
		}))
		require.JSONEq(t, `{"spec":["spec",0],"containers":[{"kind":"container","path":["spec",0,"container",0]},{"kind":"init_container","path":["spec",0,"init_container",0]}]}`, got["kubernetes_pod.p"])
		require.JSONEq(t, `{"spec":["spec",0,"template",0,"spec",0],"containers":[{"kind":"container","path":["spec",0,"template",0,"spec",0,"container",0]},{"kind":"container","path":["spec",0,"template",0,"spec",0,"container",1]}]}`, got["kubernetes_deployment.d"])
		require.JSONEq(t, `{"spec":["spec",0,"job_template",0,"spec",0,"template",0,"spec",0],"containers":[{"kind":"container","path":["spec",0,"job_template",0,"spec",0,"template",0,"spec",0,"container",0]}]}`, got["kubernetes_cron_job.c"])
	})

	// An alarm watches a log metric filter's metric when it names the metric
	// in its namespace: the scanner links them under "metric", confirmed when
	// both are known, possible when the alarm's value may still be the filter's.
	t.Run("alarms link to the metric filters whose metric they watch", func(t *testing.T) {
		const filters = `
variable "unknown" {}
variable "opts" {
  type = list(string)
}
resource "aws_cloudwatch_log_metric_filter" "known" {
  name           = "known"
  log_group_name = "trail"
  pattern        = "{ $.eventName = ConsoleLogin }"
  metric_transformation {
    name      = "ConsoleLogins"
    namespace = "CIS"
    value     = "1"
  }
}
resource "aws_cloudwatch_log_metric_filter" "dynamic" {
  name           = "dynamic"
  log_group_name = "trail"
  pattern        = "{ $.eventName = DeleteTrail }"
  dynamic "metric_transformation" {
    for_each = var.opts
    content {
      name      = metric_transformation.value
      namespace = "CIS"
      value     = "1"
    }
  }
}
`
		alarm := func(name, namespace string) string {
			return `
resource "aws_cloudwatch_metric_alarm" "a" {
  alarm_name          = "a"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  metric_name         = ` + name + `
  namespace           = ` + namespace + `
}`
		}
		for _, tc := range []struct {
			name, alarm string
			confirmed   []string
			possible    []string
		}{
			{"known name and namespace", alarm(`"ConsoleLogins"`, `"CIS"`),
				[]string{"aws_cloudwatch_log_metric_filter.known"}, []string{"aws_cloudwatch_log_metric_filter.dynamic"}},
			// a dynamic transformation's name and namespace are both unknown
			{"another namespace", alarm(`"ConsoleLogins"`, `"Other"`), nil, []string{"aws_cloudwatch_log_metric_filter.dynamic"}},
			{"unknown name referencing no filter", alarm(`var.unknown`, `"CIS"`),
				nil, []string{"aws_cloudwatch_log_metric_filter.dynamic", "aws_cloudwatch_log_metric_filter.known"}},
			{"unknown name from another filter", alarm(`aws_cloudwatch_log_metric_filter.dynamic.name`, `"CIS"`),
				nil, []string{"aws_cloudwatch_log_metric_filter.dynamic"}},
			// metric queries a dynamic block or an unknown value generates may watch any metric
			{"metric queries from a dynamic block", `
resource "aws_cloudwatch_metric_alarm" "a" {
  alarm_name          = "a"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  threshold           = 1
  dynamic "metric_query" {
    for_each = var.unknown
    content {
      id = metric_query.value.id
      metric {
        metric_name = metric_query.value.name
        namespace   = metric_query.value.namespace
        period      = 300
        stat        = "Sum"
      }
    }
  }
}`, nil, []string{"aws_cloudwatch_log_metric_filter.dynamic", "aws_cloudwatch_log_metric_filter.known"}},
			{"metric queries from an unknown value", `
resource "aws_cloudwatch_metric_alarm" "a" {
  alarm_name          = "a"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  threshold           = 1
  metric_query        = var.unknown
}`, nil, []string{"aws_cloudwatch_log_metric_filter.dynamic", "aws_cloudwatch_log_metric_filter.known"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "main.tf")
				require.NoError(t, os.WriteFile(path, []byte(filters+tc.alarm), 0o600))
				plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
					Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
				})
				require.NoError(t, err)
				var a *engine.ScopedResource
				require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
					if r := u.ByID["aws_cloudwatch_metric_alarm.a"]; r != nil {
						a = r
					}
					return nil
				}))
				require.NotNil(t, a)
				got := func(m map[string]map[string][]string) []string {
					ids := append([]string(nil), m["aws_cloudwatch_log_metric_filter"]["metric"]...)
					sort.Strings(ids)
					return ids
				}
				require.Equal(t, tc.confirmed, got(a.Refs), "confirmed")
				require.Equal(t, tc.possible, got(a.InferredRefs), "possible")
			})
		}
	})

	// A .tf.json configuration means what the same HCL means: its nested blocks
	// are blocks (an object, or each object of an array), so expressions index
	// them as in HCL, and a provider's single default_tags block applies.
	t.Run("a .tf.json configuration reads as the same HCL", func(t *testing.T) {
		const hcl = `
provider "aws" {
  alias = "tagged"
  default_tags {
    tags = { Team = "platform" }
  }
}
resource "aws_launch_template" "t" {
  provider      = aws.tagged
  image_id      = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}
resource "kubernetes_pod" "p" {
  metadata {
    name = "p"
  }
  spec {}
}
resource "kubernetes_service" "s" {
  metadata {
    name = "s"
  }
  spec {
    selector = { app = kubernetes_pod.p.metadata.0.name }
    type     = "NodePort"
    port {
      port = 80
    }
    port {
      port = 443
    }
  }
}
`
		const tfJSON = `{
  "provider": {"aws": {"alias": "tagged", "default_tags": {"tags": {"Team": "platform"}}}},
  "resource": {
    "aws_launch_template": {"t": {"provider": "aws.tagged", "image_id": "ami-0123456789abcdef0", "instance_type": "t3.micro"}},
    "kubernetes_pod": {"p": {"metadata": {"name": "p"}, "spec": {}}},
    "kubernetes_service": {"s": {
      "metadata": {"name": "s"},
      "spec": {"selector": {"app": "${kubernetes_pod.p.metadata.0.name}"}, "type": "NodePort", "port": [{"port": 80}, {"port": 443}]}
    }}
  }
}`
		read := func(name, src string) map[string]any {
			root := t.TempDir()
			path := filepath.Join(root, name)
			require.NoError(t, os.WriteFile(path, []byte(src), 0o600))
			plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
				Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
			})
			require.NoError(t, err)
			out := map[string]any{}
			require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
				for id, r := range u.ByID {
					out[id] = map[string]any{"attrs": r.Attrs, "unknowns": r.Unknowns, "effective_tags": r.Computed["effective_tags"]}
				}
				return nil
			}))
			return out
		}
		fromHCL, fromJSON := read("main.tf", hcl), read("main.tf.json", tfJSON)
		require.Equal(t, fromHCL, fromJSON)
		require.Equal(t, map[string]any{"Team": "platform"}, fromJSON["aws_launch_template.t"].(map[string]any)["effective_tags"])
		spec := fromJSON["kubernetes_service.s"].(map[string]any)["attrs"].(map[string]any)["spec"]
		require.Len(t, spec, 1, "spec is one block")
	})

	// A resource is created in its own region argument when it sets one, else
	// in its provider's region; either may be unknown.
	t.Run("resources know the region they are created in", func(t *testing.T) {
		const hcl = `
variable "unknown" {}
provider "aws" { region = "us-east-1" }
provider "aws" {
  alias  = "elsewhere"
  region = var.unknown
}
resource "aws_sns_topic" "provider_region" { name = "a" }
resource "aws_sns_topic" "own_region" {
  name   = "b"
  region = "eu-west-1"
}
resource "aws_sns_topic" "unknown_own_region" {
  name   = "c"
  region = var.unknown
}
resource "aws_sns_topic" "unknown_provider_region" {
  provider = aws.elsewhere
  name     = "d"
}
`
		root := t.TempDir()
		path := filepath.Join(root, "main.tf")
		require.NoError(t, os.WriteFile(path, []byte(hcl), 0o600))
		plan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
		})
		require.NoError(t, err)
		region := map[string]any{}
		unknown := map[string]bool{}
		require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			for id, r := range u.ByID {
				region[id] = r.Computed["region"]
				unknown[id] = r.ComputedUnknowns["region"] == true
				require.NotContains(t, r.Computed, "provider_region")
			}
			return nil
		}))
		require.Equal(t, "us-east-1", region["aws_sns_topic.provider_region"])
		require.Equal(t, "eu-west-1", region["aws_sns_topic.own_region"])
		require.Nil(t, region["aws_sns_topic.unknown_own_region"])
		require.True(t, unknown["aws_sns_topic.unknown_own_region"])
		require.Nil(t, region["aws_sns_topic.unknown_provider_region"])
		require.True(t, unknown["aws_sns_topic.unknown_provider_region"])
	})

	// A subnet routes to an internet gateway through the route table it uses:
	// the one an association gives it, or its VPC's main route table.
	t.Run("subnets know whether they route to an internet gateway", func(t *testing.T) {
		const base = `
variable "unknown" {}
resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
resource "aws_internet_gateway" "igw" { vpc_id = aws_vpc.v.id }
resource "aws_subnet" "s" {
  vpc_id     = aws_vpc.v.id
  cidr_block = "10.0.1.0/24"
}
`
		const assoc = `
resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.s.id
  route_table_id = aws_route_table.rt.id
}
`
		for _, tc := range []struct {
			name, hcl string
			want      any // true, false or "unknown"
		}{
			{"inline route to a gateway", assoc + `
resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.v.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}`, true},
			{"route resource to a gateway ID", assoc + `
resource "aws_route_table" "rt" { vpc_id = aws_vpc.v.id }
resource "aws_route" "r" {
  route_table_id         = aws_route_table.rt.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = "igw-0123456789abcdef0"
}`, true},
			{"associated table without a gateway route", assoc + `
resource "aws_route_table" "rt" { vpc_id = aws_vpc.v.id }`, false},
			{"main route table of the VPC by default", ``, false},
			{"main route table the unit manages", `
resource "aws_default_route_table" "d" {
  default_route_table_id = aws_vpc.v.default_route_table_id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}`, "unknown"},
			{"gateway not known", assoc + `
resource "aws_route_table" "rt" { vpc_id = aws_vpc.v.id }
resource "aws_route" "r" {
  route_table_id         = aws_route_table.rt.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = var.unknown
}`, "unknown"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "main.tf")
				require.NoError(t, os.WriteFile(path, []byte(base+tc.hcl), 0o600))
				o := NewOrchestrator()
				plan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
					Files: parseTerraform(t, path), Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
				})
				require.NoError(t, err)
				var subnet *engine.ScopedResource
				require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
					if s := u.Resources["aws_subnet"]; len(s) == 1 {
						subnet = s[0]
					}
					return nil
				}))
				require.NotNil(t, subnet)
				if tc.want == "unknown" {
					require.Equal(t, true, subnet.ComputedUnknowns["routes_to_internet_gateway"])
					require.NotContains(t, subnet.Computed, "routes_to_internet_gateway")
					return
				}
				require.Equal(t, tc.want, subnet.Computed["routes_to_internet_gateway"])
			})
		}
	})

	t.Run("standalone JSON works after Document is released and reports its completeness", func(t *testing.T) {
		for _, tc := range []struct {
			name, module   string
			wantIncomplete bool
		}{
			{name: "complete configuration"},
			// A module the standalone file calls cannot be read, so whatever
			// it declares is unknown and absence checks must fail closed.
			{name: "unresolved module call", module: `"module": {"versioning": {"source": "./modules/versioning"}},`,
				wantIncomplete: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				jsonPath := filepath.Join(root, "cdk.tf.synth.json")
				raw := `{
			"//": {"metadata": {"version": "0.20.0"}},
			` + tc.module + `
			"resource": {
				"aws_s3_bucket": {
					"app": {"bucket": "my-cdktf-bucket"}
				}
			}
		}`
				require.NoError(t, os.WriteFile(jsonPath, []byte(raw), 0o600))
				lines := strings.Split(raw, "\n")
				fm := &model.FileMetadata{
					ID:                uuid.NewString(),
					ScanID:            "test",
					Document:          nil, // Simulates ReleaseDocumentsAfterPayload.
					OriginalData:      raw,
					Kind:              model.KindJSON,
					FilePath:          jsonPath,
					LinesOriginalData: &lines,
				}
				var units []*engine.ScopedUnit
				o := NewOrchestrator()
				plan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
					Files:       model.FileMetadatas{fm},
					Platforms:   []string{"Terraform"},
					RepoPath:    root,
					FS:          vfs.DiskFS{},
					NeedsScoped: true,
				})
				require.NoError(t, err)
				require.NotNil(t, plan.ProduceScopedUnits, "standalone JSON with nil Document must still trigger scoped producer")
				err = plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
					units = append(units, u)
					return nil
				})
				require.NoError(t, err)
				require.Len(t, units, 1)
				res := units[0].ByID["aws_s3_bucket.app"]
				require.NotNil(t, res)
				require.Equal(t, "my-cdktf-bucket", res.Attrs["bucket"])
				require.Equal(t, tc.wantIncomplete, units[0].Incomplete.Parse)
			})
		}
	})

	t.Run("Plan JSON preserves nonconstant empty exprs and masks UnknownConstantValue", func(t *testing.T) {
		root := t.TempDir()
		planPath := filepath.Join(root, "tfplan.json")
		planJSON := `{
			"format_version": "1.2",
			"planned_values": {
				"root_module": {
					"resources": [
						{
							"address": "aws_security_group.sg",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "sg",
							"values": {
								"name": "sg",
								"description": "Managed by Terraform",
								"revoke_rules_on_delete": null
							}
						},
						{
							"address": "aws_security_group.sg_unset",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "sg_unset",
							"values": {
								"name": "sg_unset",
								"description": "Managed by Terraform"
							}
						}
					]
				}
			},
			"resource_changes": [
				{
					"address": "aws_security_group.sg",
					"mode": "managed",
					"type": "aws_security_group",
					"name": "sg",
					"change": {
						"actions": ["create"],
						"after": {
							"name": "sg",
							"description": "Managed by Terraform",
							"revoke_rules_on_delete": null
						},
						"after_unknown": {
							"description": true,
							"revoke_rules_on_delete": true,
							"arn": true
						}
					}
				}
			],
			"configuration": {
				"root_module": {
					"resources": [
						{
							"address": "aws_security_group.sg",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "sg",
							"expressions": {
								"description": {},
								"revoke_rules_on_delete": {"constant_value": null}
							}
						},
						{
							"address": "aws_security_group.sg_unset",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "sg_unset",
							"expressions": {}
						}
					],
					"variables": {
						"env": {
							"description": "deployment env",
							"default": 9007199254740993
						}
					},
					"outputs": {
						"out_ref": {
							"expression": {"references": ["var.secret"]}
						},
						"out_lit": {
							"expression": {"constant_value": "plain"}
						},
						"out_big": {
							"expression": {"constant_value": 9007199254740993}
						}
					},
					"module_calls": {
						"disabled_count": {
							"source": "./mod",
							"count_expression": {"constant_value": 0},
							"expressions": {
								"sg_id": {"references": ["aws_security_group.sg_unset.id", "aws_security_group.sg_unset"]}
							}
						},
						"disabled_foreach": {
							"source": "./mod",
							"for_each_expression": {"constant_value": {}},
							"expressions": {
								"sg_id": {"references": ["aws_security_group.sg_unset.id", "aws_security_group.sg_unset"]}
							}
						},
						"maybe_mod": {
							"source": "./mod",
							"count_expression": {"references": ["var.enabled"]},
							"expressions": {
								"sg_id": {"references": ["aws_security_group.sg.id", "aws_security_group.sg"]}
							}
						}
					}
				}
			}
		}`
		require.NoError(t, os.WriteFile(planPath, []byte(planJSON), 0o600))
		lines := strings.Split(planJSON, "\n")
		fm := &model.FileMetadata{
			ID:                uuid.NewString(),
			ScanID:            "test",
			OriginalData:      planJSON,
			Kind:              model.KindTerraformPlan,
			FilePath:          planPath,
			LinesOriginalData: &lines,
		}
		unit, ok := buildSinglePlanScopedUnit(context.Background(), fm, root, nil)
		require.True(t, ok)
		require.NotNil(t, unit)

		sg := unit.ByID["aws_security_group.sg"]
		require.NotNil(t, sg)
		require.Equal(t, true, sg.Unknowns["description"], "nonconstant `{}` expr must keep after_unknown")
		require.NotContains(t, sg.Unknowns, "revoke_rules_on_delete", "explicit `constant_value: null` must prune after_unknown")
		require.NotContains(t, sg.Unknowns, "arn", "unconfigured computed attr must prune after_unknown")

		sgUnset := unit.ByID["aws_security_group.sg_unset"]
		require.NotNil(t, sgUnset)
		require.NotContains(t, sgUnset.Attrs, "description", "unset AWS SG default description must be stripped to match HCL")

		outRef := unit.ByID["output.out_ref"]
		require.NotNil(t, outRef)
		require.NotContains(t, outRef.Attrs, "value", "UnknownConstantValue must never leak into output attrs")
		require.Equal(t, true, outRef.Unknowns["value"], "referenced output expression must be marked unknown")

		outLit := unit.ByID["output.out_lit"]
		require.NotNil(t, outLit)
		require.Equal(t, "plain", outLit.Attrs["value"])
		require.Empty(t, outLit.Unknowns)

		planVar := unit.ByID["var.env"]
		require.NotNil(t, planVar)
		require.Equal(t, true, planVar.Unknowns["type"], "Plan JSON omits variable type constraint and must mark type unknown")
		require.Equal(t, json.Number("9007199254740993"), planVar.Attrs["default"], "Plan variable default must preserve exact 53-bit+ integer")

		outBig := unit.ByID["output.out_big"]
		require.NotNil(t, outBig)
		require.Equal(t, json.Number("9007199254740993"), outBig.Attrs["value"], "Plan constant output must preserve exact 53-bit+ integer")

		// Zero-instance Plan modules remain present as declarations for source-pinning
		// checks (matching HCL) while emitting zero dependency edges and never
		// marking incomplete.types["terraform.module"] on their own.
		require.NotNil(t, unit.ByID["module.disabled_count"], "count=0 Plan module declaration must remain for source checks")
		require.NotNil(t, unit.ByID["module.disabled_foreach"], "for_each={} Plan module declaration must remain for source checks")
		require.Empty(t, sgUnset.InferredReferencedBy[tfeval.ScopedTypeModule], "disabled Plan modules must not emit inferred edges")

		mod := unit.ByID["module.maybe_mod"]
		require.NotNil(t, mod)
		require.NotContains(t, mod.Attrs, "sg_id", "UnknownConstantValue must never leak into module attrs")
		require.Equal(t, true, mod.Unknowns["sg_id"])
		require.True(t, unit.Incomplete.Types[tfeval.ScopedTypeModule])
		require.Empty(t, sg.ReferencedBy[tfeval.ScopedTypeModule], "conditional module call must not emit confirmed referenced_by")
		require.Contains(t, sg.InferredReferencedBy[tfeval.ScopedTypeModule]["sg_id"], "module.maybe_mod")
	})

	t.Run("HCL resource-less child module declarations stay on their declaring file and conditional module refs stay inferred", func(t *testing.T) {
		root := t.TempDir()
		childDir := filepath.Join(root, "modules", "vars_only")
		require.NoError(t, os.MkdirAll(childDir, 0o755))

		rootTF := `
variable "enabled" {
  type = bool
}

resource "aws_security_group" "sg" {
  name = "app"
}

module "child" {
  source = "./modules/vars_only"
  sg_id  = aws_security_group.sg.id
}

module "conditional_child" {
  count  = var.enabled ? 1 : 0
  source = "./modules/vars_only"
  sg_id  = aws_security_group.sg.id
}
`
		childTF := `
variable "sg_id" {
  type = string
}

output "echo_sg" {
  value = var.sg_id
}
`
		rootFile := filepath.Join(root, "main.tf")
		childFile := filepath.Join(childDir, "main.tf")
		require.NoError(t, os.WriteFile(rootFile, []byte(rootTF), 0o600))
		require.NoError(t, os.WriteFile(childFile, []byte(childTF), 0o600))

		files := append(parseTerraform(t, rootFile), parseTerraform(t, childFile)...)
		o := NewOrchestrator()
		plan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files:       files,
			Platforms:   []string{"Terraform"},
			RepoPath:    root,
			FS:          vfs.DiskFS{},
			NeedsScoped: true,
		})
		require.NoError(t, err)
		require.NotNil(t, plan.ProduceScopedUnits)
		var units []*engine.ScopedUnit
		err = plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			units = append(units, u)
			return nil
		})
		require.NoError(t, err)
		require.NotEmpty(t, units)
		var rootUnit *engine.ScopedUnit
		for _, u := range units {
			if u.ByID["aws_security_group.sg"] != nil {
				rootUnit = u
				break
			}
		}
		require.NotNil(t, rootUnit)

		// Resource-less child module variable & output must still be present.
		// They are declared in a repository file, so their findings belong to
		// that file rather than to a call of the module.
		childVar := rootUnit.ByID["module.child.var.sg_id"]
		require.NotNil(t, childVar, "variable in resource-less child module must be collected")
		require.Empty(t, childVar.ModuleCallChain, "a local declaration is reported on its declaring file")
		require.Nil(t, childVar.ModuleAttribution, "a local declaration is reported on its declaring file")

		childOut := rootUnit.ByID["module.child.output.echo_sg"]
		require.NotNil(t, childOut, "output in resource-less child module must be collected")
		require.Empty(t, childOut.ModuleCallChain)

		// Declaration inside a conditional ancestor module: the unit marks terraform.module as uncertain.
		condChildOut := rootUnit.ByID["module.conditional_child[0].output.echo_sg"]
		if condChildOut == nil {
			condChildOut = rootUnit.ByID["module.conditional_child.output.echo_sg"]
		}
		require.NotNil(t, condChildOut, "output in conditional child module must be collected")
		require.True(t, rootUnit.Incomplete.Types[tfeval.ScopedTypeModule], "conditional ancestor module must mark terraform.module uncertain")

		// Unconditional module emits confirmed referenced_by; conditional module emits inferred_referenced_by.
		sg := rootUnit.ByID["aws_security_group.sg"]
		require.Contains(t, sg.ReferencedBy[tfeval.ScopedTypeModule]["sg_id"], "module.child")
		require.NotContains(t, sg.ReferencedBy[tfeval.ScopedTypeModule]["sg_id"], "module.conditional_child")
		require.Contains(t, sg.InferredReferencedBy[tfeval.ScopedTypeModule]["sg_id"], "module.conditional_child")
		require.True(t, rootUnit.Incomplete.Types[tfeval.ScopedTypeModule])
	})

	t.Run("HCL AST locator honors singleton index 0 inside literal tuple/object expressions", func(t *testing.T) {
		root := t.TempDir()
		tfPath := filepath.Join(root, "pod.tf")
		src := `resource "kubernetes_pod" "app" {
  spec {
    container = [
      {
        name = "c0"
      },
      {
        name = "c1"
        security_context = {
          ("read_only_root_filesystem") = false
          read_only_root_filesystem = true
        }
      }
    ]
  }
}
`
		require.NoError(t, os.WriteFile(tfPath, []byte(src), 0o600))
		files := parseTerraform(t, tfPath)
		o := NewOrchestrator()
		plan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files:       files,
			Platforms:   []string{"Terraform"},
			RepoPath:    root,
			FS:          vfs.DiskFS{},
			NeedsScoped: true,
		})
		require.NoError(t, err)
		var units []*engine.ScopedUnit
		require.NoError(t, plan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			units = append(units, u)
			return nil
		}))
		require.Len(t, units, 1)
		pod := units[0].ByID["kubernetes_pod.app"]
		require.NotNil(t, pod)
		lines, file, _ := pod.Locate(context.Background(), []any{"spec", 0, "container", 1, "security_context", 0}, nil)
		require.NotNil(t, file)
		require.Equal(t, 9, lines.Line, "singleton index 0 on literal object attribute must resolve to security_context line 9")
		// Duplicate key must resolve to the LAST (surviving) occurrence (line 11).
		dupLines, _, _ := pod.Locate(context.Background(), []any{"spec", 0, "container", 1, "security_context", 0, "read_only_root_filesystem"}, nil)
		require.Equal(t, 11, dupLines.Line, "duplicate object key must resolve to surviving last entry")

		// Verify parenthesized key + RenderFix singleton-index 0 autofix on object attribute.
		fixPath := filepath.Join(root, "pod_fix.tf")
		fixSrc := `resource "kubernetes_pod" "fixable" {
  spec {
    container = [
      {
        name = "c0"
        security_context = {
          ("read_only_root_filesystem") = false
        }
      }
    ]
  }
}
`
		require.NoError(t, os.WriteFile(fixPath, []byte(fixSrc), 0o600))
		fixFiles := parseTerraform(t, fixPath)
		fixPlan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
			Files:       fixFiles,
			Platforms:   []string{"Terraform"},
			RepoPath:    root,
			FS:          vfs.DiskFS{},
			NeedsScoped: true,
		})
		require.NoError(t, err)
		var fixUnits []*engine.ScopedUnit
		require.NoError(t, fixPlan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
			fixUnits = append(fixUnits, u)
			return nil
		}))
		var fixPod *engine.ScopedResource
		for _, u := range fixUnits {
			if p := u.ByID["kubernetes_pod.fixable"]; p != nil {
				fixPod = p
			}
		}
		require.NotNil(t, fixPod)
		parenLines, _, _ := fixPod.Locate(context.Background(), []any{"spec", 0, "container", 0, "security_context", 0, "read_only_root_filesystem"}, nil)
		require.Equal(t, 7, parenLines.Line, "parenthesized object key must resolve to key line 7")
		require.NotNil(t, fixPod.RenderFix)
		fix := fixPod.RenderFix(context.Background(), []any{"spec", 0, "container", 0, "security_context", 0, "read_only_root_filesystem"}, map[string]any{"set": true}, "enable read_only_root_filesystem")
		require.NotNil(t, fix, "RenderFix must honor singleton index 0 on object-valued attributes")
		require.Len(t, fix.ArtifactChanges, 1)
		require.Len(t, fix.ArtifactChanges[0].Replacements, 1)
		require.Equal(t, "true", fix.ArtifactChanges[0].Replacements[0].InsertedContent.Text)
	})

	// A plan whose root resolves to an HCL root of the scan builds its edges on
	// that root's evaluation: what the plan only makes possible, the HCL
	// evaluation confirms, and a reference through count.index names its own
	// instance. Values, the resource set and locations stay the plan's.
	t.Run("a plan whose HCL root resolves takes the edges the HCL evaluation confirms", func(t *testing.T) {
		root := t.TempDir()
		writePlanOnHCLFixture(t, root, "app")
		unit := planUnitOf(t, root, planOnHCLPlan)
		ref := func(id string) *engine.ScopedResource {
			t.Helper()
			res := unit.ByID[id]
			require.NotNil(t, res, id)
			return res
		}

		// The plan only knows the bucket is unknown; the HCL says it is the
		// bucket's ID.
		pab := ref("aws_s3_bucket_public_access_block.main")
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.main"}}}, pab.Refs)
		require.Nil(t, pab.InferredRefs)
		require.Equal(t, map[string][]string{"bucket": {"aws_s3_bucket_public_access_block.main"}},
			ref("aws_s3_bucket.main").ReferencedBy["aws_s3_bucket_public_access_block"])

		// The plan keeps `aws_s3_bucket.logs` and `count.index` apart: every
		// instance is a candidate. The HCL evaluation names the instance.
		for i := range 2 {
			ver := ref(fmt.Sprintf("aws_s3_bucket_versioning.logs[%d]", i))
			require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {fmt.Sprintf("aws_s3_bucket.logs[%d]", i)}}}, ver.Refs)
			require.Nil(t, ver.InferredRefs)
		}
		require.NotContains(t, unit.Incomplete.Refs, "aws_s3_bucket_versioning.bucket")

		// `fixed` is a direct reference the plan certifies; the HCL evaluation
		// leaves `picked` open (through var.pick), so it keeps the plan's possible edges.
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.logs[0]"}}}, ref("aws_s3_bucket_policy.fixed").Refs)
		require.Nil(t, ref("aws_s3_bucket_policy.fixed").InferredRefs)
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.logs[0]", "aws_s3_bucket.logs[1]"}}},
			ref("aws_s3_bucket_policy.picked").InferredRefs)
		require.True(t, unit.Incomplete.Refs["aws_s3_bucket_policy.bucket"])

		// Values are the plan's (prefix = "prod"), not the HCL defaults, and
		// the resources the plan drops (archive = false) are not in the unit.
		require.Equal(t, "prod-main", ref("aws_s3_bucket.main").Attrs["bucket"])
		for id := range unit.ByID {
			require.NotContains(t, id, ".archive[", "the plan does not create the archive bucket")
		}

		// Findings stay in the plan file.
		planID := ref("aws_s3_bucket.main").FileID
		for id, res := range unit.ByID {
			require.Equal(t, planID, res.FileID, id)
		}
		_, file, _ := pab.Locate(context.Background(), []any{"bucket"}, nil)
		require.Equal(t, filepath.Join(root, "plans", "app.tfplan.json"), file.FilePath)
	})

	// The scan evaluates its HCL and its plans apart, each file kind in its own
	// service. A plan scanned without the HCL of its root resolves the root
	// with the scan's address registry and evaluates it.
	t.Run("a plan scanned apart from its HCL root evaluates the root it resolves to", func(t *testing.T) {
		root := t.TempDir()
		writePlanOnHCLFixture(t, root, "app")
		reg := registry.New()
		parser := terraformParser.NewDefault()
		parser.SetAddressRegistry(reg)
		mainPath := filepath.Join(root, "app", "main.tf")
		_, _, _, _, err := parser.Parse(context.Background(), []byte(planOnHCLMain), mainPath, 15)
		require.NoError(t, err)
		planPath := writeFile(t, filepath.Join(root, "plans"), "app.tfplan.json", planOnHCLPlan)
		lineDocs, ok := (&jsonParser.Parser{}).ParseLineInfo([]byte(planOnHCLPlan), planPath)
		require.True(t, ok)
		planUnit := func(o *Orchestrator) *engine.ScopedUnit {
			planFile := &model.FileMetadata{
				ID: uuid.NewString(), ScanID: "test", OriginalData: planOnHCLPlan, Kind: model.KindTerraformPlan,
				FilePath: planPath, LineInfoDocument: lineDocs[0], LinesOriginalData: scanUtils.SplitLines(planOnHCLPlan),
			}
			evalPlan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
				Files: model.FileMetadatas{planFile}, Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
			})
			require.NoError(t, err)
			var unit *engine.ScopedUnit
			require.NoError(t, evalPlan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
				unit = u
				return nil
			}))
			require.NotNil(t, unit)
			return unit
		}
		bucket := tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.main"}}}

		alone := planUnit(NewOrchestrator()).ByID["aws_s3_bucket_public_access_block.main"]
		require.Equal(t, bucket, alone.Refs, "a direct reference the plan leaves unknown is certain, with or without the registry")
		require.Nil(t, alone.InferredRefs)

		o := NewOrchestrator()
		o.SetAddressRegistry(reg)
		unit := planUnit(o)
		require.Equal(t, bucket, unit.ByID["aws_s3_bucket_public_access_block.main"].Refs)
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.logs[1]"}}},
			unit.ByID["aws_s3_bucket_versioning.logs[1]"].Refs)
		require.NotContains(t, unit.Incomplete.Refs, "aws_s3_bucket_versioning.bucket")
	})

	// The HCL root is evaluated with the values the plan was made with, not its
	// defaults: they choose the instance an index names and the branch a
	// conditional takes.
	t.Run("a plan's variables choose the index and the branch the HCL evaluation follows", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "app"), "main.tf", planVariablesMain)
		inst := planUnitOf(t, root, planVariablesPlan).ByID["aws_instance.i"]
		require.NotNil(t, inst)
		require.Equal(t, tfeval.TypedEdgeMap{
			"aws_subnet":         {"subnet_id": {"aws_subnet.s[1]"}},
			"aws_security_group": {"vpc_security_group_ids": {"aws_security_group.b"}},
		}, inst.Refs, "az = 1 and use_b = true in the plan, 0 and false by default")
		require.Equal(t, tfeval.TypedEdgeMap{"aws_security_group": {"vpc_security_group_ids": {"aws_security_group.a"}}},
			inst.InferredRefs, "the other branch stays possible, as the plan has it")
	})

	// Instances of a for_each module, references through each.key and data
	// source results take the HCL evaluation's edges too.
	t.Run("for_each module instances, each.key and data sources take the HCL edges", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "app"), "main.tf", planForEachMain)
		writeFile(t, filepath.Join(root, "app", "modules", "bucket"), "main.tf", planForEachModule)
		unit := planUnitOf(t, root, planForEachPlan)
		for _, key := range []string{"a", "b"} {
			logging := unit.ByID[`aws_s3_bucket_logging.l["`+key+`"]`]
			require.NotNil(t, logging)
			require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {`aws_s3_bucket.logs["` + key + `"]`}}}, logging.Refs)
			require.Nil(t, logging.InferredRefs)
			module := `module.bucket["` + key + `"]`
			ver := unit.ByID[module+".aws_s3_bucket_versioning.this"]
			require.NotNil(t, ver)
			require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {module + ".aws_s3_bucket.this"}}}, ver.Refs)
		}
		require.NotContains(t, unit.Incomplete.Refs, "aws_s3_bucket_logging.bucket")
		policy := unit.ByID["aws_iam_policy.p"]
		require.NotNil(t, policy)
		require.Equal(t, tfeval.TypedEdgeMap{"data.aws_iam_policy_document": {"policy": {"data.aws_iam_policy_document.p"}}}, policy.Refs)
		require.Nil(t, policy.InferredRefs)
	})

	// A target whose identity the plan knows is not the attribute's known value
	// is never linked, whatever the HCL evaluation says.
	// A count the HCL evaluation cannot know (it depends on a data source read
	// at apply) leaves one unexpanded resource for every instance of the
	// block: its edges hold for each of the plan's instances, and a plain
	// reference to an unexpanded block with a static index names that instance
	// of the plan.
	t.Run("an unexpanded HCL block's edges hold for each plan instance", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "app"), "main.tf", planUnexpandedMain)
		writeFile(t, filepath.Join(root, "app", "modules", "net"), "main.tf", planUnexpandedModule)
		unit := planUnitOf(t, root, planUnexpandedPlan)
		for _, id := range []string{"module.net.aws_network_acl_rule.inbound[0]", "module.net.aws_network_acl_rule.inbound[1]"} {
			rule := unit.ByID[id]
			require.NotNil(t, rule, id)
			require.Equal(t, tfeval.TypedEdgeMap{"aws_network_acl": {"network_acl_id": {"module.net.aws_network_acl.main[0]"}}}, rule.Refs, id)
			require.Nil(t, rule.InferredRefs, id)
		}
		// The HCL evaluation leaves references through count.index and a splat
		// of an unexpanded block open: the plan's candidates stay possible.
		candidates := tfeval.TypedEdgeMap{"aws_subnet": {"subnet_ids": {"module.net.aws_subnet.s[0]", "module.net.aws_subnet.s[1]"}}}
		require.Equal(t, candidates, unit.ByID["module.net.aws_network_acl.main[0]"].InferredRefs)
		require.Nil(t, unit.ByID["module.net.aws_network_acl.main[0]"].Refs)
		require.Equal(t, tfeval.TypedEdgeMap{"aws_subnet": {"subnet_id": {"module.net.aws_subnet.s[0]", "module.net.aws_subnet.s[1]"}}},
			unit.ByID["module.net.aws_route_table_association.a[0]"].InferredRefs)
	})

	// The plan's instances of an unexpanded HCL target: one is confirmed when
	// the reference is plain and names it by a static index or the plan has
	// that block once; several stay possible, as does a reference that is not
	// plain.
	t.Run("an unexpanded HCL target confirms the plan's only instance and keeps several possible", func(t *testing.T) {
		const plan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_subnet.one[0]", "mode": "managed", "type": "aws_subnet", "name": "one", "index": 0, "values": {}},
    {"address": "aws_subnet.two[0]", "mode": "managed", "type": "aws_subnet", "name": "two", "index": 0, "values": {}},
    {"address": "aws_subnet.two[1]", "mode": "managed", "type": "aws_subnet", "name": "two", "index": 1, "values": {}},
    {"address": "aws_instance.i[0]", "mode": "managed", "type": "aws_instance", "name": "i", "index": 0, "values": {}},
    {"address": "aws_instance.i[1]", "mode": "managed", "type": "aws_instance", "name": "i", "index": 1, "values": {}}
  ]}},
  "configuration": {"root_module": {"resources": [
    {"address": "aws_instance.i", "mode": "managed", "type": "aws_instance", "name": "i",
     "expressions": {"subnet_id": {"references": ["aws_subnet.one", "count.index"]},
       "secondary_subnet": {"references": ["aws_subnet.two", "count.index"]},
       "other_subnet": {"references": ["aws_subnet.one", "count.index"]},
       "named_subnet": {"references": ["aws_subnet.two[1].id", "aws_subnet.two[1]", "aws_subnet.two"]}}}
  ]}}
}`
		edges := &hclRootEdges{
			unexpanded: map[string]bool{"aws_instance.i": true, "aws_subnet.one": true, "aws_subnet.two": true},
			resources: map[string]hclResourceEdges{"aws_instance.i": {
				resType: "aws_instance",
				inferred: tfeval.TypedEdgeMap{"aws_subnet": {
					"subnet_id": {"aws_subnet.one"}, "secondary_subnet": {"aws_subnet.two"}, "other_subnet": {"aws_subnet.one"},
					"named_subnet": {"aws_subnet.two"},
				}},
				plainRefs: map[string]map[string]string{
					"subnet_id":        {"aws_subnet.one": ""},
					"secondary_subnet": {"aws_subnet.two": ""},
					"named_subnet":     {"aws_subnet.two": "[1]"},
				},
			}},
		}
		unit, ok := buildSinglePlanScopedUnit(context.Background(), &model.FileMetadata{
			ID: uuid.NewString(), OriginalData: plan, Kind: model.KindTerraformPlan, FilePath: "plan.json",
			LinesOriginalData: scanUtils.SplitLines(plan),
		}, "", func(context.Context, *model.FileMetadata, json.RawMessage, map[string]*tfjson.PlanVariable) *hclRootEdges {
			return edges
		})
		require.True(t, ok)
		for _, id := range []string{"aws_instance.i[0]", "aws_instance.i[1]"} {
			inst := unit.ByID[id]
			require.Equal(t, tfeval.TypedEdgeMap{"aws_subnet": {
				"subnet_id":    {"aws_subnet.one[0]"},
				"named_subnet": {"aws_subnet.two[1]"},
			}}, inst.Refs, id)
			require.Equal(t, tfeval.TypedEdgeMap{"aws_subnet": {
				"secondary_subnet": {"aws_subnet.two[0]", "aws_subnet.two[1]"},
				"other_subnet":     {"aws_subnet.one[0]"},
			}}, inst.InferredRefs, id)
		}
		require.NotContains(t, unit.Incomplete.Refs, "aws_instance.secondary_subnet",
			"the HCL evaluation tells the reference is to that block: it is no longer open")
	})

	t.Run("the HCL evaluation never links a target the plan's value contradicts", func(t *testing.T) {
		const plan = `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a", "values": {"bucket": "bucket-a"}},
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {"bucket": "bucket-b"}},
    {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p", "values": {"bucket": "bucket-b", "policy": "{}"}}
  ]}},
  "configuration": {"root_module": {"resources": [
    {"address": "aws_s3_bucket_policy.p", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "p",
     "expressions": {"bucket": {"references": ["var.use_b", "aws_s3_bucket.b.bucket", "aws_s3_bucket.b", "aws_s3_bucket.a.bucket", "aws_s3_bucket.a"]},
       "policy": {"constant_value": "{}"}}}
  ]}}
}`
		merged := func(hclTarget string) *engine.ScopedResource {
			edges := &hclRootEdges{resources: map[string]hclResourceEdges{"aws_s3_bucket_policy.p": {
				resType: "aws_s3_bucket_policy", refs: tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {hclTarget}}},
			}}}
			unit, ok := buildSinglePlanScopedUnit(context.Background(), &model.FileMetadata{
				ID: uuid.NewString(), OriginalData: plan, Kind: model.KindTerraformPlan, FilePath: "plan.json",
				LinesOriginalData: scanUtils.SplitLines(plan),
			}, "", func(context.Context, *model.FileMetadata, json.RawMessage, map[string]*tfjson.PlanVariable) *hclRootEdges {
				return edges
			})
			require.True(t, ok)
			return unit.ByID["aws_s3_bucket_policy.p"]
		}
		contradicted := merged("aws_s3_bucket.a")
		require.Nil(t, contradicted.Refs)
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.b"}}}, contradicted.InferredRefs)
		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.b"}}}, merged("aws_s3_bucket.b").Refs)
	})

	// A module the scan did not download leaves the HCL references into it
	// open: the root still builds on its HCL for its own resources, and an
	// attribute that goes through the module keeps the plan's edges.
	t.Run("a root calling a module the scan does not have builds on its HCL for its own resources", func(t *testing.T) {
		root := t.TempDir()
		writePlanOnHCLFixture(t, root, "app")
		writeFile(t, filepath.Join(root, "app"), "remote.tf", planRemoteModuleHCL)
		plan := planWithRemoteModule(t)
		unit := planUnitOf(t, root, plan)

		require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.main"}}},
			unit.ByID["aws_s3_bucket_public_access_block.main"].Refs, "the root's own resources take the HCL edges")
		viaModule := unit.ByID["aws_s3_bucket_policy.via_module"]
		require.NotNil(t, viaModule)
		alone := planUnitOf(t, t.TempDir(), plan).ByID["aws_s3_bucket_policy.via_module"]
		require.NotNil(t, alone.InferredRefs, "the plan links the policy through the module's output")
		require.Equal(t, alone.Refs, viaModule.Refs)
		require.Equal(t, alone.InferredRefs, viaModule.InferredRefs, "the edge through the module stays the plan's")
	})

	// A plan whose root is missing, ambiguous or not declared by any HCL root of
	// the scan keeps its plan-only edges. Each case checks the plan resolves
	// once that cause is removed.
	t.Run("a plan whose HCL root does not resolve keeps its plan-only edges", func(t *testing.T) {
		withoutConfiguration := func(t *testing.T) string {
			var plan map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(planOnHCLPlan), &plan))
			delete(plan, "configuration")
			raw, err := json.Marshal(plan)
			require.NoError(t, err)
			return string(raw)
		}
		for _, tc := range []struct {
			name string
			// setup writes the scan's HCL under root and returns the plan; undo
			// removes the cause, so the same plan resolves.
			setup func(t *testing.T, root string) string
			undo  func(t *testing.T, root string) string
		}{
			{
				name: "no configuration",
				setup: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					return withoutConfiguration(t)
				},
				undo: func(*testing.T, string) string { return planOnHCLPlan },
			},
			{
				name: "two HCL roots match the plan equally well",
				setup: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					writePlanOnHCLFixture(t, root, "copy")
					return planOnHCLPlan
				},
				undo: func(t *testing.T, root string) string {
					require.NoError(t, os.RemoveAll(filepath.Join(root, "copy")))
					return planOnHCLPlan
				},
			},
			{
				name: "the plan declares a resource the root does not",
				setup: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					var plan map[string]any
					require.NoError(t, json.Unmarshal([]byte(planOnHCLPlan), &plan))
					rootModule := plan["configuration"].(map[string]any)["root_module"].(map[string]any)
					rootModule["resources"] = append(rootModule["resources"].([]any), map[string]any{
						"address": "aws_s3_bucket.extra", "mode": "managed", "type": "aws_s3_bucket", "name": "extra",
					})
					raw, err := json.Marshal(plan)
					require.NoError(t, err)
					return string(raw)
				},
				undo: func(*testing.T, string) string { return planOnHCLPlan },
			},
			{
				name: "the root declares a resource twice",
				setup: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					writeFile(t, filepath.Join(root, "app"), "duplicate.tf", `resource "aws_s3_bucket" "main" { bucket = "other" }`)
					return planOnHCLPlan
				},
				undo: func(t *testing.T, root string) string {
					require.NoError(t, os.Remove(filepath.Join(root, "app", "duplicate.tf")))
					return planOnHCLPlan
				},
			},
			{
				name: "a configuration file of the root fails to parse",
				setup: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					writeFile(t, filepath.Join(root, "app"), "broken.tf", `resource "aws_s3_bucket" "broken" {`)
					return planOnHCLPlan
				},
				undo: func(t *testing.T, root string) string {
					require.NoError(t, os.Remove(filepath.Join(root, "app", "broken.tf")))
					return planOnHCLPlan
				},
			},
			{
				name: "no HCL root declares the plan's resources",
				setup: func(t *testing.T, root string) string {
					writeFile(t, filepath.Join(root, "other"), "main.tf", `resource "aws_s3_bucket" "other" { bucket = "other" }`)
					return planOnHCLPlan
				},
				undo: func(t *testing.T, root string) string {
					writePlanOnHCLFixture(t, root, "app")
					return planOnHCLPlan
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				plan := tc.setup(t, root)
				require.Equal(t, planUnitEdges(planUnitOf(t, t.TempDir(), plan)), planUnitEdges(planUnitOf(t, root, plan)),
					"the plan has the edges it has when scanned without HCL")

				plan = tc.undo(t, root)
				pab := planUnitOf(t, root, plan).ByID["aws_s3_bucket_public_access_block.main"]
				require.NotNil(t, pab)
				require.Equal(t, tfeval.TypedEdgeMap{"aws_s3_bucket": {"bucket": {"aws_s3_bucket.main"}}}, pab.Refs,
					"the plan resolves once the cause is removed")
			})
		}
	})
}

// planOnHCLMain is an HCL root; planOnHCLPlan is its plan, made with
// prefix = "prod", archive = false and pick = 1.
const planOnHCLMain = `variable "prefix" {
  default = "hcl"
}

variable "archive" {
  default = true
}

variable "pick" {}

resource "aws_s3_bucket" "main" {
  bucket = "${var.prefix}-main"
}

resource "aws_s3_bucket_public_access_block" "main" {
  bucket            = aws_s3_bucket.main.id
  block_public_acls = false
}

resource "aws_s3_bucket" "logs" {
  count  = 2
  bucket = "${var.prefix}-logs-${count.index}"
}

resource "aws_s3_bucket_versioning" "logs" {
  count  = 2
  bucket = aws_s3_bucket.logs[count.index].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "fixed" {
  bucket = aws_s3_bucket.logs[0].id
  policy = "{}"
}

resource "aws_s3_bucket_policy" "picked" {
  bucket = element(aws_s3_bucket.logs[*].id, var.pick)
  policy = "{}"
}

resource "aws_s3_bucket" "archive" {
  count  = var.archive ? 1 : 0
  bucket = "${var.prefix}-archive"
}

resource "aws_s3_bucket_public_access_block" "archive" {
  count             = var.archive ? 1 : 0
  bucket            = aws_s3_bucket.archive[0].id
  block_public_acls = false
}
`

const planOnHCLPlan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main", "values": {"bucket": "prod-main"}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main", "values": {"block_public_acls": false}},
    {"address": "aws_s3_bucket.logs[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "logs", "index": 0, "values": {"bucket": "prod-logs-0"}},
    {"address": "aws_s3_bucket.logs[1]", "mode": "managed", "type": "aws_s3_bucket", "name": "logs", "index": 1, "values": {"bucket": "prod-logs-1"}},
    {"address": "aws_s3_bucket_versioning.logs[0]", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "logs", "index": 0, "values": {"versioning_configuration": [{"status": "Enabled"}]}},
    {"address": "aws_s3_bucket_versioning.logs[1]", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "logs", "index": 1, "values": {"versioning_configuration": [{"status": "Enabled"}]}},
    {"address": "aws_s3_bucket_policy.fixed", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "fixed", "values": {"policy": "{}"}},
    {"address": "aws_s3_bucket_policy.picked", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "picked", "values": {"policy": "{}"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main", "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}},
    {"address": "aws_s3_bucket.logs[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "logs", "index": 0, "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_s3_bucket.logs[1]", "mode": "managed", "type": "aws_s3_bucket", "name": "logs", "index": 1, "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_s3_bucket_versioning.logs[0]", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "logs", "index": 0, "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}},
    {"address": "aws_s3_bucket_versioning.logs[1]", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "logs", "index": 1, "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}},
    {"address": "aws_s3_bucket_policy.fixed", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "fixed", "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}},
    {"address": "aws_s3_bucket_policy.picked", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "picked", "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}}
  ],
  "configuration": {"root_module": {
    "variables": {"prefix": {"default": "hcl"}, "archive": {"default": true}, "pick": {}},
    "resources": [
      {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main",
       "expressions": {"bucket": {"references": ["var.prefix"]}}},
      {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.main.id", "aws_s3_bucket.main"]}, "block_public_acls": {"constant_value": false}}},
      {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
       "expressions": {"bucket": {"references": ["var.prefix", "count.index"]}}, "count_expression": {"constant_value": 2}},
      {"address": "aws_s3_bucket_versioning.logs", "mode": "managed", "type": "aws_s3_bucket_versioning", "name": "logs",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.logs", "count.index"]},
         "versioning_configuration": [{"status": {"constant_value": "Enabled"}}]}, "count_expression": {"constant_value": 2}},
      {"address": "aws_s3_bucket_policy.fixed", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "fixed",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.logs[0].id", "aws_s3_bucket.logs[0]", "aws_s3_bucket.logs"]}, "policy": {"constant_value": "{}"}}},
      {"address": "aws_s3_bucket_policy.picked", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "picked",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.logs", "var.pick"]}, "policy": {"constant_value": "{}"}}},
      {"address": "aws_s3_bucket.archive", "mode": "managed", "type": "aws_s3_bucket", "name": "archive",
       "expressions": {"bucket": {"references": ["var.prefix"]}}, "count_expression": {"references": ["var.archive"]}},
      {"address": "aws_s3_bucket_public_access_block.archive", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "archive",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.archive[0].id", "aws_s3_bucket.archive[0]", "aws_s3_bucket.archive"]}, "block_public_acls": {"constant_value": false}},
       "count_expression": {"references": ["var.archive"]}}
    ]
  }}
}`

// planVariablesMain is an HCL root whose defaults pick aws_subnet.s[0] and
// aws_security_group.a; planVariablesPlan is its plan, made with az = 1 and
// use_b = true.
const planVariablesMain = `variable "az" {
  default = 0
}

variable "use_b" {
  default = false
}

resource "aws_subnet" "s" {
  count      = 2
  cidr_block = "10.0.${count.index}.0/24"
}

resource "aws_security_group" "a" {
  name = "a"
}

resource "aws_security_group" "b" {
  name = "b"
}

resource "aws_instance" "i" {
  ami                    = "ami-1"
  subnet_id              = aws_subnet.s[var.az].id
  vpc_security_group_ids = [var.use_b ? aws_security_group.b.id : aws_security_group.a.id]
}
`

const planVariablesPlan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "variables": {"az": {"value": 1}, "use_b": {"value": true}},
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_subnet.s[0]", "mode": "managed", "type": "aws_subnet", "name": "s", "index": 0, "values": {"cidr_block": "10.0.0.0/24"}},
    {"address": "aws_subnet.s[1]", "mode": "managed", "type": "aws_subnet", "name": "s", "index": 1, "values": {"cidr_block": "10.0.1.0/24"}},
    {"address": "aws_security_group.a", "mode": "managed", "type": "aws_security_group", "name": "a", "values": {"name": "a"}},
    {"address": "aws_security_group.b", "mode": "managed", "type": "aws_security_group", "name": "b", "values": {"name": "b"}},
    {"address": "aws_instance.i", "mode": "managed", "type": "aws_instance", "name": "i", "values": {"ami": "ami-1"}}
  ]}},
  "resource_changes": [
    {"address": "aws_subnet.s[0]", "mode": "managed", "type": "aws_subnet", "name": "s", "index": 0, "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_subnet.s[1]", "mode": "managed", "type": "aws_subnet", "name": "s", "index": 1, "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_security_group.a", "mode": "managed", "type": "aws_security_group", "name": "a", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_security_group.b", "mode": "managed", "type": "aws_security_group", "name": "b", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_instance.i", "mode": "managed", "type": "aws_instance", "name": "i", "change": {"actions": ["create"], "after_unknown": {"id": true, "subnet_id": true, "vpc_security_group_ids": true}}}
  ],
  "configuration": {"root_module": {
    "variables": {"az": {"default": 0}, "use_b": {"default": false}},
    "resources": [
      {"address": "aws_subnet.s", "mode": "managed", "type": "aws_subnet", "name": "s",
       "expressions": {"cidr_block": {"references": ["count.index"]}}, "count_expression": {"constant_value": 2}},
      {"address": "aws_security_group.a", "mode": "managed", "type": "aws_security_group", "name": "a", "expressions": {"name": {"constant_value": "a"}}},
      {"address": "aws_security_group.b", "mode": "managed", "type": "aws_security_group", "name": "b", "expressions": {"name": {"constant_value": "b"}}},
      {"address": "aws_instance.i", "mode": "managed", "type": "aws_instance", "name": "i",
       "expressions": {"ami": {"constant_value": "ami-1"},
         "subnet_id": {"references": ["aws_subnet.s", "var.az"]},
         "vpc_security_group_ids": {"references": ["var.use_b", "aws_security_group.b.id", "aws_security_group.b", "aws_security_group.a.id", "aws_security_group.a"]}}}
    ]
  }}
}`

// planForEachMain is an HCL root calling planForEachModule with for_each, and
// planForEachPlan its plan.
const planForEachMain = `module "bucket" {
  source   = "./modules/bucket"
  for_each = toset(["a", "b"])
  name     = each.key
}

resource "aws_s3_bucket" "logs" {
  for_each = toset(["a", "b"])
  bucket   = "logs-${each.key}"
}

resource "aws_s3_bucket_logging" "l" {
  for_each      = toset(["a", "b"])
  bucket        = aws_s3_bucket.logs[each.key].id
  target_bucket = "central"
}

data "aws_iam_policy_document" "p" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "p" {
  name   = "p"
  policy = data.aws_iam_policy_document.p.json
}
`

const planForEachModule = `variable "name" {}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
  }
}
`

// planUnexpandedMain calls planUnexpandedModule, whose counts depend on a
// data source the HCL evaluation cannot read; planUnexpandedPlan is its plan,
// with two availability zones.
const planUnexpandedMain = `module "net" {
  source = "./modules/net"
}
`

const planUnexpandedModule = `data "aws_availability_zones" "available" {}

resource "aws_network_acl" "main" {
  count      = length(data.aws_availability_zones.available.names) > 0 ? 1 : 0
  vpc_id     = "vpc-1"
  subnet_ids = aws_subnet.s[*].id
}

resource "aws_network_acl_rule" "inbound" {
  count          = length(data.aws_availability_zones.available.names)
  network_acl_id = aws_network_acl.main[0].id
  rule_number    = 100 + count.index
}

resource "aws_subnet" "s" {
  count      = length(data.aws_availability_zones.available.names)
  cidr_block = "10.0.${count.index}.0/24"
}

resource "aws_route_table_association" "a" {
  count     = length(data.aws_availability_zones.available.names)
  subnet_id = aws_subnet.s[count.index].id
}
`

const planUnexpandedPlan = `{
 "format_version": "1.2",
 "terraform_version": "1.9.0",
 "planned_values": {
  "root_module": {
   "child_modules": [
    {
     "address": "module.net",
     "resources": [
      {
       "address": "module.net.data.aws_availability_zones.available",
       "mode": "data",
       "type": "aws_availability_zones",
       "name": "available",
       "values": {
        "names": [
         "eu-west-1a",
         "eu-west-1b"
        ]
       }
      },
      {
       "address": "module.net.aws_network_acl.main[0]",
       "mode": "managed",
       "type": "aws_network_acl",
       "name": "main",
       "values": {
        "vpc_id": "vpc-1"
       },
       "index": 0
      },
      {
       "address": "module.net.aws_network_acl_rule.inbound[0]",
       "mode": "managed",
       "type": "aws_network_acl_rule",
       "name": "inbound",
       "values": {
        "rule_number": 100
       },
       "index": 0
      },
      {
       "address": "module.net.aws_subnet.s[0]",
       "mode": "managed",
       "type": "aws_subnet",
       "name": "s",
       "values": {
        "cidr_block": "10.0.0.0/24"
       },
       "index": 0
      },
      {
       "address": "module.net.aws_route_table_association.a[0]",
       "mode": "managed",
       "type": "aws_route_table_association",
       "name": "a",
       "values": {},
       "index": 0
      },
      {
       "address": "module.net.aws_network_acl_rule.inbound[1]",
       "mode": "managed",
       "type": "aws_network_acl_rule",
       "name": "inbound",
       "values": {
        "rule_number": 101
       },
       "index": 1
      },
      {
       "address": "module.net.aws_subnet.s[1]",
       "mode": "managed",
       "type": "aws_subnet",
       "name": "s",
       "values": {
        "cidr_block": "10.0.1.0/24"
       },
       "index": 1
      },
      {
       "address": "module.net.aws_route_table_association.a[1]",
       "mode": "managed",
       "type": "aws_route_table_association",
       "name": "a",
       "values": {},
       "index": 1
      }
     ]
    }
   ]
  }
 },
 "resource_changes": [
  {
   "address": "module.net.aws_network_acl.main[0]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_network_acl",
   "name": "main",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "subnet_ids": true
    }
   },
   "index": 0
  },
  {
   "address": "module.net.aws_network_acl_rule.inbound[0]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_network_acl_rule",
   "name": "inbound",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "network_acl_id": true
    }
   },
   "index": 0
  },
  {
   "address": "module.net.aws_subnet.s[0]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_subnet",
   "name": "s",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "index": 0
  },
  {
   "address": "module.net.aws_route_table_association.a[0]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_route_table_association",
   "name": "a",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "subnet_id": true
    }
   },
   "index": 0
  },
  {
   "address": "module.net.aws_network_acl_rule.inbound[1]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_network_acl_rule",
   "name": "inbound",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "network_acl_id": true
    }
   },
   "index": 1
  },
  {
   "address": "module.net.aws_subnet.s[1]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_subnet",
   "name": "s",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "index": 1
  },
  {
   "address": "module.net.aws_route_table_association.a[1]",
   "module_address": "module.net",
   "mode": "managed",
   "type": "aws_route_table_association",
   "name": "a",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "subnet_id": true
    }
   },
   "index": 1
  }
 ],
 "configuration": {
  "root_module": {
   "module_calls": {
    "net": {
     "source": "./modules/net",
     "module": {
      "resources": [
       {
        "address": "data.aws_availability_zones.available",
        "mode": "data",
        "type": "aws_availability_zones",
        "name": "available"
       },
       {
        "address": "aws_network_acl.main",
        "mode": "managed",
        "type": "aws_network_acl",
        "name": "main",
        "expressions": {
         "vpc_id": {
          "constant_value": "vpc-1"
         },
         "subnet_ids": {
          "references": [
           "aws_subnet.s"
          ]
         }
        },
        "count_expression": {
         "references": [
          "data.aws_availability_zones.available.names",
          "data.aws_availability_zones.available"
         ]
        }
       },
       {
        "address": "aws_network_acl_rule.inbound",
        "mode": "managed",
        "type": "aws_network_acl_rule",
        "name": "inbound",
        "expressions": {
         "network_acl_id": {
          "references": [
           "aws_network_acl.main[0].id",
           "aws_network_acl.main[0]",
           "aws_network_acl.main"
          ]
         },
         "rule_number": {
          "references": [
           "count.index"
          ]
         }
        },
        "count_expression": {
         "references": [
          "data.aws_availability_zones.available.names",
          "data.aws_availability_zones.available"
         ]
        }
       },
       {
        "address": "aws_subnet.s",
        "mode": "managed",
        "type": "aws_subnet",
        "name": "s",
        "expressions": {
         "cidr_block": {
          "references": [
           "count.index"
          ]
         }
        },
        "count_expression": {
         "references": [
          "data.aws_availability_zones.available.names",
          "data.aws_availability_zones.available"
         ]
        }
       },
       {
        "address": "aws_route_table_association.a",
        "mode": "managed",
        "type": "aws_route_table_association",
        "name": "a",
        "expressions": {
         "subnet_id": {
          "references": [
           "aws_subnet.s",
           "count.index"
          ]
         }
        },
        "count_expression": {
         "references": [
          "data.aws_availability_zones.available.names",
          "data.aws_availability_zones.available"
         ]
        }
       }
      ]
     }
    }
   }
  }
 }
}`

const planForEachPlan = `{
 "format_version": "1.2",
 "terraform_version": "1.9.0",
 "planned_values": {
  "root_module": {
   "resources": [
    {
     "address": "aws_s3_bucket.logs[\"a\"]",
     "mode": "managed",
     "type": "aws_s3_bucket",
     "name": "logs",
     "values": {
      "bucket": "logs-a"
     },
     "index": "a"
    },
    {
     "address": "aws_s3_bucket.logs[\"b\"]",
     "mode": "managed",
     "type": "aws_s3_bucket",
     "name": "logs",
     "values": {
      "bucket": "logs-b"
     },
     "index": "b"
    },
    {
     "address": "aws_s3_bucket_logging.l[\"a\"]",
     "mode": "managed",
     "type": "aws_s3_bucket_logging",
     "name": "l",
     "values": {
      "target_bucket": "central"
     },
     "index": "a"
    },
    {
     "address": "aws_s3_bucket_logging.l[\"b\"]",
     "mode": "managed",
     "type": "aws_s3_bucket_logging",
     "name": "l",
     "values": {
      "target_bucket": "central"
     },
     "index": "b"
    },
    {
     "address": "aws_iam_policy.p",
     "mode": "managed",
     "type": "aws_iam_policy",
     "name": "p",
     "values": {
      "name": "p"
     }
    }
   ],
   "child_modules": [
    {
     "address": "module.bucket[\"a\"]",
     "resources": [
      {
       "address": "module.bucket[\"a\"].aws_s3_bucket.this",
       "mode": "managed",
       "type": "aws_s3_bucket",
       "name": "this",
       "values": {
        "bucket": "a"
       }
      },
      {
       "address": "module.bucket[\"a\"].aws_s3_bucket_versioning.this",
       "mode": "managed",
       "type": "aws_s3_bucket_versioning",
       "name": "this",
       "values": {
        "versioning_configuration": [
         {
          "status": "Enabled"
         }
        ]
       }
      }
     ]
    },
    {
     "address": "module.bucket[\"b\"]",
     "resources": [
      {
       "address": "module.bucket[\"b\"].aws_s3_bucket.this",
       "mode": "managed",
       "type": "aws_s3_bucket",
       "name": "this",
       "values": {
        "bucket": "b"
       }
      },
      {
       "address": "module.bucket[\"b\"].aws_s3_bucket_versioning.this",
       "mode": "managed",
       "type": "aws_s3_bucket_versioning",
       "name": "this",
       "values": {
        "versioning_configuration": [
         {
          "status": "Enabled"
         }
        ]
       }
      }
     ]
    }
   ]
  }
 },
 "resource_changes": [
  {
   "address": "aws_s3_bucket.logs[\"a\"]",
   "mode": "managed",
   "type": "aws_s3_bucket",
   "name": "logs",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "index": "a"
  },
  {
   "address": "aws_s3_bucket.logs[\"b\"]",
   "mode": "managed",
   "type": "aws_s3_bucket",
   "name": "logs",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "index": "b"
  },
  {
   "address": "aws_s3_bucket_logging.l[\"a\"]",
   "mode": "managed",
   "type": "aws_s3_bucket_logging",
   "name": "l",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "bucket": true
    }
   },
   "index": "a"
  },
  {
   "address": "aws_s3_bucket_logging.l[\"b\"]",
   "mode": "managed",
   "type": "aws_s3_bucket_logging",
   "name": "l",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "bucket": true
    }
   },
   "index": "b"
  },
  {
   "address": "aws_iam_policy.p",
   "mode": "managed",
   "type": "aws_iam_policy",
   "name": "p",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "policy": true
    }
   }
  },
  {
   "address": "data.aws_iam_policy_document.p",
   "mode": "data",
   "type": "aws_iam_policy_document",
   "name": "p",
   "change": {
    "actions": [
     "read"
    ],
    "after_unknown": {
     "id": true,
     "json": true
    }
   }
  },
  {
   "address": "module.bucket[\"a\"].aws_s3_bucket.this",
   "mode": "managed",
   "type": "aws_s3_bucket",
   "name": "this",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "module_address": "module.bucket[\"a\"]"
  },
  {
   "address": "module.bucket[\"a\"].aws_s3_bucket_versioning.this",
   "mode": "managed",
   "type": "aws_s3_bucket_versioning",
   "name": "this",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "bucket": true
    }
   },
   "module_address": "module.bucket[\"a\"]"
  },
  {
   "address": "module.bucket[\"b\"].aws_s3_bucket.this",
   "mode": "managed",
   "type": "aws_s3_bucket",
   "name": "this",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true
    }
   },
   "module_address": "module.bucket[\"b\"]"
  },
  {
   "address": "module.bucket[\"b\"].aws_s3_bucket_versioning.this",
   "mode": "managed",
   "type": "aws_s3_bucket_versioning",
   "name": "this",
   "change": {
    "actions": [
     "create"
    ],
    "after_unknown": {
     "id": true,
     "bucket": true
    }
   },
   "module_address": "module.bucket[\"b\"]"
  }
 ],
 "configuration": {
  "root_module": {
   "resources": [
    {
     "address": "aws_s3_bucket.logs",
     "mode": "managed",
     "type": "aws_s3_bucket",
     "name": "logs",
     "expressions": {
      "bucket": {
       "references": [
        "each.key"
       ]
      }
     },
     "for_each_expression": {
      "constant_value": [
       "a",
       "b"
      ]
     }
    },
    {
     "address": "aws_s3_bucket_logging.l",
     "mode": "managed",
     "type": "aws_s3_bucket_logging",
     "name": "l",
     "expressions": {
      "bucket": {
       "references": [
        "aws_s3_bucket.logs",
        "each.key"
       ]
      },
      "target_bucket": {
       "constant_value": "central"
      }
     },
     "for_each_expression": {
      "constant_value": [
       "a",
       "b"
      ]
     }
    },
    {
     "address": "data.aws_iam_policy_document.p",
     "mode": "data",
     "type": "aws_iam_policy_document",
     "name": "p",
     "expressions": {
      "statement": [
       {
        "actions": {
         "constant_value": [
          "s3:GetObject"
         ]
        },
        "resources": {
         "constant_value": [
          "*"
         ]
        }
       }
      ]
     }
    },
    {
     "address": "aws_iam_policy.p",
     "mode": "managed",
     "type": "aws_iam_policy",
     "name": "p",
     "expressions": {
      "name": {
       "constant_value": "p"
      },
      "policy": {
       "references": [
        "data.aws_iam_policy_document.p.json",
        "data.aws_iam_policy_document.p"
       ]
      }
     }
    }
   ],
   "module_calls": {
    "bucket": {
     "source": "./modules/bucket",
     "for_each_expression": {
      "constant_value": [
       "a",
       "b"
      ]
     },
     "expressions": {
      "name": {
       "references": [
        "each.key"
       ]
      }
     },
     "module": {
      "variables": {
       "name": {}
      },
      "resources": [
       {
        "address": "aws_s3_bucket.this",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "this",
        "expressions": {
         "bucket": {
          "references": [
           "var.name"
          ]
         }
        }
       },
       {
        "address": "aws_s3_bucket_versioning.this",
        "mode": "managed",
        "type": "aws_s3_bucket_versioning",
        "name": "this",
        "expressions": {
         "bucket": {
          "references": [
           "aws_s3_bucket.this.id",
           "aws_s3_bucket.this"
          ]
         },
         "versioning_configuration": [
          {
           "status": {
            "constant_value": "Enabled"
           }
          }
         ]
        }
       }
      ]
     }
    }
   }
  }
 }
}`

// planRemoteModuleHCL calls a registry module the scan does not download,
// and reads one of its outputs.
const planRemoteModuleHCL = `module "remote" {
  source = "example/remote/aws"
  bucket = aws_s3_bucket.main.id
}

resource "aws_s3_bucket_policy" "via_module" {
  bucket = module.remote.bucket_id
  policy = "{}"
}
`

// planWithRemoteModule returns planOnHCLPlan with the module and the policy
// planRemoteModuleHCL adds, as a plan made with the module downloaded shows
// them.
func planWithRemoteModule(t *testing.T) string {
	t.Helper()
	var plan map[string]any
	require.NoError(t, json.Unmarshal([]byte(planOnHCLPlan), &plan))
	planned := plan["planned_values"].(map[string]any)["root_module"].(map[string]any)
	planned["resources"] = append(planned["resources"].([]any), map[string]any{
		"address": "aws_s3_bucket_policy.via_module", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "via_module",
		"values": map[string]any{"policy": "{}"},
	})
	planned["child_modules"] = []any{map[string]any{"address": "module.remote", "resources": []any{map[string]any{
		"address": "module.remote.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
		"values": map[string]any{},
	}}}}
	plan["resource_changes"] = append(plan["resource_changes"].([]any),
		map[string]any{"address": "aws_s3_bucket_policy.via_module", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "via_module",
			"change": map[string]any{"actions": []any{"create"}, "after_unknown": map[string]any{"bucket": true, "id": true}}},
		map[string]any{"address": "module.remote.aws_s3_bucket.this", "module_address": "module.remote", "mode": "managed",
			"type": "aws_s3_bucket", "name": "this",
			"change": map[string]any{"actions": []any{"create"}, "after_unknown": map[string]any{"bucket": true, "id": true}}},
	)
	rootModule := plan["configuration"].(map[string]any)["root_module"].(map[string]any)
	rootModule["resources"] = append(rootModule["resources"].([]any), map[string]any{
		"address": "aws_s3_bucket_policy.via_module", "mode": "managed", "type": "aws_s3_bucket_policy", "name": "via_module",
		"expressions": map[string]any{
			"bucket": map[string]any{"references": []any{"module.remote.bucket_id", "module.remote"}},
			"policy": map[string]any{"constant_value": "{}"},
		},
	})
	rootModule["module_calls"] = map[string]any{"remote": map[string]any{
		"source":      "example/remote/aws",
		"expressions": map[string]any{"bucket": map[string]any{"references": []any{"aws_s3_bucket.main.id", "aws_s3_bucket.main"}}},
		"module": map[string]any{
			"variables": map[string]any{"bucket": map[string]any{}},
			"resources": []any{map[string]any{
				"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
				"expressions": map[string]any{"bucket": map[string]any{"references": []any{"var.bucket"}}},
			}},
			"outputs": map[string]any{"bucket_id": map[string]any{
				"expression": map[string]any{"references": []any{"aws_s3_bucket.this.id", "aws_s3_bucket.this"}},
			}},
		},
	}}
	raw, err := json.Marshal(plan)
	require.NoError(t, err)
	return string(raw)
}

// writePlanOnHCLFixture writes planOnHCLMain as the root dir of root.
func writePlanOnHCLFixture(t *testing.T, root, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(root, dir), "main.tf", planOnHCLMain)
}

// planOnHCLFiles parses the .tf files under root and adds plan, written to
// root/plans/app.tfplan.json. A file named broken.tf, which does not parse, is
// left out, as the scan leaves out a file it cannot parse; the evaluation
// still reads it from disk.
func planOnHCLFiles(t *testing.T, root, plan string) model.FileMetadatas {
	t.Helper()
	planPath := writeFile(t, filepath.Join(root, "plans"), "app.tfplan.json", plan)
	var files model.FileMetadatas
	require.NoError(t, filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".tf") && filepath.Base(p) != "broken.tf" {
			files = append(files, parseTerraform(t, p)...)
		}
		return err
	}))
	return append(files, &model.FileMetadata{
		ID: uuid.NewString(), ScanID: "test", OriginalData: plan, Kind: model.KindTerraformPlan,
		FilePath: planPath, LinesOriginalData: scanUtils.SplitLines(plan),
	})
}

// planUnitOf returns the scoped unit the orchestrator builds for plan, scanned
// with the HCL under root (see planOnHCLFiles).
func planUnitOf(t *testing.T, root, plan string) *engine.ScopedUnit {
	t.Helper()
	files := planOnHCLFiles(t, root, plan)
	evalPlan, err := NewOrchestrator().PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files: files, Platforms: []string{"Terraform"}, RepoPath: root, FS: vfs.DiskFS{}, NeedsScoped: true,
	})
	require.NoError(t, err)
	var unit *engine.ScopedUnit
	require.NoError(t, evalPlan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		if u.ID == "plans/app.tfplan.json" {
			unit = u
		}
		return nil
	}))
	require.NotNil(t, unit, "the plan has a unit")
	return unit
}

// planUnitEdges returns the edges of each resource of unit, and its
// incomplete.refs under "".
func planUnitEdges(unit *engine.ScopedUnit) map[string][]tfeval.TypedEdgeMap {
	out := map[string][]tfeval.TypedEdgeMap{"": {{"incomplete.refs": {"": slices.Sorted(maps.Keys(unit.Incomplete.Refs))}}}}
	for id, r := range unit.ByID {
		out[id] = []tfeval.TypedEdgeMap{r.Refs, r.InferredRefs, r.ReferencedBy, r.InferredReferencedBy}
	}
	return out
}

// TestScopedDifferential_TerraformOracle (A1):
// Uses real `terraform init -backend=false` -> `terraform plan` ->
// `terraform show -json` as the oracle across a vendored corpus of real module
// patterns (mirroring VPC, S3, IAM, EKS, RDS, GCP, and Azure module layouts:
// nested child modules, count, for_each, disabled count=0 / for_each={},
// cross-module inputs/outputs, locals, and unknown apply-time outputs) and
// asserts HCL projection == Plan JSON projection on:
//   - resource address set (including instance keys & module prefixes)
//   - forward & reverse reference edges (confirmed vs possible)
//   - known attribute values
//   - unknown masks on configured expressions
func TestScopedDifferential_TerraformOracle(t *testing.T) {
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform binary not installed in PATH; cannot run A1 differential oracle")
	}

	corpus := []struct {
		name  string
		files map[string]string
		vars  map[string]string
	}{
		{
			name: "vpc_style_nested_modules_and_count",
			files: map[string]string{
				"main.tf": `
variable "env" {
  type    = string
  default = "prod"
}

module "vpc" {
  source       = "./modules/vpc"
  env          = var.env
  subnet_count = 2
}

module "disabled_nat" {
  count  = 0
  source = "./modules/vpc"
  env    = var.env
}

resource "terraform_data" "app" {
  input = {
    env    = var.env
    vpc_id = module.vpc.vpc_id
  }
}
`,
				"modules/vpc/main.tf": `
variable "env" {
  type = string
}
variable "subnet_count" {
  type    = number
  default = 1
}

resource "terraform_data" "network" {
  input = {
    cidr = "10.0.0.0/16"
    env  = var.env
  }
}

resource "terraform_data" "subnet" {
  count = var.subnet_count
  input = {
    index   = count.index
    network = terraform_data.network.id
  }
}

output "vpc_id" {
  value = terraform_data.network.id
}
`,
			},
		},
		{
			name: "s3_iam_eks_rds_style_for_each_and_cross_refs",
			files: map[string]string{
				"main.tf": `
locals {
  buckets = toset(["logs", "data.eu"])
}

module "storage" {
  for_each    = local.buckets
  source      = "./modules/bucket"
  bucket_name = each.key
}

module "empty_foreach" {
  for_each    = toset([])
  source      = "./modules/bucket"
  bucket_name = each.key
}

resource "terraform_data" "iam_role" {
  input = {
    name = "app-role"
  }
}

resource "terraform_data" "policy_attachment" {
  input = {
    role_id    = terraform_data.iam_role.id
    logs_id    = module.storage["logs"].bucket_id
    data_eu_id = module.storage["data.eu"].bucket_id
  }
}
`,
				"modules/bucket/main.tf": `
variable "bucket_name" {
  type = string
}

resource "terraform_data" "bucket" {
  input = {
    name       = var.bucket_name
    versioning = true
  }
}

resource "terraform_data" "encryption" {
  input = {
    bucket_id = terraform_data.bucket.id
    algorithm = "AES256"
  }
}

output "bucket_id" {
  value = terraform_data.bucket.id
}
`,
			},
		},
		{
			name: "gcp_azure_style_multi_level_modules_and_unknowns",
			files: map[string]string{
				"main.tf": `
variable "project_name" {
  type    = string
  default = "core-platform"
}

module "project" {
  source       = "./modules/project"
  project_name = var.project_name
}

resource "terraform_data" "cluster" {
  input = {
    project    = var.project_name
    network_id = module.project.network_id
    tier       = "standard"
  }
}
`,
				"modules/project/main.tf": `
variable "project_name" {
  type = string
}

module "net" {
  source = "../net"
  owner  = var.project_name
}

output "network_id" {
  value = module.net.id
}
`,
				"modules/net/main.tf": `
variable "owner" {
  type = string
}

resource "terraform_data" "vnet" {
  input = {
    owner = var.owner
    https = true
  }
}

output "id" {
  value = terraform_data.vnet.id
}
`,
			},
		},
	}

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			var tfPaths []string
			for rel, content := range tc.files {
				full := filepath.Join(root, filepath.FromSlash(rel))
				require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
				require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
				if strings.HasSuffix(rel, ".tf") {
					tfPaths = append(tfPaths, full)
				}
			}
			sort.Strings(tfPaths)

			// 1. Run real Terraform oracle: init -> plan -> show -json.
			initCmd := exec.CommandContext(context.Background(), "terraform", "init", "-backend=false", "-input=false", "-no-color")
			initCmd.Dir = root
			if out, err := initCmd.CombinedOutput(); err != nil {
				t.Fatalf("terraform init failed: %v\n%s", err, string(out))
			}

			planArgs := []string{"plan", "-input=false", "-no-color", "-out=tfplan"}
			for k, v := range tc.vars {
				planArgs = append(planArgs, fmt.Sprintf("-var=%s=%s", k, v))
			}
			planCmd := exec.CommandContext(context.Background(), "terraform", planArgs...)
			planCmd.Dir = root
			if out, err := planCmd.CombinedOutput(); err != nil {
				t.Fatalf("terraform plan failed: %v\n%s", err, string(out))
			}

			showCmd := exec.CommandContext(context.Background(), "terraform", "show", "-json", "tfplan")
			showCmd.Dir = root
			planJSONBytes, err := showCmd.Output()
			require.NoError(t, err)

			// 2. Produce HCL scoped unit.
			var files model.FileMetadatas
			for _, p := range tfPaths {
				files = append(files, parseTerraform(t, p)...)
			}
			o := NewOrchestrator()
			hclPlan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
				Files:       files,
				Platforms:   []string{"Terraform"},
				RepoPath:    root,
				FS:          vfs.DiskFS{},
				NeedsScoped: true,
			})
			require.NoError(t, err)
			require.NotNil(t, hclPlan.ProduceScopedUnits)
			var hclUnits []*engine.ScopedUnit
			require.NoError(t, hclPlan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
				hclUnits = append(hclUnits, u)
				return nil
			}))
			require.Len(t, hclUnits, 1, "expected 1 root HCL scoped unit")
			hclUnit := hclUnits[0]

			// 3. Produce Plan JSON scoped unit.
			planPath := filepath.Join(root, "tfplan.json")
			require.NoError(t, os.WriteFile(planPath, planJSONBytes, 0o600))
			planLines := strings.Split(string(planJSONBytes), "\n")
			planMeta := &model.FileMetadata{
				ID:                uuid.NewString(),
				ScanID:            "oracle",
				OriginalData:      string(planJSONBytes),
				Kind:              model.KindTerraformPlan,
				FilePath:          planPath,
				LinesOriginalData: &planLines,
			}
			planUnit, ok := buildSinglePlanScopedUnit(context.Background(), planMeta, root, nil)
			require.True(t, ok)
			require.NotNil(t, planUnit)

			// 4. Compare managed resource address sets (1:1 parity on addresses, module prefixes, instance keys).
			hclAddrs := managedResourceIDs(hclUnit)
			planAddrs := managedResourceIDs(planUnit)
			require.Equal(t, planAddrs, hclAddrs, "HCL and Plan JSON must produce identical managed resource addresses")

			// 5. Compare per-resource known input values, unknown masks, and reference edges.
			for _, addr := range planAddrs {
				hr := hclUnit.ByID[addr]
				pr := planUnit.ByID[addr]
				require.NotNil(t, hr, "missing HCL resource %s", addr)
				require.NotNil(t, pr, "missing Plan resource %s", addr)
				require.Equal(t, pr.Type, hr.Type, "resource type mismatch for %s", addr)

				// Compare configured `input` map known values (normalizing JSON numbers).
				hInput := normalizeJSONForDiff(hr.Attrs["input"])
				pInput := normalizeJSONForDiff(pr.Attrs["input"])
				require.Equal(t, pInput, hInput, "known input attrs mismatch for %s", addr)

				// Compare unknown masks on `input` (apply-time `.id` refs must be unknown in both).
				hUnk := normalizeJSONForDiff(hr.Unknowns["input"])
				pUnk := normalizeJSONForDiff(pr.Unknowns["input"])
				require.Equal(t, pUnk, hUnk, "unknown mask mismatch on input for %s", addr)

				// Compare forward reference edges on `input` (union of confirmed+possible targets per type).
				hTargets := collectManagedEdgeTargets(hr.Refs, hr.InferredRefs)
				pTargets := collectManagedEdgeTargets(pr.Refs, pr.InferredRefs)
				require.Equal(t, pTargets, hTargets, "forward managed reference targets mismatch for %s", addr)

				// Compare reverse reference edges (referenced_by + inferred_referenced_by).
				hRefsBy := collectManagedEdgeTargets(hr.ReferencedBy, hr.InferredReferencedBy)
				pRefsBy := collectManagedEdgeTargets(pr.ReferencedBy, pr.InferredReferencedBy)
				require.Equal(t, pRefsBy, hRefsBy, "reverse managed reference targets mismatch for %s", addr)
			}
		})
	}
}

// TestScopedProviderFacts_SchemaCoercionAndDefaults (A2):
// For every entry in tfeval.AllProviderFacts(), proves that:
//  1. HCL with a defaulted attribute omitted produces the exact same normalized
//     value in Attrs as Plan JSON where the provider materializes the default.
//  2. HCL with a string-encoded boolean ("true"/"false"/"1"/"0") of an
//     attribute the embedded schemas do not declare coerces to the exact same
//     native bool as Plan JSON, and no other string does.
//  3. HCL with an attribute the provider decides at apply omitted is unknown,
//     as in Plan JSON.
//  4. HCL with a deprecated attribute alias mirrors onto the exact same
//     canonical attribute as Plan JSON.
//  5. HCL with a conditionally defaulted attribute omitted reads the default
//     where its conditions hold, as Plan JSON, and nothing where one of them
//     is unknown; no condition reads an attribute a later entry defaults.
func TestScopedProviderFacts_SchemaCoercionAndDefaults(t *testing.T) {
	allFacts := tfeval.AllProviderFacts()
	require.NotEmpty(t, allFacts)

	var resTypes []string
	for rt := range allFacts {
		resTypes = append(resTypes, rt)
	}
	sort.Strings(resTypes)

	for _, resType := range resTypes {
		spec := allFacts[resType]
		require.NotEmpty(t, spec.ProviderVersion, "provider fact %s must declare ProviderVersion", resType)

		// 1. Defaults parity: HCL omitted == Plan materialized, inside the
		// written block for a nested default.
		for path, defVal := range spec.Defaults {
			t.Run(resType+"/default/"+path, func(t *testing.T) {
				segs := strings.Split(path, ".")
				hclAttrs := omittedAttrAtPath(segs)
				tfeval.ApplyProviderFacts(resType, hclAttrs, nil)

				planAttrs := nestedMapAtPath(segs, defVal)
				tfeval.ApplyProviderFacts(resType, planAttrs, nil)

				require.Equal(t, getNestedMapAtPath(planAttrs, segs), getNestedMapAtPath(hclAttrs, segs),
					"HCL omitted %s.%s must match Plan materialized default", resType, path)

				// Unknown mask must suppress default materialization (fail closed).
				unkAttrs := omittedAttrAtPath(segs)
				tfeval.ApplyProviderFacts(resType, unkAttrs, nestedMapAtPath(segs, true))
				require.Nil(t, getNestedMapAtPath(unkAttrs, segs), "unknown %s.%s must not be overwritten by default", resType, path)
			})
		}

		// 2. Boolean coercion parity: "true"/"1" -> true, "false"/"0" -> false.
		for boolPath := range spec.BoolAttrs {
			t.Run(resType+"/bool/"+boolPath, func(t *testing.T) {
				for _, pair := range []struct {
					raw  string
					want bool
				}{
					{"true", true},
					{"1", true},
					{"false", false},
					{"0", false},
				} {
					m := nestedMapAtPath(strings.Split(boolPath, "."), pair.raw)
					tfeval.ApplyProviderFacts(resType, m, nil)
					got := getNestedMapAtPath(m, strings.Split(boolPath, "."))
					require.Equal(t, pair.want, got, "coercion for %s.%s=%q", resType, boolPath, pair.raw)
				}
				// Terraform converts no other string to a bool.
				m := nestedMapAtPath(strings.Split(boolPath, "."), "TRUE")
				tfeval.ApplyProviderFacts(resType, m, nil)
				require.Equal(t, "TRUE", getNestedMapAtPath(m, strings.Split(boolPath, ".")))
			})
		}

		// 3. An attribute the provider decides at apply when omitted is unknown,
		// as a Plan shows it, and a written value is kept.
		for _, path := range spec.UnknownWhenOmitted {
			t.Run(resType+"/unknown_when_omitted/"+path, func(t *testing.T) {
				segs := strings.Split(path, ".")
				unknowns := tfeval.ApplyProviderFacts(resType, omittedAttrAtPath(segs), nil)
				require.Equal(t, true, getNestedMapAtPath(unknowns, segs))

				written := nestedMapAtPath(segs, false)
				unknowns = tfeval.ApplyProviderFacts(resType, written, map[string]any{})
				require.Equal(t, false, getNestedMapAtPath(written, segs))
				require.Nil(t, getNestedMapAtPath(unknowns, segs))
			})
		}

		// 4. Deprecated alias parity: deprecated key mirrors onto canonical key.
		for depPath, canonPath := range spec.AttrAliases {
			t.Run(resType+"/alias/"+depPath, func(t *testing.T) {
				hclAttrs := nestedMapAtPath(strings.Split(depPath, "."), "1.2")
				tfeval.ApplyProviderFacts(resType, hclAttrs, nil)

				planAttrs := nestedMapAtPath(strings.Split(canonPath, "."), "1.2")
				tfeval.ApplyProviderFacts(resType, planAttrs, nil)

				gotHCL := getNestedMapAtPath(hclAttrs, strings.Split(canonPath, "."))
				gotPlan := getNestedMapAtPath(planAttrs, strings.Split(canonPath, "."))
				require.Equal(t, gotPlan, gotHCL, "deprecated alias %s -> %s must match canonical Plan value", depPath, canonPath)
			})
		}

		// 5. Conditional defaults: the default where the conditions hold, and
		// nothing where a condition attribute is unknown.
		for i, cd := range spec.ConditionalDefaults {
			t.Run(fmt.Sprintf("%s/conditional_default/%d/%s", resType, i, cd.Path), func(t *testing.T) {
				segs := strings.Split(cd.Path, ".")
				blockPrefix := strings.TrimSuffix(cd.Path, segs[len(segs)-1])
				for _, later := range spec.ConditionalDefaults[i+1:] {
					for _, cond := range cd.When {
						require.NotEqual(t, blockPrefix+cond.Attr, later.Path,
							"a condition of %s.%s reads an attribute a later entry defaults", resType, cd.Path)
					}
				}
				withConditions := func() (map[string]any, map[string]any) {
					attrs := omittedAttrAtPath(segs)
					block := conditionalDefaultBlock(attrs, segs)
					for _, cond := range cd.When {
						switch cond.Op {
						case tfeval.ConditionEquals:
							block[cond.Attr] = cond.Value
						case tfeval.ConditionAbsent:
						}
					}
					return attrs, block
				}
				attrs, _ := withConditions()
				tfeval.ApplyProviderFacts(resType, attrs, nil)
				require.Equal(t, cd.Value, getNestedMapAtPath(attrs, segs), "%s.%s where its conditions hold", resType, cd.Path)

				for _, cond := range cd.When {
					attrs, block := withConditions()
					delete(block, cond.Attr)
					unknowns := omittedAttrAtPath(segs)
					conditionalDefaultBlock(unknowns, segs)[cond.Attr] = true
					tfeval.ApplyProviderFacts(resType, attrs, unknowns)
					require.Nil(t, getNestedMapAtPath(attrs, segs), "%s.%s with %s unknown", resType, cd.Path, cond.Attr)
				}
			})
		}
	}
}

// conditionalDefaultBlock is the element of attrs, built by omittedAttrAtPath,
// that holds the attribute segs names.
func conditionalDefaultBlock(attrs map[string]any, segs []string) map[string]any {
	block := attrs
	for _, seg := range segs[:len(segs)-1] {
		block = block[seg].([]any)[0].(map[string]any)
	}
	return block
}

// TestScopedDifferential_RealAWSAndGoogleProviders (A1 real-provider oracle):
// Plans real `hashicorp/aws` and `hashicorp/google` resources with fake
// credentials and skip flags (no data sources) using TF_PLUGIN_CACHE_DIR, then
// diffs the real `terraform show -json` Plan projection against the HCL
// projection on resource addresses, set-nested reference paths
// (`ingress.security_groups`), provider facts (omitted `encrypted` unknown, the
// `map_public_ip_on_launch` and `force_destroy` defaults), and unknown masks.
//
// Explicit gap: `hashicorp/azurerm` cannot run `terraform plan` with fake
// credentials because its provider Configure acquires a live Azure AD token
// (AADSTS700038) and exposes no skip-credentials flag.
func TestScopedDifferential_RealAWSAndGoogleProviders(t *testing.T) {
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform binary not installed")
	}
	cacheDir := os.Getenv("TF_PLUGIN_CACHE_DIR")
	if cacheDir == "" {
		t.Skip("set TF_PLUGIN_CACHE_DIR with cached hashicorp/aws and hashicorp/google plugins to run real-provider A1 oracle")
	}

	root := t.TempDir()
	tfSrc := `
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock_access_key"
  secret_key                  = "mock_secret_key"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true
}

provider "google" {
  project      = "mock-project"
  region       = "us-central1"
  access_token = "mock-token"
}

resource "aws_security_group" "src" {
  name = "src-sg"
}

resource "aws_security_group" "dst" {
  name = "dst-sg"
  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.src.id]
  }
}

resource "aws_ebs_volume" "vol" {
  availability_zone = "us-east-1a"
  size              = 10
}

resource "aws_redshift_cluster" "omitted" {
  cluster_identifier = "omitted"
  node_type          = "dc2.large"
  master_username    = "admin"
  master_password    = "Mock-password-1"
}

resource "aws_redshift_cluster" "unencrypted" {
  cluster_identifier = "unencrypted"
  node_type          = "dc2.large"
  master_username    = "admin"
  master_password    = "Mock-password-1"
  encrypted          = false
}

resource "aws_subnet" "sub" {
  vpc_id     = "vpc-12345678"
  cidr_block = "10.0.1.0/24"
}

resource "google_storage_bucket" "b" {
  name     = "mock-bucket-12345"
  location = "US"
}
`
	tfPath := filepath.Join(root, "main.tf")
	require.NoError(t, os.WriteFile(tfPath, []byte(tfSrc), 0o600))

	env := append(os.Environ(), "TF_PLUGIN_CACHE_DIR="+cacheDir)
	initCmd := exec.CommandContext(context.Background(), "terraform", "init", "-backend=false", "-input=false", "-no-color")
	initCmd.Dir = root
	initCmd.Env = env
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Skipf("terraform init with cached aws/google plugins unavailable: %v\n%s", err, string(out))
	}

	planCmd := exec.CommandContext(context.Background(), "terraform", "plan", "-input=false", "-no-color", "-out=tfplan")
	planCmd.Dir = root
	planCmd.Env = env
	if out, err := planCmd.CombinedOutput(); err != nil {
		// The plan needs the cached providers and their mock configuration; a machine without
		// them cannot run the oracle, which is not a failure of the scanner.
		t.Skipf("terraform plan with cached aws/google plugins unavailable: %v\n%s", err, string(out))
	}
	showCmd := exec.CommandContext(context.Background(), "terraform", "show", "-json", "tfplan")
	showCmd.Dir = root
	showCmd.Env = env
	planJSONBytes, err := showCmd.Output()
	require.NoError(t, err)

	// HCL scoped unit.
	o := NewOrchestrator()
	hclPlan, err := o.PrepareEval(context.Background(), &engine.PlatformEvalRequest{
		Files:       parseTerraform(t, tfPath),
		Platforms:   []string{"Terraform"},
		RepoPath:    root,
		FS:          vfs.DiskFS{},
		NeedsScoped: true,
	})
	require.NoError(t, err)
	var hclUnits []*engine.ScopedUnit
	require.NoError(t, hclPlan.ProduceScopedUnits(context.Background(), func(u *engine.ScopedUnit) error {
		hclUnits = append(hclUnits, u)
		return nil
	}))
	require.Len(t, hclUnits, 1)
	hclUnit := hclUnits[0]

	// Plan JSON scoped unit.
	planPath := filepath.Join(root, "tfplan.json")
	require.NoError(t, os.WriteFile(planPath, planJSONBytes, 0o600))
	planLines := strings.Split(string(planJSONBytes), "\n")
	planUnit, ok := buildSinglePlanScopedUnit(context.Background(), &model.FileMetadata{
		ID:                uuid.NewString(),
		ScanID:            "real-oracle",
		OriginalData:      string(planJSONBytes),
		Kind:              model.KindTerraformPlan,
		FilePath:          planPath,
		LinesOriginalData: &planLines,
	}, root, nil)
	require.True(t, ok)
	require.NotNil(t, planUnit)

	// 1. Exact managed resource address set parity.
	require.Equal(t, managedResourceIDs(planUnit), managedResourceIDs(hclUnit))

	// 2. Set-nested ref path parity (`ingress.security_groups`).
	hclSG := hclUnit.ByID["aws_security_group.src"]
	planSG := planUnit.ByID["aws_security_group.src"]
	require.Contains(t, hclSG.ReferencedBy["aws_security_group"]["ingress.security_groups"], "aws_security_group.dst")
	planSGRefs := append(
		slices.Clone(planSG.ReferencedBy["aws_security_group"]["ingress.security_groups"]),
		planSG.InferredReferencedBy["aws_security_group"]["ingress.security_groups"]...,
	)
	require.Contains(t, planSGRefs, "aws_security_group.dst", "real AWS Plan must refine flat ingress ref to ingress.security_groups")

	// 3. Provider defaults parity against real AWS & Google plans.
	// Omitted EBS encryption is decided at apply from account settings.
	for name, u := range map[string]*engine.ScopedUnit{"plan": planUnit, "hcl": hclUnit} {
		require.NotContains(t, u.ByID["aws_ebs_volume.vol"].Attrs, "encrypted", name)
		require.Equal(t, true, u.ByID["aws_ebs_volume.vol"].Unknowns["encrypted"], name)
	}
	// aws@6 plans Redshift encryption as the string "true" when omitted. The
	// scanner does not apply that v6 default to HCL whatever the provider
	// version (v5 leaves it absent), so an omitted encrypted or
	// publicly_accessible is absent in HCL while the plan materializes it. Only
	// the written value is compared.
	require.Equal(t, planUnit.ByID["aws_redshift_cluster.unencrypted"].Attrs["encrypted"], hclUnit.ByID["aws_redshift_cluster.unencrypted"].Attrs["encrypted"])
	require.NotContains(t, hclUnit.ByID["aws_redshift_cluster.omitted"].Attrs, "encrypted")
	require.NotContains(t, hclUnit.ByID["aws_redshift_cluster.omitted"].Attrs, "publicly_accessible")
	require.Equal(t, false, hclUnit.ByID["aws_redshift_cluster.unencrypted"].Attrs["encrypted"])
	require.Equal(t, planUnit.ByID["aws_subnet.sub"].Attrs["map_public_ip_on_launch"], hclUnit.ByID["aws_subnet.sub"].Attrs["map_public_ip_on_launch"])
	require.Equal(t, false, hclUnit.ByID["aws_subnet.sub"].Attrs["map_public_ip_on_launch"])
	require.Equal(t, planUnit.ByID["google_storage_bucket.b"].Attrs["force_destroy"], hclUnit.ByID["google_storage_bucket.b"].Attrs["force_destroy"])
	require.Equal(t, false, hclUnit.ByID["google_storage_bucket.b"].Attrs["force_destroy"])

	// 4. Unknown mask parity on set-nested ref attribute (`dst.ingress[0].security_groups`).
	hclDstUnk, _ := hclUnit.ByID["aws_security_group.dst"].Unknowns["ingress"].([]any)
	planDstUnk, _ := planUnit.ByID["aws_security_group.dst"].Unknowns["ingress"].([]any)
	require.NotEmpty(t, hclDstUnk)
	require.NotEmpty(t, planDstUnk)
}

func managedResourceIDs(u *engine.ScopedUnit) []string {
	var out []string
	for id, r := range u.ByID {
		if r == nil || strings.HasPrefix(r.Type, "terraform.") || strings.HasPrefix(r.Type, "data.") {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func collectManagedEdgeTargets(confirmed, inferred map[string]map[string][]string) []string {
	seen := make(map[string]bool)
	for _, m := range []map[string]map[string][]string{confirmed, inferred} {
		for typ, byAttr := range m {
			if strings.HasPrefix(typ, "terraform.") {
				continue
			}
			for _, ids := range byAttr {
				for _, id := range ids {
					seen[typ+":"+id] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func normalizeJSONForDiff(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func nestedMapAtPath(segs []string, val any) map[string]any {
	if len(segs) == 1 {
		return map[string]any{segs[0]: val}
	}
	return map[string]any{segs[0]: []any{nestedMapAtPath(segs[1:], val)}}
}

// omittedAttrAtPath is attrs with the blocks of segs written, one element
// each, and the attribute segs names omitted.
func omittedAttrAtPath(segs []string) map[string]any {
	if len(segs) == 1 {
		return map[string]any{}
	}
	return map[string]any{segs[0]: []any{omittedAttrAtPath(segs[1:])}}
}

func getNestedMapAtPath(m map[string]any, segs []string) any {
	var cur any = m
	for _, s := range segs {
		switch node := cur.(type) {
		case map[string]any:
			cur = node[s]
		case []any:
			if len(node) == 0 {
				return nil
			}
			if elem, ok := node[0].(map[string]any); ok {
				cur = elem[s]
			} else {
				return nil
			}
		default:
			return nil
		}
	}
	return cur
}
