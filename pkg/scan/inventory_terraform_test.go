/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules/resolver"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/stretchr/testify/require"
)

const inventoryRootTF = `variable "extra_buckets" {
  type = set(string)
}

resource "aws_instance" "web" {
  count         = 2
  ami           = data.aws_ami.ubuntu.id
  instance_type = "t3.micro"
}

data "aws_ami" "ubuntu" {
  most_recent = true
}

module "logging" {
  source   = "./modules/logging"
  for_each = toset(["prod", "staging"])
  env      = each.key
}

module "dyn" {
  source   = "./modules/logging"
  for_each = var.extra_buckets
  env      = each.key
}

resource "aws_s3_bucket" "extra" {
  for_each = var.extra_buckets
  bucket   = "extra-${each.key}"
}

resource "google_storage_bucket" "beta" {
  provider = storage.production
  name     = "beta"
}
`

const inventoryModuleTF = `variable "env" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = "logs-${var.env}"
}
`

// lineOf returns the 1-based line of the first line of content holding text.
func lineOf(t *testing.T, content, text string) int {
	t.Helper()
	for i, line := range strings.Split(content, "\n") {
		if strings.Contains(line, text) {
			return i + 1
		}
	}
	t.Fatalf("%q not found", text)
	return 0
}

// scanInventory scans root with the synthetic rule and returns its inventory.
func scanInventory(t *testing.T, params *Parameters) *inventory.Inventory {
	t.Helper()
	return scanInventoryWithSource(t, params, &stubQuerySource{queries: []model.QueryMetadata{inventoryTestQuery}})
}

func scanInventoryWithSource(t *testing.T, params *Parameters, queries source.QueriesSource) *inventory.Inventory {
	t.Helper()
	params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	ctx := context.Background()
	c, err := NewClient(ctx, params, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return queries, nil
	}
	metadata, err := c.PerformScan(ctx)
	require.NoError(t, err)
	require.Equal(t, InventoryWritten, metadata.Inventory.Status, metadata.Inventory.Error)
	data, err := os.ReadFile(params.InventoryPath)
	require.NoError(t, err)
	var inv inventory.Inventory
	require.NoError(t, json.Unmarshal(data, &inv))
	return &inv
}

func terraformParams(root string) *Parameters {
	params := remoteModuleScanParams(root)
	params.QueriesPath = []string{"."}
	params.ChangedDefaultQueryPath = false
	return params
}

func rowsByPath(inv *inventory.Inventory) map[string]inventory.Resource {
	rows := make(map[string]inventory.Resource, len(inv.Resources))
	for _, r := range inv.Resources {
		rows[r.ResourceAddress] = r
	}
	return rows
}

func TestInventoryTerraformRows(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"infra/main.tf": inventoryRootTF + `
resource "aws_s3_bucket" "disabled_by_override" {
  count = 2
  bucket = "disabled"
}

resource "awscc_s3_bucket" "cloud_control" {
  provider = awscc.production
  bucket_name = "cloud-control"
}
`,
		"infra/modules/logging/main.tf": inventoryModuleTF,
		"infra/override.tf": `
resource "aws_s3_bucket" "extra" {
  bucket = "overridden"
}
resource "aws_s3_bucket" "disabled_by_override" {
  count = 0
}
`,
	})
	inv := scanInventory(t, terraformParams(root))
	rows := rowsByPath(inv)

	paths := make([]string, 0, len(rows))
	for p := range rows {
		paths = append(paths, p)
	}
	require.ElementsMatch(t, []string{
		"aws_instance.web[0]",
		"aws_instance.web[1]",
		"data.aws_ami.ubuntu",
		`module.logging["prod"].aws_s3_bucket.this`,
		`module.logging["staging"].aws_s3_bucket.this`,
		"module.dyn.aws_s3_bucket.this",
		"aws_s3_bucket.extra",
		"google_storage_bucket.beta",
		"awscc_s3_bucket.cloud_control",
	}, paths, "every type is listed, not only the ones a rule targets")
	require.Len(t, inv.Resources, len(rows), "one row per address")

	web := rows["aws_instance.web[0]"]
	require.Equal(t, inventory.Resource{
		ResourceRef:             "infra|aws_instance.web[0]",
		ResourceAddress:         "aws_instance.web[0]",
		Platform:                "terraform",
		ResourceType:            "aws_instance",
		ResourceName:            "web",
		Provider:                "aws",
		TerraformRootModule:     "infra",
		CodeLocationFilename:    "infra/main.tf",
		CodeLocationLineStart:   lineOf(t, inventoryRootTF, `resource "aws_instance" "web"`),
		CodeLocationLineEnd:     lineOf(t, inventoryRootTF, `instance_type`) + 1,
		CodeLocationColumnStart: 1,
		CodeLocationColumnEnd:   2,
		Completeness:            inventory.CompletenessComplete,
	}, web)

	data := rows["data.aws_ami.ubuntu"]
	require.Equal(t, "aws_ami", data.ResourceType)
	require.Equal(t, "ubuntu", data.ResourceName)

	require.Equal(t, "gcp", rows["google_storage_bucket.beta"].Provider)
	cloudControl := rows["awscc_s3_bucket.cloud_control"]
	require.Equal(t, "aws", cloudControl.Provider)
	require.Equal(t, platforms.Terraform, cloudControl.Platform)
	require.Equal(t, "awscc_s3_bucket", cloudControl.ResourceType)

	extra := rows["aws_s3_bucket.extra"]
	require.Equal(t, inventory.CompletenessInstanceUnresolved, extra.Completeness)
	require.Equal(t, "infra/main.tf", extra.CodeLocationFilename, "the block as written, not the override")

	prod := rows[`module.logging["prod"].aws_s3_bucket.this`]
	require.Equal(t, `infra|module.logging["prod"].aws_s3_bucket.this`, prod.ResourceRef)
	require.Equal(t, "infra", prod.TerraformRootModule)
	require.Equal(t, "infra/main.tf", prod.CodeLocationFilename, "a module resource is at its call site")
	require.Equal(t, lineOf(t, inventoryRootTF, `module "logging"`), prod.CodeLocationLineStart)
	require.Equal(t, lineOf(t, inventoryRootTF, `module "dyn"`)-2, prod.CodeLocationLineEnd)
	require.Equal(t, "infra/modules/logging/main.tf", prod.ModuleCodeLocationFilename)
	require.Equal(t, lineOf(t, inventoryModuleTF, `resource "aws_s3_bucket" "this"`), prod.ModuleCodeLocationLineStart)
	require.Equal(t, "infra/modules/logging", prod.ModuleSource)
	require.Equal(t, "local", prod.ModuleSourceType)
	require.Equal(t, "direct", prod.ModuleDependencyType)
	require.Empty(t, prod.ModuleVersion)
	require.Equal(t, inventory.CompletenessComplete, prod.Completeness)
	var hops []model.ModulePathHop
	require.NoError(t, json.Unmarshal([]byte(prod.ModulePath), &hops))
	require.Len(t, hops, 1)
	require.Equal(t, "logging", hops[0].Name)

	dyn := rows["module.dyn.aws_s3_bucket.this"]
	require.Equal(t, inventory.CompletenessInstanceUnresolved, dyn.Completeness,
		"the module's for_each is unknown, so its instance key is left out")
}

// A JSON file's module calls share one "module" key: each row is at the object of its own call.
func TestInventoryTerraformJSONModuleCalls(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf.json": `{
  "module": {
    "a": {
      "source": "./m"
    },
    "b": {
      "source": "./m"
    }
  }
}`,
		"m/main.tf": inventoryModuleTF,
	})
	rows := rowsByPath(scanInventory(t, terraformParams(root)))
	require.Equal(t, [2]int{3, 4}, [2]int{rows[`module.a.aws_s3_bucket.this`].CodeLocationLineStart, rows[`module.a.aws_s3_bucket.this`].CodeLocationLineEnd})
	require.Equal(t, [2]int{6, 7}, [2]int{rows[`module.b.aws_s3_bucket.this`].CodeLocationLineStart, rows[`module.b.aws_s3_bucket.this`].CodeLocationLineEnd})
}

func TestInventoryTerraformRemoteModule(t *testing.T) {
	root := t.TempDir()
	_, manifestPath := writeRemoteModuleFixture(t, root)
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.RemoteModulesManifestPath = manifestPath

	inv := scanInventory(t, params)
	rows := rowsByPath(inv)
	vpc, ok := rows["module.vpc.aws_vpc.this"]
	require.True(t, ok, "rows: %v", rows)
	require.Equal(t, ".|module.vpc.aws_vpc.this", vpc.ResourceRef, "the repository root is the root module")
	require.Equal(t, "main.tf", vpc.ModuleCodeLocationFilename, "relative to its package")
	require.Equal(t, "registry", vpc.ModuleSourceType)
	require.Equal(t, "5.0.0", vpc.ModuleVersion)
	require.Contains(t, vpc.ModuleSource, "terraform-aws-modules/vpc/aws")
	require.Equal(t, "main.tf", vpc.CodeLocationFilename, "the call site")

	for _, f := range inv.Files {
		require.NotContains(t, f.Path, "downloaded-vpc", "a fetched module is not a file of the repository")
	}
}

// scanSARIF scans with params into a new directory and returns the SARIF
// report without its execution time.
func scanSARIF(t *testing.T, params Parameters) string {
	t.Helper()
	params.OutputPath = t.TempDir()
	params.OutputName = "result"
	params.ReportFormats = []string{"sarif"}
	ctx := context.Background()
	c, err := NewClient(ctx, &params, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: []model.QueryMetadata{inventoryTestQuery}}, nil
	}
	_, err = c.PerformScan(ctx)
	require.NoError(t, err)
	sarif, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
	require.NoError(t, err)
	return string(executionTime.ReplaceAll(sarif, []byte("DATADOG_EXECUTION_TIME_SECS:")))
}

func TestInventoryDoesNotChangeTerraformFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"infra/main.tf":                 inventoryRootTF,
		"infra/modules/logging/main.tf": inventoryModuleTF,
	})
	without := scanSARIF(t, *terraformParams(root))
	require.Contains(t, without, `"module_path"`, "the module instances have findings")

	with := *terraformParams(root)
	with.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	require.Equal(t, without, scanSARIF(t, with))
}

func TestInventoryTerraformRootsNoRuleTargets(t *testing.T) {
	// No rule can match these types, so the scan does not evaluate the
	// modules; the inventory still lists their resources.
	root := writeRepo(t, map[string]string{
		"main.tf":           "resource \"random_id\" \"suffix\" {\n  byte_length = 4\n}\n\nmodule \"m\" {\n  source = \"./modules/m\"\n}\n",
		"modules/m/main.tf": "resource \"null_resource\" \"n\" {}\n",
	})
	inv := scanInventory(t, terraformParams(root))
	rows := rowsByPath(inv)
	require.Contains(t, rows, "random_id.suffix")
	require.Contains(t, rows, "module.m.null_resource.n")
	require.Equal(t, "modules/m", rows["module.m.null_resource.n"].ModuleSource)

	without := scanSARIF(t, *terraformParams(root))
	with := *terraformParams(root)
	with.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	require.Equal(t, without, scanSARIF(t, with))
}

func TestInventoryTerraformRootsSkippedForExternalCalls(t *testing.T) {
	// The scan evaluates only the roots that reach a fetched module, since no
	// rule matches what the repository declares; the inventory evaluates the
	// other root too.
	root := t.TempDir()
	_, manifestPath := writeRemoteModuleFixture(t, root)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "other"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "other", "main.tf"),
		[]byte("resource \"random_id\" \"other\" {\n  byte_length = 4\n}\n"), 0o600))
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.RemoteModulesManifestPath = manifestPath

	rows := rowsByPath(scanInventory(t, params))
	require.Contains(t, rows, "module.vpc.aws_vpc.this")
	require.Equal(t, "other|random_id.other", rows["random_id.other"].ResourceRef)
}

func TestInventoryLinksFetchedModuleResourcesScannedAsWritten(t *testing.T) {
	root := writeRepo(t, nil)
	moduleDir, manifestPath := writeRemoteModuleFixture(t, root)
	require.NoError(t, os.WriteFile(filepath.Join(root, "main.tf"), []byte(`
module "vpc" {
  source   = "terraform-aws-modules/vpc/aws"
  version  = "5.0.0"
  for_each = toset(["prod", "staging"])
}
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(moduleDir, "main.tf"), []byte(`
resource "aws_s3_bucket" "bucket" {
  tags = { test = "fixture" }
}

resource "aws_sns_topic" "topic" {
  count = 2
}
`), 0o644))
	generic := syntheticQuery("test-untagged", "terraform", "Terraform", `	some typ, resources in input.document[i].resource
	some name, resource in resources
	not resource.tags
	key := sprintf("%s[%s]", [typ, name])`)
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.RemoteModulesManifestPath = manifestPath
	params.NetworkIsolation = true

	inv, fingerprints := scanLinks(t, params, inventoryTestQuery, generic)
	require.Len(t, fingerprints, 4)
	require.Len(t, inv.Resources, 6)
	refs := linkedRefs(inv)
	var linked [][]string
	for _, fp := range fingerprints {
		linked = append(linked, refs[fp])
	}
	require.ElementsMatch(t, [][]string{
		{`.|module.vpc["prod"].aws_s3_bucket.bucket`},
		{`.|module.vpc["staging"].aws_s3_bucket.bucket`},
		{`.|module.vpc["prod"].aws_sns_topic.topic[0]`, `.|module.vpc["prod"].aws_sns_topic.topic[1]`},
		{`.|module.vpc["staging"].aws_sns_topic.topic[0]`, `.|module.vpc["staging"].aws_sns_topic.topic[1]`},
	}, linked)
	requireModuleDefinitionParity(t, inv, params)

	withInventory := readSARIFRun(t, params).Results
	params.InventoryPath = ""
	scanWithRules(t, context.Background(), params, inventoryTestQuery, generic)
	require.Equal(t, withInventory, readSARIFRun(t, params).Results)
}

func TestFetchedGitModuleNestedDefinitionFilenames(t *testing.T) {
	const gitSource = "git::https://example.com/example/modules.git?ref=v1.2.3"
	root := writeRepo(t, map[string]string{
		"main.tf": `module "example" { source = "` + gitSource + `" }`,
	})
	packageDir := t.TempDir()
	nestedDir := filepath.Join(packageDir, "nested")
	require.NoError(t, os.Mkdir(nestedDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(packageDir, "main.tf"), []byte(`
resource "aws_s3_bucket" "root" {}
module "nested" { source = "./nested" }
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(nestedDir, "main.tf"), []byte(`
resource "aws_s3_bucket" "nested" {}
`), 0o644))
	manifestPath := filepath.Join(t.TempDir(), "modules.json")
	writeJSONFile(t, manifestPath, resolver.Manifest{Modules: map[string]resolver.ManifestEntry{
		gitSource: {LocalPath: packageDir, PackageRoot: packageDir},
	}})
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.RemoteModulesManifestPath = manifestPath
	params.NetworkIsolation = true

	inv, fingerprints := scanLinks(t, params, inventoryTestQuery)
	require.Len(t, inv.Resources, 2)
	require.Len(t, fingerprints, 2)
	requireModuleDefinitionParity(t, inv, params)

	rows := rowsByPath(inv)
	require.Equal(t, "main.tf", rows["module.example.aws_s3_bucket.root"].ModuleCodeLocationFilename)
	nested := rows["module.example.module.nested.aws_s3_bucket.nested"]
	require.Equal(t, "nested/main.tf", nested.ModuleCodeLocationFilename)
	require.Equal(t, "git", nested.ModuleSourceType)
	require.Equal(t, "v1.2.3", nested.ModuleVersion)
}

func TestInventoryDefinitionPathForRegistrySibling(t *testing.T) {
	const (
		registrySource  = "registry.terraform.io/example/buckets/aws"
		registryVersion = "1.0.0"
	)
	moduleFiles := map[string]string{
		"entry/main.tf": `resource "aws_s3_bucket" "entry" { tags = { fixture = "entry" } }
module "shared" { source = "../shared" }
`,
		"shared/main.tf": `resource "aws_s3_bucket" "shared" { tags = { fixture = "shared" } }
resource "aws_sns_topic" "shared" {}
`,
	}
	for _, tc := range []struct {
		name              string
		checkoutPackage   string
		siblingDefinition string
		source            string
		sourceType        string
		version           string
	}{
		{
			name: "external", siblingDefinition: "shared/main.tf",
			source: registrySource, sourceType: "registry", version: registryVersion,
		},
		{
			name: "in checkout", checkoutPackage: "vendor/example", siblingDefinition: "vendor/example/shared/main.tf",
			source: "vendor/example/shared", sourceType: "local",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"main.tf": `module "example" { source = "` + registrySource + `" }`,
			})
			pkg := t.TempDir()
			if tc.checkoutPackage != "" {
				pkg = filepath.Join(root, filepath.FromSlash(tc.checkoutPackage))
			}
			for name, content := range moduleFiles {
				file := filepath.Join(pkg, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
				require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
			}
			manifestPath := filepath.Join(t.TempDir(), "modules.json")
			writeJSONFile(t, manifestPath, resolver.Manifest{Modules: map[string]resolver.ManifestEntry{
				registrySource: {LocalPath: filepath.Join(pkg, "entry"), PackageRoot: pkg, Version: registryVersion},
			}})
			generic := syntheticQuery("test-untagged", "terraform", "Terraform", `	some typ, resources in input.document[i].resource
	some name, resource in resources
	not resource.tags
	key := sprintf("%s[%s]", [typ, name])`)
			params := terraformParams(root)
			params.TerraformModules = TerraformModulesOn
			params.RemoteModulesManifestPath = manifestPath
			params.NetworkIsolation = true

			inv, fingerprints := scanLinks(t, params, inventoryTestQuery, generic)
			require.Len(t, inv.Resources, 3)
			require.Len(t, fingerprints, 3)
			rows := rowsByPath(inv)
			refs := linkedRefs(inv)
			withInventory := readSARIFRun(t, params).Results
			var linked [][]string
			for _, finding := range withInventory {
				matching := refs[finding.PartialFingerprints.DatadogFingerprint]
				require.Len(t, matching, 1)
				linked = append(linked, matching)
				_, address, ok := strings.Cut(matching[0], "|")
				require.True(t, ok)
				attr := decodeSARIFModule(t, finding.ResultProperties["module"])
				require.Equal(t, attr.ModuleCodeLocation.Filename, rows[address].ModuleCodeLocationFilename, address)
			}
			require.ElementsMatch(t, [][]string{
				{".|module.example.aws_s3_bucket.entry"},
				{".|module.example.module.shared.aws_s3_bucket.shared"},
				{".|module.example.module.shared.aws_sns_topic.shared"},
			}, linked)
			entry := rows["module.example.aws_s3_bucket.entry"]
			require.Equal(t, "main.tf", entry.ModuleCodeLocationFilename)
			require.Equal(t, registryVersion, entry.ModuleVersion)
			for _, address := range []string{
				"module.example.module.shared.aws_s3_bucket.shared",
				"module.example.module.shared.aws_sns_topic.shared",
			} {
				sibling := rows[address]
				require.Equal(t, tc.siblingDefinition, sibling.ModuleCodeLocationFilename, address)
				require.Equal(t, tc.source, sibling.ModuleSource, address)
				require.Equal(t, tc.sourceType, sibling.ModuleSourceType, address)
				require.Equal(t, tc.version, sibling.ModuleVersion, address)
			}

			params.InventoryPath = ""
			scanWithRules(t, context.Background(), params, inventoryTestQuery, generic)
			require.Equal(t, withInventory, readSARIFRun(t, params).Results)
		})
	}
}

func TestInventoryTerraformUnresolvedModule(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": "module \"missing\" {\n  source  = \"terraform-aws-modules/missing/aws\"\n  version = \"1.0.0\"\n}\n\nresource \"aws_s3_bucket\" \"b\" {}\n",
	})
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.NetworkIsolation = true

	inv := scanInventory(t, params)
	require.Equal(t, inventory.StatusPartial, inv.Status)
	require.Len(t, inv.UnresolvedSources, 1)
	got := inv.UnresolvedSources[0]
	require.Equal(t, platforms.Terraform, got.Platform)
	require.Equal(t, "terraform-aws-modules/missing/aws@1.0.0", got.Source)
	require.NotEmpty(t, got.Reason)
	t.Logf("reason: %s", got.Reason)
}

// An unresolved module called only from a file the global path filters exclude leaves the
// inventory complete.
func TestInventoryTerraformUnresolvedModuleInExcludedRoot(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"app/main.tf":     "resource \"aws_s3_bucket\" \"b\" {}\n",
		"ignored/main.tf": "module \"missing\" {\n  source  = \"terraform-aws-modules/missing/aws\"\n  version = \"1.0.0\"\n}\n",
	})
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.NetworkIsolation = true
	params.Config.IgnorePaths = []string{filepath.Join(root, "ignored")}

	inv := scanInventory(t, params)
	require.Equal(t, inventory.StatusComplete, inv.Status)
	require.Empty(t, inv.UnresolvedSources)
}

// An excluded file of an in-scope root is context: its module calls are still resolved, so their
// failures make the inventory partial.
func TestInventoryTerraformUnresolvedModuleInExcludedFileOfInScopeRoot(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"app/main.tf":   "resource \"aws_s3_bucket\" \"b\" {}\n",
		"app/legacy.tf": "module \"missing\" {\n  source  = \"terraform-aws-modules/missing/aws\"\n  version = \"1.0.0\"\n}\n",
	})
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.NetworkIsolation = true
	params.Config.IgnorePaths = []string{filepath.Join(root, "app", "legacy.tf")}

	inv := scanInventory(t, params)
	require.Equal(t, inventory.StatusPartial, inv.Status)
	require.Len(t, inv.UnresolvedSources, 1)
}

// With every Terraform file excluded, module discovery does not fall back to every folder.
func TestInventoryTerraformNoDiscoveryWhenEveryFileExcluded(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": "module \"missing\" {\n  source  = \"terraform-aws-modules/missing/aws\"\n  version = \"1.0.0\"\n}\n",
	})
	params := terraformParams(root)
	params.TerraformModules = TerraformModulesOn
	params.NetworkIsolation = true
	params.Config.IgnorePaths = []string{filepath.Join(root, "main.tf")}

	inv := scanInventory(t, params)
	require.NotEqual(t, inventory.StatusPartial, inv.Status)
	require.Empty(t, inv.UnresolvedSources)
}

func TestInventoryFailsWhenResourcesMayBeMissing(t *testing.T) {
	inventoryPath := filepath.Join(t.TempDir(), "inventory.json")
	c := &Client{ScanParams: &Parameters{InventoryPath: inventoryPath}}
	c.startInventory(context.Background())
	c.inventory.collector.Fail(inventory.FailureTerraformPanic)

	status := c.finishInventory(context.Background(), nil, nil)
	require.Equal(t, InventoryFailed, status.Status)
	require.Equal(t, inventory.FailureTerraformPanic, status.Reason)
	_, err := os.Stat(inventoryPath)
	require.True(t, os.IsNotExist(err))
}
