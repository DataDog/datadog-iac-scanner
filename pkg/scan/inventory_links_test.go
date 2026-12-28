/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	reportmodel "github.com/DataDog/datadog-iac-scanner/pkg/report/model"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// syntheticQuery is a rule raising one finding per match of a Rego body that
// binds i (the document), typ, name and key (the search key).
func syntheticQuery(id, platform, metadataPlatform, body string) model.QueryMetadata {
	return model.QueryMetadata{
		Query: id,
		Content: `package datadog

DatadogPolicy contains result if {
` + body + `
	result := {
		"documentId": input.document[i].id,
		"resourceType": typ,
		"resourceName": name,
		"searchKey": key,
	}
}
`,
		InputData: "{}",
		Platform:  platform,
		Metadata: map[string]interface{}{
			"id": id, "legacyId": id, "queryName": id, "severity": "HIGH",
			"platform": metadataPlatform, "category": "Encryption",
		},
	}
}

// scanLinks scans with queries and returns the inventory and the SARIF
// fingerprint of each finding.
func scanLinks(t *testing.T, params *Parameters, queries ...model.QueryMetadata) (*inventory.Inventory, []string) {
	t.Helper()
	return scanLinksWithContext(t, context.Background(), params, queries...)
}

func scanLinksWithContext(t *testing.T, ctx context.Context, params *Parameters, queries ...model.QueryMetadata) (*inventory.Inventory, []string) {
	t.Helper()
	params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	scanWithRules(t, ctx, params, queries...)

	data, err := os.ReadFile(params.InventoryPath)
	require.NoError(t, err)
	var inv inventory.Inventory
	require.NoError(t, json.Unmarshal(data, &inv))

	var fingerprints []string
	for _, r := range readSARIFRun(t, params).Results {
		fingerprints = append(fingerprints, r.PartialFingerprints.DatadogFingerprint)
	}
	return &inv, fingerprints
}

func scanWithRules(t *testing.T, ctx context.Context, params *Parameters, queries ...model.QueryMetadata) {
	t.Helper()
	params.OutputPath = t.TempDir()
	params.OutputName = "result"
	params.ReportFormats = []string{"sarif"}
	c, err := NewClient(ctx, params, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: queries}, nil
	}
	_, err = c.PerformScan(ctx)
	require.NoError(t, err)
}

func readSARIFRun(t *testing.T, params *Parameters) reportmodel.SarifRun {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
	require.NoError(t, err)
	var sarif struct{ Runs []reportmodel.SarifRun }
	require.NoError(t, json.Unmarshal(data, &sarif))
	require.Len(t, sarif.Runs, 1)
	return sarif.Runs[0]
}

// linkedRefs maps each fingerprint to the rows it links to.
func linkedRefs(inv *inventory.Inventory) map[string][]string {
	refs := make(map[string][]string)
	for _, l := range inv.FindingLinks {
		refs[l.FindingFingerprint] = append(refs[l.FindingFingerprint], l.ResourceRef)
	}
	return refs
}

func requireModuleDefinitionParity(t *testing.T, inv *inventory.Inventory, params *Parameters) {
	t.Helper()
	rows := make(map[string]inventory.Resource, len(inv.Resources))
	for _, row := range inv.Resources {
		rows[row.ResourceRef] = row
	}
	refs := linkedRefs(inv)
	for _, finding := range readSARIFRun(t, params).Results {
		fp := finding.PartialFingerprints.DatadogFingerprint
		require.NotEmpty(t, refs[fp], "finding %s must link to an inventory row", fp)
		for _, ref := range refs[fp] {
			row, ok := rows[ref]
			require.True(t, ok, "missing inventory row %s", ref)
			module, ok := finding.ResultProperties["module"]
			if !ok {
				require.Empty(t, row.ModuleCodeLocationFilename, "root resource %s", ref)
				continue
			}
			attr := decodeSARIFModule(t, module)
			require.NotEmpty(t, attr.ModuleCodeLocation.Filename, "missing SARIF filename for %s", ref)
			require.Equal(t, attr.ModuleCodeLocation.Filename, row.ModuleCodeLocationFilename, ref)
			require.Equal(t, attr.Version, row.ModuleVersion, ref)
			if attr.Source != "" {
				require.Equal(t, attr.Source, row.ModuleSource, ref)
			}
		}
	}
}

func decodeSARIFModule(t *testing.T, module any) model.ModuleAttributionSARIF {
	t.Helper()
	data, err := json.Marshal(module)
	require.NoError(t, err)
	var attr model.ModuleAttributionSARIF
	require.NoError(t, json.Unmarshal(data, &attr))
	return attr
}

func TestInventoryLinksDockerfileFindings(t *testing.T) {
	const ruleID = "test-dockerfile-name"
	const resourceName = "dockerfile_container"
	rule := syntheticQuery(ruleID, platforms.Dockerfile, "Dockerfile", `
	some i
	input.document[i].command["alpine:3.23"]
	typ := "dockerfile_container"
	name := "dockerfile_container"
	key := "FROM={{alpine:3.23}}.{{RUN echo hello}}"`)
	const dockerfile = "FROM alpine:3.23\nRUN echo hello\n"
	files := map[string]string{
		"Dockerfile":              dockerfile,
		"Dockerfile.prod":         dockerfile,
		"services/api/Dockerfile": dockerfile,
	}
	params := documentParams(writeRepo(t, files))
	inv, fingerprints := scanLinks(t, params, rule)
	require.Len(t, inv.Resources, len(files))
	require.Zero(t, inv.Stats.FindingsUnlinked)

	wantRefs := make([]string, 0, len(files))
	wantFingerprints := make([]string, 0, len(files))
	wantLinks := make([]inventory.FindingLink, 0, len(files))
	for file := range files {
		ref := file + "|Dockerfile"
		fingerprint := model.GetDatadogFingerprintHash(
			params.SCIInfo, filepath.FromSlash(file), "Dockerfile", resourceName, resourceName, ruleID, "RUN echo hello", "",
		)
		wantRefs = append(wantRefs, ref)
		wantFingerprints = append(wantFingerprints, fingerprint)
		wantLinks = append(wantLinks, inventory.FindingLink{FindingFingerprint: fingerprint, ResourceRef: ref})
	}

	refs := make([]string, 0, len(inv.Resources))
	for _, row := range inv.Resources {
		require.Equal(t, resourceName, row.ResourceName)
		require.Equal(t, resourceName, row.ResourceType)
		refs = append(refs, row.ResourceRef)
	}
	require.ElementsMatch(t, wantRefs, refs)
	require.ElementsMatch(t, wantFingerprints, fingerprints)
	require.ElementsMatch(t, wantLinks, inv.FindingLinks)
	for _, result := range readSARIFRun(t, params).Results {
		require.Contains(t, result.ResultProperties["tags"], "IAC_RESOURCE_NAME:"+resourceName)
	}
}

func TestDockerfileFindingNames(t *testing.T) {
	const ruleID = "test-dockerfile-custom-name"
	const resourceType = "dockerfile_container"
	const file = "Dockerfile.prod"
	root := writeRepo(t, map[string]string{file: "FROM alpine:3.23\nRUN echo hello\n"})

	for _, tc := range []struct {
		name     string
		ruleName string
		omitName bool
		wantName string
	}{
		{name: "missing", omitName: true, wantName: resourceType},
		{name: "empty", wantName: resourceType},
		{name: "whitespace only", ruleName: " \t", wantName: " \t"},
		{name: "custom", ruleName: "node:latest", wantName: "node:latest"},
		{name: "legacy literal", ruleName: resourceType, wantName: resourceType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `
	some i
	input.document[i].command["alpine:3.23"]
	typ := "dockerfile_container"
	key := "FROM={{alpine:3.23}}.{{RUN echo hello}}"`
			if !tc.omitName {
				body += fmt.Sprintf("\n\tname := %q", tc.ruleName)
			}
			rule := syntheticQuery(ruleID, platforms.Dockerfile, "Dockerfile", body)
			if tc.omitName {
				rule.Content = strings.Replace(rule.Content, "\t\t\"resourceName\": name,\n", "", 1)
			}

			params := documentParams(root)
			inv, fingerprints := scanLinks(t, params, rule)
			wantFingerprint := model.GetDatadogFingerprintHash(
				params.SCIInfo, file, "Dockerfile", resourceType, tc.ruleName, ruleID, "RUN echo hello", "",
			)
			require.Equal(t, []string{wantFingerprint}, fingerprints)
			require.Len(t, inv.Resources, 1)
			require.Equal(t, resourceType, inv.Resources[0].ResourceName)
			require.Equal(t, file+"|Dockerfile", inv.Resources[0].ResourceRef)
			require.Equal(t, []inventory.FindingLink{{
				FindingFingerprint: wantFingerprint, ResourceRef: file + "|Dockerfile",
			}}, inv.FindingLinks)

			results := readSARIFRun(t, params).Results
			require.Len(t, results, 1)
			tags := results[0].ResultProperties["tags"]
			require.Contains(t, tags, "IAC_RESOURCE_NAME:"+tc.wantName)
			require.NotContains(t, fmt.Sprint(tags), "IAC_RESOURCE_ID:")
		})
	}
}

func TestInventoryLinksTerraformFindings(t *testing.T) {
	rootTF := inventoryRootTF + "\nresource \"aws_s3_bucket\" \"pair\" {\n  count  = 2\n  bucket = \"pair-${count.index}\"\n}\n"
	root := writeRepo(t, map[string]string{
		"infra/main.tf":                 rootTF,
		"infra/modules/logging/main.tf": inventoryModuleTF,
	})
	params := terraformParams(root)
	inv, fingerprints := scanLinks(t, params, inventoryTestQuery)
	require.NotEmpty(t, fingerprints)
	require.Zero(t, inv.Stats.FindingsUnlinked, "every bucket finding belongs to a row")
	requireModuleDefinitionParity(t, inv, params)

	refs := linkedRefs(inv)
	for _, fp := range fingerprints {
		require.NotEmpty(t, refs[fp], "fingerprint %s is linked", fp)
	}
	var linked [][]string
	for _, fp := range fingerprints {
		linked = append(linked, refs[fp])
	}
	require.ElementsMatch(t, [][]string{
		{"infra|aws_s3_bucket.extra"},
		{"infra|aws_s3_bucket.pair[0]", "infra|aws_s3_bucket.pair[1]"},
		{`infra|module.logging["prod"].aws_s3_bucket.this`},
		{`infra|module.logging["staging"].aws_s3_bucket.this`},
		{"infra|module.dyn.aws_s3_bucket.this"},
	}, linked, "a count block's instances share their finding; module instances each have theirs")
	t.Run("override", func(t *testing.T) {
		root := writeRepo(t, map[string]string{
			"infra/main.tf": `resource "aws_s3_bucket" "example" {
  bucket = "example"
  acl = "private"
}
`,
			"infra/override.tf": `resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
`,
		})
		inv, fingerprints := scanLinks(t, terraformParams(root), terraformPublicACLRule)
		require.Len(t, inv.Resources, 1)
		require.Equal(t, "infra/main.tf", inv.Resources[0].CodeLocationFilename)
		require.Equal(t, 1, inv.Resources[0].CodeLocationLineStart)
		require.Zero(t, inv.Stats.FindingsUnlinked)
		require.Len(t, fingerprints, 1)
		require.Equal(t, []string{"infra|aws_s3_bucket.example"}, linkedRefs(inv)[fingerprints[0]])
	})
}

var terraformPublicACLRule = syntheticQuery("test-public-acl", "terraform", "Terraform", `	input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)

func TestTerraformOverrideFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `resource "aws_s3_bucket" "example" {
  bucket = "example"
  acl = "private"
}
resource "aws_s3_bucket" "sibling" {
  bucket = "sibling"
}
resource "aws_s3_bucket" "absent" {
  count = 2
  bucket = "absent"
}
resource "aws_s3_bucket" "disabled_each" {
  for_each = { example = "example" }
  bucket = each.value
}
`,
		"override.tf": `resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
resource "aws_s3_bucket" "absent" {
  count = 0
}
resource "aws_s3_bucket" "disabled_each" {
  for_each = {}
}
`,
	})
	privateOrMissing := syntheticQuery("test-partial", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	name == "example"
	bucket.acl != "public-read"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].acl", [name])`)
	missing := syntheticQuery("test-missing-bucket", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	not bucket.bucket
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].bucket", [name])`)
	siblings := syntheticQuery("test-same-file", "terraform", "Terraform", `	doc := input.document[i]
	name := "example"
	doc.resource.aws_s3_bucket[name].bucket == "example"
	doc.resource.aws_s3_bucket[name].acl == "public-read"
	doc.resource.aws_s3_bucket.sibling.bucket == "sibling"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].bucket", [name])`)
	absent := syntheticQuery("test-absent", "terraform", "Terraform", `	name := {"absent", "disabled_each"}[_]
	input.document[i].resource.aws_s3_bucket[name]
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s]", [name])`)
	queries := []model.QueryMetadata{terraformPublicACLRule, privateOrMissing, missing, siblings, absent}
	params := terraformParams(root)
	inv, _ := scanLinks(t, params, queries...)
	require.Len(t, inv.Resources, 2)
	require.Contains(t, rowsByPath(inv), "aws_s3_bucket.example")
	require.Contains(t, rowsByPath(inv), "aws_s3_bucket.sibling")
	results := readSARIFRun(t, params).Results
	require.Len(t, results, 2)
	for _, result := range results {
		require.NotEmpty(t, result.ResultLocations)
		loc := result.ResultLocations[0].PhysicalLocation
		switch result.ResultRuleID {
		case "test-public-acl":
			require.Equal(t, "override.tf", loc.ArtifactLocation.ArtifactURI)
			require.Equal(t, 2, loc.Region.StartLine)
			require.Equal(t, model.GetDatadogFingerprintHash(model.SCIInfo{}, "override.tf", "Terraform",
				"aws_s3_bucket", "example", "test-public-acl", "", ""), result.PartialFingerprints.DatadogFingerprint)
		case "test-same-file":
			require.Equal(t, "main.tf", loc.ArtifactLocation.ArtifactURI)
			require.Equal(t, 2, loc.Region.StartLine)
		default:
			t.Fatalf("unexpected finding %s", result.ResultRuleID)
		}
	}
	withoutInventory := terraformParams(root)
	scanWithRules(t, t.Context(), withoutInventory, queries...)
	require.ElementsMatch(t, results, readSARIFRun(t, withoutInventory).Results)
}

func TestTerraformOverrideUsesSelectedRootVariables(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `variable "acl" { default = "private" }
variable "replicas" { default = 1 }
resource "aws_s3_bucket" "example" {
  count  = var.replicas
  bucket = "example"
  acl    = var.acl
}
`,
		"override.tf": `resource "aws_s3_bucket" "example" { force_destroy = true }`,
		"terraform.tfvars": `acl = "private"
replicas = 1
`,
		"selected.tfvars": `acl = "public-read"
replicas = 2
`,
	})
	rule := syntheticQuery("test-public-acl-with-override", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"
	bucket.force_destroy == true
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)
	params := terraformParams(root)
	params.TerraformVarsPath = filepath.Join(root, "selected.tfvars")
	inv, fingerprints := scanLinks(t, params, rule)
	require.Len(t, fingerprints, 1)
	require.ElementsMatch(t, []string{
		".|aws_s3_bucket.example[0]", ".|aws_s3_bucket.example[1]",
	}, linkedRefs(inv)[fingerprints[0]])
	loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
	require.Equal(t, "main.tf", loc.ArtifactLocation.ArtifactURI)
	require.Equal(t, 6, loc.Region.StartLine)
}

func TestTerraformOverrideUsesFileVariableDirective(t *testing.T) {
	const directive = "// kics_terraform_vars: selected.tfvars\n"
	const acl = "  acl = var.acl\n"
	const count = "  count = var.replicas\n"
	rule := syntheticQuery("test-override-file-vars", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"
	bucket.tags.fixture == "test"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)
	for _, scope := range []string{"root", "plain root", "standalone"} {
		for _, tc := range []struct {
			name, basePrefix, overridePrefix, overrideAttrs, explicitPath, source string
			rows, line                                                            int
		}{
			{name: "base", basePrefix: directive, source: "main.tf", rows: 2, line: 7},
			{name: "override", overridePrefix: directive, overrideAttrs: count + acl, source: "override.tf", rows: 2, line: 4},
			{name: "absent", rows: 1},
			{name: "unrelated override", overridePrefix: directive, rows: 1},
			{name: "explicit input", basePrefix: directive, explicitPath: "explicit.tfvars", rows: 3},
			{name: "unreadable explicit input", basePrefix: directive, explicitPath: "missing.tfvars", rows: 1},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				files := make(map[string]string)
				prefix, wantRows := "", tc.rows
				if scope == "standalone" {
					prefix, wantRows = "child/", 0
					files["main.tf"] = "module \"child\" {\n  source = \"./child\"\n  count = 0\n}\n"
				}
				files[prefix+"main.tf"] = tc.basePrefix + `variable "acl" { default = "private" }
variable "replicas" { default = 1 }
resource "aws_s3_bucket" "example" {
  bucket = "example"
` + count + acl + "}\n"
				files[prefix+"override.tf"] = tc.overridePrefix + "resource \"aws_s3_bucket\" \"example\" {\n" +
					tc.overrideAttrs + "  tags = { fixture = \"test\" }\n}\n"
				if scope == "plain root" {
					if tc.overridePrefix != "" || tc.overrideAttrs != "" {
						return // these cases specifically exercise override contributions
					}
					delete(files, "override.tf")
					files["main.tf"] = strings.TrimSuffix(files["main.tf"], "}\n") + "  tags = { fixture = \"test\" }\n}\n"
					files["other.tf"] = `resource "aws_s3_bucket" "other" {
  count = var.replicas
  acl = var.acl
  tags = { fixture = "test" }
}`
					if tc.explicitPath != "" {
						wantRows += tc.rows // explicit scan inputs also apply to other.tf
					} else {
						wantRows++
					}
				}
				files[prefix+"terraform.tfvars"] = "acl = \"private\"\nreplicas = 1\n"
				files[prefix+"selected.tfvars"] = "acl = \"public-read\"\nreplicas = 2\n"
				files["explicit.tfvars"] = "acl = \"private\"\nreplicas = 3\n"
				root := writeRepo(t, files)
				params := terraformParams(root)
				if tc.explicitPath != "" {
					params.TerraformVarsPath = filepath.Join(root, tc.explicitPath)
				}
				inv, fingerprints := scanLinks(t, params, rule)
				require.Len(t, inv.Resources, wantRows)
				if tc.source == "" {
					require.Empty(t, fingerprints)
					return
				}
				source := prefix + tc.source
				fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, filepath.FromSlash(source), "Terraform",
					"aws_s3_bucket", "example", rule.Query, "", "")
				require.Equal(t, []string{fingerprint}, fingerprints)
				loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
				require.Equal(t, source, loc.ArtifactLocation.ArtifactURI)
				require.Equal(t, tc.line, loc.Region.StartLine)
				if wantRows != 0 {
					require.ElementsMatch(t, []string{".|aws_s3_bucket.example[0]", ".|aws_s3_bucket.example[1]"},
						linkedRefs(inv)[fingerprint])
				}
			})
		}
	}
}

func TestTerraformStandaloneOverrideUsesModuleScope(t *testing.T) {
	rule := syntheticQuery("test-standalone-override", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.acl == "public-read"
	bucket.tags.fixture == "test"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)
	for _, tc := range []struct {
		name, declaration, acl string
	}{
		{"variable default", `variable "acl" { default = "public-read" }`, "var.acl"},
		{"local and function", `locals { acl = "PUBLIC-READ" }`, "lower(local.acl)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"main.tf": `module "child" {
  source = "./child"
  count  = 0
}
`,
				"child/main.tf": tc.declaration + "\n" + `resource "aws_s3_bucket" "example" {
  bucket = "example"
  acl = ` + tc.acl + "\n}\n",
				"child/override.tf": `resource "aws_s3_bucket" "example" { tags = { fixture = "test" } }`,
			})
			params := terraformParams(root)
			inv, fingerprints := scanLinks(t, params, rule)
			require.Empty(t, inv.Resources)
			require.Empty(t, inv.FindingLinks)
			const file = "child/main.tf"
			fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, filepath.FromSlash(file), "Terraform",
				"aws_s3_bucket", "example", rule.Query, "", "")
			require.Equal(t, []string{fingerprint}, fingerprints)
			loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
			require.Equal(t, file, loc.ArtifactLocation.ArtifactURI)
			require.Equal(t, 4, loc.Region.StartLine)
		})
	}
}

func TestTerraformOverridePreservesCertificateMetadata(t *testing.T) {
	pem, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "test_certificate", "certificate.pem"))
	require.NoError(t, err)
	rule := syntheticQuery("test-certificate-metadata", "terraform", "Terraform", `	cert := input.document[i].resource.aws_acm_certificate[name]
	cert.tags.fixture == "test"
	is_array(cert.certificate_body.expiration_date)
	cert.certificate_body.rsa_key_bytes == 512
	typ := "aws_acm_certificate"
	key := sprintf("aws_acm_certificate.%s.certificate_body", [name])`)
	for _, tc := range []struct {
		name, prefix, overrideBody, wantFile string
		wantLine, wantRows                   int
	}{
		{"root inherits", "", "", "main.tf", 2, 1},
		{"root replaces", "", "  certificate_body = \"replacement.pem\"\n", "override.tf", 3, 1},
		{"standalone inherits", "child/", "", "child/main.tf", 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				tc.prefix + "main.tf": `resource "aws_acm_certificate" "example" {
  certificate_body = "certificate.pem"
}
`,
				tc.prefix + "override.tf":     "resource \"aws_acm_certificate\" \"example\" {\n  tags = { fixture = \"test\" }\n" + tc.overrideBody + "}\n",
				tc.prefix + "certificate.pem": string(pem),
				tc.prefix + "replacement.pem": string(pem),
			}
			if tc.prefix != "" {
				files["main.tf"] = `module "child" {
  source = "./child"
  count  = 0
}
`
			}
			params := terraformParams(writeRepo(t, files))
			inv, fingerprints := scanLinks(t, params, rule)
			require.Len(t, inv.Resources, tc.wantRows)
			require.Len(t, fingerprints, 1)
			loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
			require.Equal(t, tc.wantFile, loc.ArtifactLocation.ArtifactURI)
			require.Equal(t, tc.wantLine, loc.Region.StartLine)
		})
	}
}

func TestTerraformOverridePreservesCertificateFileExpression(t *testing.T) {
	pem, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "test_certificate", "certificate.pem"))
	require.NoError(t, err)
	for _, syntax := range []struct {
		name, extension, block, certificate, tags, other, separator, check string
		countZero, countOne                                                string
		firstArgumentLine                                                  int
	}{
		{
			name: "HCL", extension: ".tf",
			block:             "resource \"aws_acm_certificate\" \"example\" {\n%s\n}",
			certificate:       `  certificate_body = file("certificate.pem")`,
			tags:              `  tags = { fixture = "test" }`,
			other:             `  domain_name = "example.invalid"`,
			separator:         "\n",
			firstArgumentLine: 2,
			check:             `startswith(cert.certificate_body, "-----BEGIN CERTIFICATE-----")`,
		},
		{
			name: "JSON", extension: ".tf.json",
			block: `{
  "resource": {
    "aws_acm_certificate": {
      "example": {
%s
      }
    }
  }
}`,
			certificate:       `        "certificate_body": "${file(\"certificate.pem\")}"`,
			tags:              `        "tags": {"fixture": "test"}`,
			other:             `        "domain_name": "example.invalid"`,
			separator:         ",\n",
			countZero:         `        "count": 0`,
			countOne:          `        "count": 1`,
			firstArgumentLine: 5,
			check: `is_array(cert.certificate_body.expiration_date)
	cert.certificate_body.rsa_key_bytes == 512
	endswith(cert.certificate_body.file, "certificate.pem")`,
		},
	} {
		rule := syntheticQuery("test-certificate-file-expression", "terraform", "Terraform", `	cert := input.document[i].resource.aws_acm_certificate[name]
	cert.tags.fixture == "test"
	`+syntax.check+`
	typ := "aws_acm_certificate"
	key := sprintf("aws_acm_certificate.%s.certificate_body", [name])`)
		baseFile, overrideFile := "main"+syntax.extension, "override"+syntax.extension
		cases := []struct{ name, source string }{{"base", baseFile}, {"override", overrideFile}}
		if syntax.countZero != "" {
			cases = append(cases, struct{ name, source string }{"enabled by override", baseFile})
		}
		for _, tc := range cases {
			t.Run(syntax.name+"/"+tc.name, func(t *testing.T) {
				base, override := syntax.certificate, syntax.tags
				line := syntax.firstArgumentLine
				ref := ".|aws_acm_certificate.example"
				switch tc.name {
				case "override":
					base, override = syntax.other, syntax.tags+syntax.separator+syntax.certificate
					line++
				case "enabled by override":
					base += syntax.separator + syntax.countZero
					override += syntax.separator + syntax.countOne
					ref += "[0]"
				}
				params := terraformParams(writeRepo(t, map[string]string{
					baseFile:          fmt.Sprintf(syntax.block, base),
					overrideFile:      fmt.Sprintf(syntax.block, override),
					"certificate.pem": string(pem),
				}))
				inv, fingerprints := scanLinks(t, params, rule)
				fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, tc.source, "Terraform",
					"aws_acm_certificate", "example", rule.Query, "", "")
				require.Equal(t, []string{fingerprint}, fingerprints)
				require.Equal(t, []string{ref}, linkedRefs(inv)[fingerprint])
				loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
				require.Equal(t, tc.source, loc.ArtifactLocation.ArtifactURI)
				require.Equal(t, line, loc.Region.StartLine)
			})
		}
	}
}

func TestTerraformVariableOverrideAppliesToPlainAndOverriddenResources(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{"override.tf", `variable "acl" { description = "Bucket ACL" }
resource "aws_s3_bucket" "over" { tags = { fixture = "test" } }
`},
		{"override.tf.json", `{
  "variable": {"acl": {"description": "Bucket ACL"}},
  "resource": {"aws_s3_bucket": {"over": {"tags": {"fixture": "test"}}}}
}
`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"main.tf": `variable "acl" { default = "public-read" }
resource "aws_s3_bucket" "over" {
  bucket = "over"
  acl    = var.acl
}
resource "aws_s3_bucket" "plain" {
  bucket = "plain"
  acl    = var.acl
}
`,
				tc.file: tc.body,
			})
			params := terraformParams(root)
			inv, fingerprints := scanLinks(t, params, terraformPublicACLRule)
			require.Len(t, inv.Resources, 2)
			require.Len(t, fingerprints, 2)
			refs := linkedRefs(inv)
			for _, name := range []string{"over", "plain"} {
				fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, "main.tf", "Terraform",
					"aws_s3_bucket", name, terraformPublicACLRule.Query, "", "")
				require.Equal(t, []string{".|aws_s3_bucket." + name}, refs[fingerprint])
			}
			var lines []int
			for _, result := range readSARIFRun(t, params).Results {
				loc := result.ResultLocations[0].PhysicalLocation
				require.Equal(t, "main.tf", loc.ArtifactLocation.ArtifactURI)
				lines = append(lines, loc.Region.StartLine)
			}
			require.ElementsMatch(t, []int{4, 8}, lines)
		})
	}
}

func TestTerraformJSONOverrideFinding(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `resource "aws_s3_bucket" "example" {
  bucket = "example"
  acl = "private"
}
`,
		"override.tf.json": `{
  "resource": {
    "aws_s3_bucket": {
      "example": {
        "acl": "public-read"
      }
    }
  }
}
`,
	})
	rule := terraformPublicACLRule
	rule.Content = `package datadog

DatadogPolicy contains {
	"_dd_id": doc.id,
	"path": ["resource", "aws_s3_bucket", name, "acl"],
	"resourceType": "aws_s3_bucket",
	"resourceName": name,
} if {
	doc := input.document[_]
	doc.resource.aws_s3_bucket[name].acl == "public-read"
}
`
	inv, fingerprints := scanLinks(t, terraformParams(root), rule)
	require.Len(t, fingerprints, 1)
	require.Equal(t, model.GetDatadogFingerprintHash(model.SCIInfo{}, "override.tf.json", "Terraform",
		"aws_s3_bucket", "example", "test-public-acl", "", ""), fingerprints[0])
	require.Equal(t, []string{".|aws_s3_bucket.example"}, linkedRefs(inv)[fingerprints[0]])
	require.Zero(t, inv.Stats.FindingsUnlinked)
	sarif := sarifResults(t, terraformParams(root), rule)
	var report struct{ Runs []reportmodel.SarifRun }
	require.NoError(t, json.Unmarshal([]byte(sarif), &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 1)
	loc := report.Runs[0].Results[0].ResultLocations[0].PhysicalLocation
	require.Equal(t, "override.tf.json", loc.ArtifactLocation.ArtifactURI)
	require.Equal(t, 5, loc.Region.StartLine)
}

func TestTerraformOrphanOverrideFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf":     `resource "aws_s3_bucket" "base" { bucket = "base" }`,
		"sub/main.tf": `resource "aws_s3_bucket" "other" { bucket = "other" }`,
		"sub/override.tf": `resource "aws_s3_bucket" "base" {
  acl = "public-read"
}
resource "aws_s3_bucket" "other" {
  acl = "public-read"
}
`,
		"sub/z_override.tf": `resource "aws_s3_bucket" "orphan" {
  bucket = "orphan"
  acl    = "public-read"
}
`,
	})
	logging := syntheticQuery("test-bucket-logging", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	not bucket.logging
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].logging", [name])`)
	versioning := syntheticQuery("test-bucket-versioning", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	not bucket.versioning
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].versioning", [name])`)
	params := terraformParams(root)
	var logs bytes.Buffer
	log := zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.WarnLevel)
	inv, _ := scanLinksWithContext(t, log.WithContext(context.Background()), params, terraformPublicACLRule, logging, versioning)
	warnings := standaloneOverrideWarnings(t, &logs, root)
	require.Contains(t, warnings, "sub/override.tf")
	require.Contains(t, warnings, "sub/z_override.tf")
	rows := make(map[string]string)
	for _, row := range inv.Resources {
		rows[row.ResourceRef] = row.CodeLocationFilename
	}
	require.Equal(t, map[string]string{
		".|aws_s3_bucket.base":     "main.tf",
		"sub|aws_s3_bucket.base":   "sub/override.tf",
		"sub|aws_s3_bucket.other":  "sub/main.tf",
		"sub|aws_s3_bucket.orphan": "sub/z_override.tf",
	}, rows)

	const file = "sub/z_override.tf"
	const ref = "sub|aws_s3_bucket.orphan"
	require.Equal(t, inventory.Resource{
		ResourceRef: ref, ResourceAddress: "aws_s3_bucket.orphan", Platform: "terraform", TerraformRootModule: "sub",
		ResourceType: "aws_s3_bucket", ResourceName: "orphan", Provider: "aws",
		CodeLocationFilename: file, CodeLocationLineStart: 1, CodeLocationLineEnd: 4, CodeLocationColumnStart: 1, CodeLocationColumnEnd: 2,
		Completeness: inventory.CompletenessComplete,
	}, rowsByPath(inv)["aws_s3_bucket.orphan"])
	links := linkedRefs(inv)
	var rules []string
	for _, result := range readSARIFRun(t, params).Results {
		if result.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI == file {
			rules = append(rules, result.ResultRuleID)
			fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, filepath.FromSlash(file), "Terraform",
				"aws_s3_bucket", "orphan", result.ResultRuleID, "", "")
			require.Equal(t, fingerprint, result.PartialFingerprints.DatadogFingerprint)
			require.Equal(t, []string{ref}, links[fingerprint])
		}
	}
	require.ElementsMatch(t, []string{"test-public-acl", "test-bucket-logging", "test-bucket-versioning"}, rules)
}

func standaloneOverrideWarnings(t *testing.T, logs *bytes.Buffer, root string) []string {
	t.Helper()
	var files []string
	for _, entry := range logLines(t, logs) {
		if entry["message"] == "tfeval: keeping override as a standalone block because it has no unique base declaration" {
			require.Equal(t, "warn", entry["level"])
			file, ok := entry["file"].(string)
			require.True(t, ok)
			rel, err := filepath.Rel(root, file)
			require.NoError(t, err)
			files = append(files, filepath.ToSlash(rel))
		}
	}
	return files
}

func TestTerraformOverrideWithAmbiguousBase(t *testing.T) {
	const bucket = `resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
`
	root := writeRepo(t, map[string]string{"a.tf": bucket, "b.tf": bucket, "override.tf": bucket})
	params := terraformParams(root)
	var logs bytes.Buffer
	log := zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.WarnLevel)
	inv, _ := scanLinksWithContext(t, log.WithContext(context.Background()), params, terraformPublicACLRule)
	require.Contains(t, standaloneOverrideWarnings(t, &logs, root), "override.tf")

	var files []string
	for _, result := range readSARIFRun(t, params).Results {
		files = append(files, result.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI)
	}
	require.ElementsMatch(t, []string{"a.tf", "b.tf", "override.tf"}, files)
	require.Len(t, inv.Resources, 1)
	require.Equal(t, "a.tf", inv.Resources[0].CodeLocationFilename)
	fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, "a.tf", "Terraform",
		"aws_s3_bucket", "example", "test-public-acl", "", "")
	require.Equal(t, []inventory.FindingLink{{FindingFingerprint: fingerprint, ResourceRef: ".|aws_s3_bucket.example"}}, inv.FindingLinks)
}

func TestTerraformHCLOverridesOfJSONBase(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf.json": `{
  "resource": {
    "aws_s3_bucket": {
      "example": {
        "bucket": "example",
        "acl": "private"
      }
    }
  }
}
`,
		"a_override.tf": `resource "aws_s3_bucket" "example" {
  acl = "private"
  force_destroy = true
}
`,
		"override.tf": `resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
`,
	})
	rule := syntheticQuery("test-effective-bucket", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	bucket.bucket == "example"
	bucket.force_destroy == true
	bucket.acl == "public-read"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)

	params := terraformParams(root)
	inv, fingerprints := scanLinks(t, params, rule)
	require.Len(t, inv.Resources, 1)
	require.Equal(t, "main.tf.json", inv.Resources[0].CodeLocationFilename)
	require.Equal(t, 4, inv.Resources[0].CodeLocationLineStart)
	require.Len(t, fingerprints, 1)
	require.Equal(t, []string{".|aws_s3_bucket.example"}, linkedRefs(inv)[fingerprints[0]])
	results := readSARIFRun(t, params).Results
	require.Len(t, results, 1)
	loc := results[0].ResultLocations[0].PhysicalLocation
	require.Equal(t, "override.tf", loc.ArtifactLocation.ArtifactURI)
	require.Equal(t, 2, loc.Region.StartLine)
}

func TestTerraformDataOverrideFinding(t *testing.T) {
	const declaration = `data "aws_iam_policy_document" "example" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
`
	rule := syntheticQuery("test-iam-statement", "terraform", "Terraform", `	policy := input.document[i].data.aws_iam_policy_document[name]
	walk(policy.statement, [path, actions])
	path[count(path)-1] == "actions"
	actions[_] == "*"
	typ := "aws_iam_policy_document"
	key := sprintf("aws_iam_policy_document[%s].statement[0]", [name])`)

	for _, tc := range []struct {
		file, content string
		line          int
	}{
		{"override.tf", `data "aws_iam_policy_document" "example" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
`, 3},
		{"override.tf.json", `{
  "data": {
    "aws_iam_policy_document": {
      "example": {
        "statement": [{
          "actions": ["*"], "resources": ["*"]
        }]
      }
    }
  }
}
`, 5},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := writeRepo(t, map[string]string{"main.tf": declaration, tc.file: tc.content})
			params := terraformParams(root)
			inv, fingerprints := scanLinks(t, params, rule)
			require.Len(t, inv.Resources, 1)
			require.Equal(t, "main.tf", inv.Resources[0].CodeLocationFilename)
			require.Len(t, fingerprints, 1)
			require.Equal(t, model.GetDatadogFingerprintHash(model.SCIInfo{}, tc.file, "Terraform",
				"aws_iam_policy_document", "example", "test-iam-statement", "", ""), fingerprints[0])
			require.Equal(t, []string{".|data.aws_iam_policy_document.example"}, linkedRefs(inv)[fingerprints[0]])

			loc := readSARIFRun(t, params).Results[0].ResultLocations[0].PhysicalLocation
			require.Equal(t, tc.file, loc.ArtifactLocation.ArtifactURI)
			require.Equal(t, tc.line, loc.Region.StartLine)
		})
	}
}

func TestTerraformOverrideFindingInCalledModule(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `module "child" {
  source        = "./child"
  base_name     = "example"
  effective_acl = "public-read"
}
`,
		"child/main.tf": `resource "aws_s3_bucket" "example" {
  bucket = var.base_name
  acl    = "private"
}
variable "base_name" {}
variable "effective_acl" {}
`,
		"child/override.tf": `resource "aws_s3_bucket" "example" {
  acl = var.effective_acl
}
`,
	})
	inv, fingerprints := scanLinks(t, terraformParams(root), terraformPublicACLRule)
	require.Len(t, inv.Resources, 1)
	require.Len(t, fingerprints, 1)
	require.Equal(t, "child/main.tf", inv.Resources[0].ModuleCodeLocationFilename)
	require.Equal(t, "main.tf", inv.Resources[0].CodeLocationFilename, "the call site")
	require.Equal(t, []string{".|module.child.aws_s3_bucket.example"}, linkedRefs(inv)[fingerprints[0]])

	sarif := sarifResults(t, terraformParams(root), terraformPublicACLRule)
	var report struct{ Runs []reportmodel.SarifRun }
	require.NoError(t, json.Unmarshal([]byte(sarif), &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 1)
	result := report.Runs[0].Results[0]
	primary := result.ResultLocations[0].PhysicalLocation
	require.Equal(t, "main.tf", primary.ArtifactLocation.ArtifactURI)
	require.Equal(t, 4, primary.Region.StartLine, "the caller argument controls the override")
	module, err := json.Marshal(result.ResultProperties["module"])
	require.NoError(t, err)
	var attribution model.ModuleAttributionSARIF
	require.NoError(t, json.Unmarshal(module, &attribution))
	require.Equal(t, "child/override.tf", attribution.ModuleCodeLocation.Filename)
	require.Equal(t, 2, attribution.ModuleCodeLocation.LineStart)
}

func TestTerraformCountedOverrideFindingInCalledModule(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `module "child" {
  source    = "./child"
  base_name = "example"
}
`,
		"child/main.tf": `resource "aws_s3_bucket" "example" {
  count  = 1
  bucket = "${var.base_name}-${count.index}"
}
variable "base_name" {}
`,
		"child/override.tf": `resource "aws_s3_bucket" "example" {
  count = 2
  acl   = "public-read"
}
`,
	})
	rule := syntheticQuery("test-counted-override", "terraform", "Terraform", `	bucket := input.document[i].resource.aws_s3_bucket[name]
	startswith(bucket.bucket, "example-")
	bucket.acl == "public-read"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.acl", [name])`)

	params := terraformParams(root)
	inv, fingerprints := scanLinks(t, params, rule)
	const overrideFile = "child/override.tf"
	fingerprint := model.GetDatadogFingerprintHash(model.SCIInfo{}, filepath.FromSlash(overrideFile), "Terraform",
		"aws_s3_bucket", "example", rule.Query, "", "main.tf|module.child")
	require.Equal(t, []string{fingerprint}, fingerprints)
	require.ElementsMatch(t, []string{
		".|module.child.aws_s3_bucket.example[0]",
		".|module.child.aws_s3_bucket.example[1]",
	}, linkedRefs(inv)[fingerprint])
	require.Len(t, inv.Resources, 2)
	for _, row := range inv.Resources {
		require.Equal(t, "child/main.tf", row.ModuleCodeLocationFilename)
	}

	result := readSARIFRun(t, params).Results[0]
	primary := result.ResultLocations[0].PhysicalLocation
	require.Equal(t, "main.tf", primary.ArtifactLocation.ArtifactURI)
	require.Equal(t, 2, primary.Region.StartLine, "the literal ACL is controlled by the module")
	module, err := json.Marshal(result.ResultProperties["module"])
	require.NoError(t, err)
	var attribution model.ModuleAttributionSARIF
	require.NoError(t, json.Unmarshal(module, &attribution))
	require.Equal(t, overrideFile, attribution.ModuleCodeLocation.Filename)
	require.Equal(t, 3, attribution.ModuleCodeLocation.LineStart)
	require.Len(t, attribution.ModulePath, 1)
	require.Equal(t, "child", attribution.ModulePath[0].Name)
	require.Equal(t, "local", attribution.ModulePath[0].SourceType)
}

func TestInventoryModuleDefinitionPathWithOverride(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": `module "child" { source = "./child" }`,
		"child/main.tf": `resource "aws_s3_bucket" "example" {
  bucket = "example"
  acl    = "private"
}
`,
		"child/override.tf": `resource "aws_s3_bucket" "example" {
  acl = "public-read"
}
`,
	})
	bucketRule := syntheticQuery("test-bucket-name", "terraform", "Terraform", `	input.document[i].resource.aws_s3_bucket[name].bucket == "example"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.%s.bucket", [name])`)
	params := terraformParams(root)
	inv, fingerprints := scanLinks(t, params, bucketRule, terraformPublicACLRule)
	require.Len(t, inv.Resources, 1)
	require.Len(t, fingerprints, 2)
	require.Equal(t, "child/main.tf", inv.Resources[0].ModuleCodeLocationFilename)
	refs := linkedRefs(inv)
	var filenames []string
	for _, result := range readSARIFRun(t, params).Results {
		require.Equal(t, []string{inv.Resources[0].ResourceRef}, refs[result.PartialFingerprints.DatadogFingerprint])
		attr := decodeSARIFModule(t, result.ResultProperties["module"])
		filenames = append(filenames, attr.ModuleCodeLocation.Filename)
	}
	require.ElementsMatch(t, []string{"child/main.tf", "child/override.tf"}, filenames)
}

func TestTerraformZeroInstancesWithoutOverrides(t *testing.T) {
	for _, tc := range []struct {
		name, expansion string
		wantFindings    int
	}{
		{"literal count", "count = 0", 0},
		{"empty for_each", "for_each = {}", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"main.tf": "resource \"aws_s3_bucket\" \"example\" {\n  " + tc.expansion + "\n  bucket = \"example\"\n}\n",
			})
			inv, fingerprints := scanLinks(t, terraformParams(root), inventoryTestQuery)
			require.Empty(t, inv.Resources)
			require.Len(t, fingerprints, tc.wantFindings)
			require.EqualValues(t, tc.wantFindings, inv.Stats.FindingsUnlinked)
		})
	}
}

func TestInventoryLinksDocumentFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"k8s/web.yaml": inventoryK8sYAML,
		"cfn/stack.yaml": "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  LogsBucket:\n    Type: AWS::S3::Bucket\n" +
			"\n  Queue:\n    Type: AWS::SQS::Queue\nParameters:\n  Env:\n    Type: String\n    Default: prod\n",
	})
	service := syntheticQuery("test-k8s-service", "k8s", "Kubernetes", `	input.document[i].kind == "Service"
	typ := "Service"
	name := input.document[i].metadata.name
	key := sprintf("metadata.name={{%s}}.spec", [name])`)
	service.Metadata["cloudProvider"] = ""
	queue := syntheticQuery("test-cfn-queue", "cloudFormation", "CloudFormation", `	resource := input.document[i].Resources[logical]
	resource.Type == "AWS::SQS::Queue"
	typ := resource.Type
	name := logical
	key := sprintf("Resources.%s.Type", [logical])`)
	parameter := syntheticQuery("test-cfn-parameter", "cloudFormation", "CloudFormation", `	input.document[i].Parameters[p]
	typ := "parameter"
	name := p
	key := sprintf("Parameters.%s.Default", [p])`)
	params := documentParams(root)
	params.Platform = []string{"Kubernetes", "CloudFormation"}

	inv, fingerprints := scanLinks(t, params, service, queue, parameter)
	require.Len(t, fingerprints, 3)
	require.Equal(t, 1, inv.Stats.FindingsUnlinked, "the parameter belongs to no resource")
	refs := linkedRefs(inv)
	var linked []string
	for _, fp := range fingerprints {
		linked = append(linked, refs[fp]...)
	}
	require.ElementsMatch(t, []string{"k8s/web.yaml|v1/Service/shop/web", "cfn/stack.yaml|Queue"}, linked,
		"a finding links to its document's row, or to the entry its key names; the parameter after the last entry links to none")
	for _, r := range inv.Resources {
		if r.Platform == platforms.Kubernetes {
			require.Equal(t, "kubernetes", r.Provider, "links do not require the rule's empty cloudProvider")
		}
		if r.ResourceRef == "cfn/stack.yaml|Queue" {
			require.Equal(t, 7, r.CodeLocationLineEnd, "the last entry ends with its collection")
		}
	}
	tagsByRule := make(map[string]interface{})
	for _, rule := range readSARIFRun(t, params).Tool.Driver.Rules {
		tagsByRule[rule.RuleID] = rule.RuleProperties["tags"]
	}
	require.Contains(t, tagsByRule[service.Query], "DATADOG_PROVIDER:", "inventory does not change rule metadata")

	t.Run("merged Compose service", func(t *testing.T) {
		root := writeRepo(t, map[string]string{
			"docker-compose.yml": "x-services: &services\n  _parsed_expressions_web:\n    image: nginx:1\n" +
				"  clean:\n    image: alpine:3\nservices:\n  <<: *services\n",
		})
		rule := syntheticQuery("test-merged-service", "dockerCompose", "DockerCompose", `	svc := input.document[i].services[name]
	svc.image == "nginx:1"
	typ := "service"
	key := sprintf("services.%s.image", [name])`)
		params := documentParams(root)
		params.Platform = []string{"DockerCompose"}
		inv, fingerprints := scanLinks(t, params, rule)
		require.Len(t, inv.Resources, 2)
		require.Len(t, fingerprints, 1)
		require.Equal(t, []string{"docker-compose.yml|services._parsed_expressions_web"}, linkedRefs(inv)[fingerprints[0]])
	})

	t.Run("dotted Compose service", func(t *testing.T) {
		root := writeRepo(t, map[string]string{
			"docker-compose.yml": "services:\n  web.api:\n    image: nginx:1\n  clean:\n    image: alpine:3\n",
		})
		rule := syntheticQuery("test-dotted-service", "dockerCompose", "DockerCompose", `	svc := input.document[i].services[name]
	svc.image == "nginx:1"
	typ := "service"
	key := sprintf("services.%s.image", [name])`)
		params := documentParams(root)
		params.Platform = []string{"DockerCompose"}
		inv, fingerprints := scanLinks(t, params, rule)
		require.Len(t, inv.Resources, 2)
		require.Len(t, fingerprints, 1)
		require.Equal(t, []string{"docker-compose.yml|services.web.api"}, linkedRefs(inv)[fingerprints[0]])
		require.Zero(t, inv.Stats.FindingsUnlinked)
	})

	t.Run("Compose property matching a dotted service name", func(t *testing.T) {
		rule := syntheticQuery("test-compose-environment", "dockerCompose", "DockerCompose", `	svc := input.document[i].services[name]
	svc.environment.DB_PASSWORD == "example-value"
	typ := "service"
	key := sprintf("services.%s.environment", [name])`)
		for _, fixture := range []struct{ name, compose string }{
			{"block", "services:\n  web:\n    environment: {DB_PASSWORD: example-value}\n" +
				"  web.environment:\n    image: alpine:3\n"},
			{"flow", "services: {web: {environment: {DB_PASSWORD: example-value}}, web.environment: {image: alpine:3}}\n"},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				root := writeRepo(t, map[string]string{"docker-compose.yml": fixture.compose})
				params := documentParams(root)
				params.Platform = []string{"DockerCompose"}

				inv, fingerprints := scanLinks(t, params, rule)
				require.Len(t, inv.Resources, 2)
				require.Len(t, fingerprints, 1)
				require.Equal(t, []string{"docker-compose.yml|services.web"}, linkedRefs(inv)[fingerprints[0]])
			})
		}
	})

	t.Run("Helm repeated list", func(t *testing.T) {
		root := writeRepo(t, map[string]string{
			"charts/app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 0.1.0\n",
			"charts/app/templates/list.yaml": "apiVersion: v1\nkind: List\nitems:\n" +
				"  - apiVersion: v1\n    kind: ConfigMap\n    metadata: {name: same}\n    data: {foo: clean}\n" +
				"  - apiVersion: v1\n    kind: ConfigMap\n    metadata: {name: same}\n    data: {foo: flagged}\n",
		})
		rule := syntheticQuery("test-helm-member", "k8s", "Kubernetes", `	member := input.document[i].items[1]
	member.data.foo == "flagged"
	typ := member.kind
	name := member.metadata.name
	key := "items.1.data.foo"`)
		params := documentParams(root)
		params.Platform = []string{"Kubernetes"}
		inv, fingerprints := scanLinks(t, params, rule)
		require.Len(t, inv.Resources, 2)
		require.Len(t, fingerprints, 1)
		require.Equal(t, []string{"charts/app/templates/list.yaml|v1/ConfigMap//same#2"}, linkedRefs(inv)[fingerprints[0]])
	})
}

func TestInventoryCountsUnlinkedFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"main.tf": "variable \"env\" {}\n\nresource \"aws_s3_bucket\" \"b\" {}\n",
	})
	variables := syntheticQuery("test-variable", "terraform", "Terraform", `	input.document[i].variable[name]
	typ := "variable"
	key := sprintf("variable.%s", [name])`)
	inv, fingerprints := scanLinks(t, terraformParams(root), variables)
	require.Len(t, fingerprints, 1)
	require.Empty(t, inv.FindingLinks, "a variable is not a resource")
	require.Equal(t, 1, inv.Stats.FindingsUnlinked)
}

func TestInventoryLinksKubernetesListMemberWithDottedSelector(t *testing.T) {
	root := writeRepo(t, map[string]string{"k8s/list.yaml": `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: clean
    data:
      foo: clean
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: flagged
    data:
      foo: flagged
`})
	rule := syntheticQuery("test-k8s-list-member", "k8s", "Kubernetes", `	member := input.document[i].items[_]
	member.data.foo == "flagged"
	typ := member.kind
	name := member.metadata.name
	key := sprintf("metadata.name={{%s}}.data.foo", [name])`)
	params := documentParams(root)
	params.Platform = []string{"Kubernetes"}

	inv, fingerprints := scanLinks(t, params, rule)
	require.Len(t, inv.Resources, 2)
	require.Len(t, fingerprints, 1)
	require.Equal(t, []string{"k8s/list.yaml|v1/ConfigMap//flagged"}, linkedRefs(inv)[fingerprints[0]])
}

func TestInventoryDuplicateDocumentsGetTheirOwnRows(t *testing.T) {
	dup := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: \"1\"\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  b: \"2\"\n"
	root := writeRepo(t, map[string]string{"k8s/dup.yaml": dup})
	configMap := syntheticQuery("test-k8s-configmap", "k8s", "Kubernetes", `	input.document[i].kind == "ConfigMap"
	typ := "ConfigMap"
	some field
	input.document[i].data[field]
	name := sprintf("%s-%s", [input.document[i].metadata.name, field])
	key := sprintf("metadata.name={{%s}}.data.%s", [input.document[i].metadata.name, field])`)
	// Raised on both documents, kept once by the scan.
	both := syntheticQuery("test-k8s-configmap-name", "k8s", "Kubernetes", `	input.document[i].kind == "ConfigMap"
	typ := "ConfigMap"
	name := input.document[i].metadata.name
	key := sprintf("metadata.name={{%s}}", [name])`)
	params := documentParams(root)
	params.Platform = []string{"Kubernetes"}

	inv, fingerprints := scanLinks(t, params, configMap, both)
	require.Len(t, fingerprints, 3)
	require.Len(t, inv.Resources, 2)
	require.Equal(t, "k8s/dup.yaml|v1/ConfigMap//cm", inv.Resources[0].ResourceRef)
	require.Equal(t, 1, inv.Resources[0].CodeLocationLineStart)
	require.Equal(t, "k8s/dup.yaml|v1/ConfigMap//cm#2", inv.Resources[1].ResourceRef)
	require.Equal(t, lineOf(t, dup, "---")+1, inv.Resources[1].CodeLocationLineStart)
	require.Equal(t, "v1/ConfigMap//cm", inv.Resources[1].ResourceAddress, "the path stays as the document names it")

	refs := linkedRefs(inv)
	var linked [][]string
	for _, fp := range fingerprints {
		sort.Strings(refs[fp])
		linked = append(linked, refs[fp])
	}
	require.ElementsMatch(t, [][]string{
		{"k8s/dup.yaml|v1/ConfigMap//cm"},
		{"k8s/dup.yaml|v1/ConfigMap//cm#2"},
		{"k8s/dup.yaml|v1/ConfigMap//cm", "k8s/dup.yaml|v1/ConfigMap//cm#2"},
	}, linked, "each document's finding links to its own row, and the finding the scan raised on both and kept once to both")
}

func TestInventoryLinksTerraformJSONFindings(t *testing.T) {
	tfjson := `{
  "resource": {
    "aws_s3_bucket": {
      "logs": {
        "bucket": "logs"
      },
      "pair": {
        "count": 2,
        "bucket": "pair",
        "tags": {
          "team": "data"
        }
      }
    }
  }
}
`
	// Compact JSON puts every block on one line; only the bad bucket is public.
	compact := `{"resource":{"aws_s3_bucket":{"bad":{"bucket":"bad","acl":"public-read"},"good":{"bucket":"good"}}}}` + "\n"
	root := writeRepo(t, map[string]string{"infra/main.tf.json": tfjson, "infra/compact.tf.json": compact})
	bucket := syntheticQuery("test-tf-bucket", "terraform", "Terraform", `	input.document[i].resource.aws_s3_bucket[name].bucket
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket[%s].bucket", [name])`)
	public := syntheticQuery("test-tf-public", "terraform", "Terraform", `	input.document[i].resource.aws_s3_bucket[name].acl == "public-read"
	typ := "aws_s3_bucket"
	key := sprintf("aws_s3_bucket.{{%s}}.acl", [name])`)
	inv, fingerprints := scanLinks(t, terraformParams(root), inventoryTestQuery, bucket, public)
	require.NotEmpty(t, fingerprints)
	require.Zero(t, inv.Stats.FindingsUnlinked, "every bucket finding belongs to a row")

	// Every block of a type shares the type's key in JSON: each row spans its
	// own object instead.
	lines := make(map[string][2]int)
	for _, r := range inv.Resources {
		lines[r.ResourceRef] = [2]int{r.CodeLocationLineStart, r.CodeLocationLineEnd}
	}
	require.Equal(t, map[string][2]int{
		"infra|aws_s3_bucket.logs":    {lineOf(t, tfjson, `"logs"`), lineOf(t, tfjson, `"bucket": "logs"`)},
		"infra|aws_s3_bucket.pair[0]": {lineOf(t, tfjson, `"pair"`), lineOf(t, tfjson, `"team"`) + 1},
		"infra|aws_s3_bucket.pair[1]": {lineOf(t, tfjson, `"pair"`), lineOf(t, tfjson, `"team"`) + 1},
		"infra|aws_s3_bucket.bad":     {1, 1},
		"infra|aws_s3_bucket.good":    {1, 1},
	}, lines)

	refs := linkedRefs(inv)
	perRow := make(map[string]int)
	for _, fp := range fingerprints {
		require.Contains(t, [][]string{
			{"infra|aws_s3_bucket.logs"},
			{"infra|aws_s3_bucket.pair[0]", "infra|aws_s3_bucket.pair[1]"},
			{"infra|aws_s3_bucket.bad"},
			{"infra|aws_s3_bucket.good"},
		}, refs[fp], "fingerprint %s links to its block only", fp)
		for _, ref := range refs[fp] {
			perRow[ref]++
		}
	}
	require.Equal(t, 3, perRow["infra|aws_s3_bucket.bad"], "the bad bucket has its three findings")
	require.Equal(t, 2, perRow["infra|aws_s3_bucket.good"], "the clean sibling on the same line gets no public-bucket finding")

	// A finding on a variable belongs to no resource, even one on its line.
	shared := `{"variable":{"env":{"default":"prod"}},"resource":{"aws_s3_bucket":{"one":{"bucket":"one"}}}}` + "\n"
	root = writeRepo(t, map[string]string{"infra/main.tf.json": shared})
	variable := syntheticQuery("test-tf-variable", "terraform", "Terraform", `	input.document[i].variable[name]
	typ := "variable"
	key := sprintf("variable[%s]", [name])`)
	inv, fingerprints = scanLinks(t, terraformParams(root), variable)
	require.Len(t, fingerprints, 1)
	require.Empty(t, inv.FindingLinks, "the bucket on the variable's line is not its resource")
	require.Equal(t, 1, inv.Stats.FindingsUnlinked)
}

func TestInventoryLinksAnsibleFindings(t *testing.T) {
	play := syntheticQuery("test-ansible-become", "ansible", "Ansible", `	play := input.document[i].playbooks[_]
	play.become == true
	typ := "play"
	name := play.name
	key := sprintf("name={{%s}}.become", [play.name])`)
	task := "    - name: Install nginx\n      ansible.builtin.apt:\n        name: nginx\n"
	for _, tasks := range []string{task, task + "    - name: Start nginx\n      ansible.builtin.service:\n        name: nginx\n"} {
		root := writeRepo(t, map[string]string{
			"site.yml": "- name: Web\n  hosts: all\n  become: true\n  tasks:\n" + tasks,
		})
		params := documentParams(root)
		params.Platform = []string{"Ansible"}

		inv, fingerprints := scanLinks(t, params, play)
		require.Len(t, fingerprints, 1)
		require.NotEmpty(t, inv.Resources)
		require.Equal(t, "apt", rowsByPath(inv)["plays[0].tasks[0]"].ResourceType)
		require.Empty(t, inv.FindingLinks, "a play-level finding belongs to no task, however many the play has")
		require.Equal(t, 1, inv.Stats.FindingsUnlinked)
	}

	// Two tasks the scan reports as one finding, each named by its place in
	// the document: the finding belongs to both.
	shell := syntheticQuery("test-ansible-shell", "ansible", "Ansible", `	some j
	task := input.document[i].playbooks[j]
	task.shell
	typ := "shell"
	name := task.name
	key := sprintf("playbooks.%d.shell", [j])`)
	root := writeRepo(t, map[string]string{
		"roles/web/tasks/main.yml": "- name: Run\n  shell: echo one\n- name: Run\n  shell: echo two\n",
	})
	params := documentParams(root)
	params.Platform = []string{"Ansible"}
	inv, fingerprints := scanLinks(t, params, shell)
	require.Len(t, fingerprints, 1, "the scan keeps one finding for the two tasks")
	require.ElementsMatch(t, []string{"roles/web/tasks/main.yml|tasks[0]", "roles/web/tasks/main.yml|tasks[1]"},
		linkedRefs(inv)[fingerprints[0]], "each task its search key names")
	require.Zero(t, inv.Stats.FindingsUnlinked)
}

func TestInventoryCloudFormationForEachCollections(t *testing.T) {
	const header = `Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Buckets:
`
	const template = `    - Bucket${Name}:
        Type: AWS::S3::Bucket
`
	const parameters = `Parameters:
  Names:
    Type: CommaDelimitedList
    Default: Blue,Green
`
	const nested = `    - Name
    - [Blue, Green]
    - Fn::ForEach::Types:
        - Type
        - [Bucket]
        - ${Type}${Name}:
            Type: AWS::S3::Bucket
`
	bucket := syntheticQuery("test-cfn-loop-bucket", "cloudFormation", "CloudFormation", `	resource := input.document[i].Resources[logical]
	typ := resource.Type
	typ == "AWS::S3::Bucket"
	name := logical
	key := sprintf("Resources.%s.Type", [logical])`)

	for _, tc := range []struct {
		name    string
		loop    string
		loopEnd int
	}{
		{"flow-style literal", "    - Name\n    - [Blue, Green]\n" + template, 7},
		{"block-style literal", "    - Name\n    -\n      - Blue\n      - Green\n" + template, 9},
		{"parameter reference", "    - Name\n    - !Ref Names\n" + template, 7},
		{"nested literal loops", nested, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{"stack.yaml": header + tc.loop + parameters})
			params := documentParams(root)
			params.Platform = []string{"CloudFormation"}
			inv, fingerprints := scanLinks(t, params, bucket)

			require.Len(t, inv.Resources, 2)
			rows := rowsByPath(inv)
			for _, id := range []string{"BucketBlue", "BucketGreen"} {
				require.Contains(t, rows, id)
				require.Equal(t, "AWS::S3::Bucket", rows[id].ResourceType)
				require.Equal(t, 3, rows[id].CodeLocationLineStart)
				require.Equal(t, tc.loopEnd, rows[id].CodeLocationLineEnd)
			}
			require.Len(t, fingerprints, 2)
			require.NotEqual(t, fingerprints[0], fingerprints[1])
			for _, finding := range readSARIFRun(t, params).Results {
				require.Len(t, finding.ResultLocations, 1)
				require.Equal(t, tc.loopEnd, finding.ResultLocations[0].PhysicalLocation.Region.StartLine)
			}
			refs := linkedRefs(inv)
			require.ElementsMatch(t, [][]string{{"stack.yaml|BucketBlue"}, {"stack.yaml|BucketGreen"}},
				[][]string{refs[fingerprints[0]], refs[fingerprints[1]]})
		})
	}
}

func TestInventoryCloudFormationForEachUnresolvedNestedCollection(t *testing.T) {
	const stack = `Transform: AWS::LanguageExtensions
Resources:
  Fn::ForEach::Colours:
    - Colour
    - [Blue, Green]
    - Fn::ForEach::Names:
        - Name
        - !Ref ${Colour}Names
        - ${Colour}${Name}Bucket:
            Type: AWS::S3::Bucket
Parameters:
  BlueNames:
    Type: CommaDelimitedList
  GreenNames:
    Type: CommaDelimitedList
    Default: Web
`
	query := syntheticQuery("test-cfn-nested-loop", "cloudFormation", "CloudFormation", `	resource := input.document[i].Resources[logical]
	typ := resource.Type
	typ == "AWS::S3::Bucket"
	name := logical
	key := sprintf("Resources.%s.Type", [logical])`)
	root := writeRepo(t, map[string]string{"stack.yaml": stack})
	params := documentParams(root)
	params.Platform = []string{"CloudFormation"}
	inv, fingerprints := scanLinks(t, params, query)

	require.Len(t, inv.Resources, 1)
	row := inv.Resources[0]
	require.Equal(t, "GreenWebBucket", row.ResourceAddress)
	require.Equal(t, 3, row.CodeLocationLineStart)
	require.Equal(t, 10, row.CodeLocationLineEnd)
	require.Len(t, fingerprints, 1)
	require.Equal(t, []string{"stack.yaml|GreenWebBucket"}, linkedRefs(inv)[fingerprints[0]])
	findings := readSARIFRun(t, params).Results
	require.Len(t, findings, 1)
	require.Len(t, findings[0].ResultLocations, 1)
	require.Equal(t, 10, findings[0].ResultLocations[0].PhysicalLocation.Region.StartLine)
}

func TestInventoryDeduplicatedFindingsKeepEveryResource(t *testing.T) {
	// The rule names a bucket by its BucketName, which both share: the scan
	// reports one finding for the two.
	versioning := syntheticQuery("test-cfn-versioning", "cloudFormation", "CloudFormation", `	resource := input.document[i].Resources[logical]
	resource.Type == "AWS::S3::Bucket"
	typ := resource.Type
	name := resource.Properties.BucketName
	key := sprintf("Resources.%s.Properties", [logical])`)
	stack := "Resources:\n  Logs:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: shared\n" +
		"  Backup:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: shared\n" +
		"  Queue:\n    Type: AWS::SQS::Queue\n"
	root := writeRepo(t, map[string]string{"cfn/stack.yaml": stack})
	params := documentParams(root)
	params.Platform = []string{"CloudFormation"}

	inv, fingerprints := scanLinks(t, params, versioning)
	require.Len(t, fingerprints, 1, "the scan reports one finding for both buckets")
	require.ElementsMatch(t, []string{"cfn/stack.yaml|Logs", "cfn/stack.yaml|Backup"}, linkedRefs(inv)[fingerprints[0]],
		"the finding links to every bucket it stands for, and not to the queue")
	require.Zero(t, inv.Stats.FindingsUnlinked)

	// Without an inventory the scan is the same.
	params.InventoryPath = ""
	withoutInventory, withInventory := sarifResults(t, params, versioning), sarifResults(t, documentParamsWithInventory(t, root), versioning)
	require.Equal(t, withoutInventory, withInventory)
}

// sarifResults scans and returns the SARIF results, less the execution time.
func sarifResults(t *testing.T, params *Parameters, queries ...model.QueryMetadata) string {
	t.Helper()
	params.OutputPath = t.TempDir()
	params.OutputName = "result"
	params.ReportFormats = []string{"sarif"}
	ctx := context.Background()
	c, err := NewClient(ctx, params, &consolePrinter.Printer{})
	require.NoError(t, err)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: queries}, nil
	}
	_, err = c.PerformScan(ctx)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
	require.NoError(t, err)
	return string(executionTime.ReplaceAll(data, []byte("DATADOG_EXECUTION_TIME_SECS:")))
}

func documentParamsWithInventory(t *testing.T, root string) *Parameters {
	params := documentParams(root)
	params.Platform = []string{"CloudFormation"}
	params.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	return params
}

func TestInventoryAzureFindingAttributionAndSARIFParity(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, prefix := range []string{"", "{}\n---\n", "<<: {}\n---\n"} {
			for _, suppress := range []bool{false, true} {
				t.Run(fmt.Sprint(legacy, prefix, suppress), func(t *testing.T) {
					comment := ""
					if suppress {
						comment = "    # dd-iac-scan ignore-line\n"
					}
					content := "stages:\n- stage: Build\n  jobs:\n  - job: same\n    steps: [{script: echo safe}]\n  - job: same\n    steps:\n" + comment + "    - script: curl unsafe | sh\n"
					content = prefix + content
					root := writeRepo(t, map[string]string{"azure-pipelines.yml": content})
					rule := syntheticQuery("test-azure-source", "cicd", "CICD", `
 job := input.document[i].stages[0].jobs[1]
 job.steps[0].script == "curl unsafe | sh"
 typ := "job"
 name := job.job
 key := "stages.0.jobs.1.steps.0.script"`)
					if legacy {
						rule = syntheticQuery("test-azure-source", "cicd", "CICD", `
 job := input.document[i].stages[0].jobs[1]
 job.steps[0].script == "curl unsafe | sh"
 typ := "job"
 name := job.job
 key := "script={{curl unsafe | sh}}"`)
					}
					params := documentParams(root)
					params.Platform = []string{"CICD"}
					inv, fps := scanLinks(t, params, rule)
					require.Len(t, inv.Resources, 3)
					require.Len(t, fps, 1, "SARIF retains suppressed results with an accepted suppression")
					require.Equal(t, []string{"azure-pipelines.yml|stages[0].jobs[1]"}, linkedRefs(inv)[fps[0]])
					results := readSARIFRun(t, params).Results
					line := 8
					if suppress {
						line = 9
						require.Len(t, results[0].Suppressions, 1)
						require.Equal(t, "accepted", results[0].Suppressions[0].Status)
					} else {
						require.Empty(t, results[0].Suppressions)
					}
					line += strings.Count(prefix, "\n")
					require.Equal(t, line, results[0].ResultLocations[0].PhysicalLocation.Region.StartLine)

					with, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
					require.NoError(t, err)
					params.InventoryPath = ""
					scanWithRules(t, context.Background(), params, rule)
					without, err := os.ReadFile(filepath.Join(params.OutputPath, "result.sarif"))
					require.NoError(t, err)
					require.Equal(t, string(executionTime.ReplaceAll(with, []byte("TIME"))), string(executionTime.ReplaceAll(without, []byte("TIME"))))
				})
			}
		}
	}
}

func TestInventoryAzureSharedFlowLineAttribution(t *testing.T) {
	for _, structural := range []bool{false, true} {
		t.Run(fmt.Sprint(structural), func(t *testing.T) {
			content := "{}\n---\njobs: [{job: first,\n steps: [{script: echo safe},\n {script: curl unsafe | sh}]}, {job: second, steps: [{script: echo safe}]}]\n"
			root := writeRepo(t, map[string]string{"azure-pipelines.yml": content})
			key := "script={{curl unsafe | sh}}"
			if structural {
				key = "jobs.0.steps.1.script"
			}
			rule := syntheticQuery("test-azure-flow", "cicd", "CICD", fmt.Sprintf(`
 job := input.document[i].jobs[0]
 job.steps[1].script == "curl unsafe | sh"
 typ := "job"
 name := job.job
 key := %q`, key))
			params := documentParams(root)
			params.Platform = []string{"CICD"}
			inv, fps := scanLinks(t, params, rule)
			require.Len(t, inv.Resources, 2)
			require.Len(t, fps, 1)
			results := readSARIFRun(t, params).Results
			require.Equal(t, 5, results[0].ResultLocations[0].PhysicalLocation.Region.StartLine)
			if structural {
				require.Equal(t, []string{"azure-pipelines.yml|jobs[0]"}, linkedRefs(inv)[fps[0]])
			} else {
				require.Empty(t, inv.FindingLinks, "a line shared by siblings cannot establish legacy ownership")
			}
		})
	}
}

func TestInventoryCIConvertedDocumentOwnership(t *testing.T) {
	type ciProvider struct {
		path, body, rule, ref, typedPath string
	}
	providers := map[string]ciProvider{
		"github": {".github/workflows/ci.yml", "jobs: {build: {steps: [{run: %s}]}}\n", `job := input.document[i].jobs.build
 value := job.steps[0].run
 key := "jobs.build.steps.0.run"`, "jobs.build", `["jobs", "build", "steps", 0, "run"]`},
		"gitlab": {".gitlab-ci.yml", "build: {script: %s}\n", `job := input.document[i].build
 value := job.script
 key := "build.script"`, "build", `["build", "script"]`},
		"azure": {"azure-pipelines.yml", "jobs: [{job: build, steps: [{script: %s}]}]\n", `job := input.document[i].jobs[0]
 value := job.steps[0].script
 key := "jobs.0.steps.0.script"`, "jobs[0]", `["jobs", 0, "steps", 0, "script"]`},
	}

	cases := []struct {
		provider, gap, selector string
	}{
		{"github", "<<: {}", "dotted"},
		{"github", "<<: [{}, {}]", "typed"},
		{"gitlab", "<<: [&empty {}, *empty]", "legacy"},
		{"gitlab", "{}\n---\n<<: {}\n---\n[]", "dotted"},
		{"azure", "<<: {}", "legacy"},
		{"azure", "{}\n---\n<<: {}\n---\n[]", "typed"},
	}

	for _, c := range cases {
		tc := providers[c.provider]
		t.Run(fmt.Sprintf("%s/%s/%s", c.provider, c.selector, strings.ReplaceAll(c.gap, "\n", "\\n")), func(t *testing.T) {
			content := c.gap + "\n---\n" + fmt.Sprintf(tc.body, "echo safe") + "---\n" + c.gap + "\n---\n" + fmt.Sprintf(tc.body, "curl unsafe | sh") + "---\n" + c.gap + "\n"
			paths := []string{tc.path, "nested/" + tc.path}
			// GitHub canonical workflows must remain directly under workflows.
			if strings.HasPrefix(tc.path, ".github/") {
				paths[1] = ".github/workflows/second.yml"
			}
			root := writeRepo(t, map[string]string{paths[0]: content, paths[1]: content})
			body := tc.rule
			if c.selector == "legacy" {
				at := strings.Index(body, "key :=")
				field := "script"
				if strings.HasPrefix(tc.path, ".github/") {
					field = "run"
				}
				body = body[:at] + fmt.Sprintf("key := %q", field+"={{curl unsafe | sh}}")
			}
			rule := syntheticQuery("ci-conversion", "cicd", "CICD", body+`
 value == "curl unsafe | sh"
 typ := "job"
 name := "build"`)
			if c.selector == "typed" {
				rule.Content = strings.Replace(rule.Content, `"searchKey": key,`, `"path": `+tc.typedPath+`,`, 1)
				rule.Content = strings.Replace(rule.Content, `"documentId":`, `"_dd_id":`, 1)
			}
			params := documentParams(root)
			params.Platform = []string{"CICD"}
			inv, fps := scanLinks(t, params, rule)
			require.Len(t, inv.Resources, 4, "both valid documents survive in both files")
			require.Len(t, fps, 2)
			refs := linkedRefs(inv)
			got := []string{}
			for _, fp := range fps {
				got = append(got, refs[fp]...)
			}
			require.ElementsMatch(t, []string{paths[0] + "|" + tc.ref + "#2", paths[1] + "|" + tc.ref + "#2"}, got)
			expectedLine := strings.Count(content[:strings.Index(content, "curl unsafe")], "\n") + 1
			for _, result := range readSARIFRun(t, params).Results {
				require.Equal(t, expectedLine, result.ResultLocations[0].PhysicalLocation.Region.StartLine)
			}
		})
	}
}

func TestInventoryCIUnicodeLocationsAndSuppressions(t *testing.T) {
	type ciProvider struct {
		path, body, selectJob, key, typed, ref string
	}
	providers := map[string]ciProvider{
		"github": {".github/workflows/a.yml", "jobs:\n  safe:\n    steps: [{run: echo safe}]\n  unsafe:\n    steps:\n%s    - run: curl unsafe | sh\n", "job := input.document[i].jobs.unsafe\n value := job.steps[0].run", "jobs.unsafe.steps.0.run", `["jobs","unsafe","steps",0,"run"]`, "jobs.unsafe"},
		"gitlab": {"a/.gitlab-ci.yml", "safe: {script: echo safe}\nunsafe:\n%s  script: curl unsafe | sh\n", "job := input.document[i].unsafe\n value := job.script", "unsafe.script", `["unsafe","script"]`, "unsafe"},
		"azure":  {"a/azure-pipelines.yml", "jobs:\n- job: safe\n  steps: [{script: echo safe}]\n- job: unsafe\n  steps:\n%s  - script: curl unsafe | sh\n", "job := input.document[i].jobs[1]\n value := job.steps[0].script", "jobs.1.steps.0.script", `["jobs",1,"steps",0,"script"]`, "jobs[1]"},
	}

	// Representative coverage across all providers, Unicode separator classes,
	// repeat counts, selector types, and suppression states.
	cases := []struct {
		name     string
		provider string
		sep      string
		count    int
		selector string
		suppress bool
	}{
		{"github_lf_dotted", "github", "\n", 3, "dotted", false},
		{"github_crlf_legacy_suppressed", "github", "\r\n", 20, "legacy", true},
		{"github_mixed_ls_nel_ps_typed_suppressed", "github", "\u2028\u0085\n\u2029", 20, "typed", true},
		{"gitlab_cr_typed", "gitlab", "\r", 3, "typed", false},
		{"gitlab_nel_dotted_suppressed", "gitlab", "\u0085", 20, "dotted", true},
		{"gitlab_ls_legacy", "gitlab", "\u2028", 3, "legacy", false},
		{"azure_ps_legacy_suppressed", "azure", "\u2029", 20, "legacy", true},
		{"azure_mixed_cr_crlf_unicode_dotted", "azure", "\r\u2028\u0085\r\n\u2029", 20, "dotted", false},
		{"azure_mixed_ls_nel_ps_typed_suppressed", "azure", "\u2028\u0085\n\u2029", 3, "typed", true},
	}

	for _, c := range cases {
		tc := providers[c.provider]
		t.Run(c.name, func(t *testing.T) {
			comment := ""
			if c.suppress {
				comment = "  # dd-iac-scan ignore-line\n"
				if strings.HasPrefix(tc.path, ".github/") {
					comment = "    # dd-iac-scan ignore-line\n"
				}
			}
			plain := fmt.Sprintf(tc.body, "")
			source := "# header" + strings.Repeat(c.sep, c.count) + "\n<<: {}\n---\n" + fmt.Sprintf(tc.body, comment)
			control := "b/" + filepath.Base(tc.path)
			if strings.HasPrefix(tc.path, ".github/") {
				control = ".github/workflows/b.yml"
			}
			root := writeRepo(t, map[string]string{tc.path: source, control: plain})
			key := tc.key
			if c.selector == "legacy" {
				field := "script"
				if strings.HasPrefix(tc.path, ".github/") {
					field = "run"
				}
				key = field + "={{curl unsafe | sh}}"
			}
			rule := syntheticQuery("ci-unicode", "cicd", "CICD", tc.selectJob+fmt.Sprintf("\n value == %q\n typ := %q\n name := %q\n key := %q", "curl unsafe | sh", "job", "unsafe", key))
			if c.selector == "typed" {
				rule.Content = strings.Replace(rule.Content, `"documentId":`, `"_dd_id":`, 1)
				rule.Content = strings.Replace(rule.Content, `"searchKey": key,`, `"path": `+tc.typed+`,`, 1)
			}
			params := documentParams(root)
			params.Platform = []string{"CICD"}
			inv, fps := scanLinks(t, params, rule)
			require.Len(t, fps, 2, "one unusual file cannot drop another file's result")
			require.Len(t, inv.Resources, 4, "safe and unsafe declarations survive")
			for _, row := range inv.Resources {
				if row.ResourceName != "unsafe" {
					continue
				}
				text := plain
				if row.CodeLocationFilename == tc.path {
					text = source
				}
				marker := "unsafe:"
				if strings.Contains(tc.path, "azure-pipelines") {
					marker = "job: unsafe"
				}
				start := strings.Count(text[:strings.Index(text, marker)], "\n") + 1
				require.Equal(t, start, row.CodeLocationLineStart)
				require.LessOrEqual(t, row.CodeLocationLineStart, row.CodeLocationLineEnd)
			}
			require.Len(t, inv.FindingLinks, 2)
			refs := linkedRefs(inv)
			require.ElementsMatch(t, []string{tc.path + "|" + tc.ref, control + "|" + tc.ref}, append(refs[fps[0]], refs[fps[1]]...))
			for _, result := range readSARIFRun(t, params).Results {
				uri := result.ResultLocations[0].PhysicalLocation.ArtifactLocation.ArtifactURI
				text := plain
				isUnusual := strings.HasSuffix(uri, tc.path)
				if isUnusual {
					text = source
				}
				expected := strings.Count(text[:strings.Index(text, "curl unsafe")], "\n") + 1
				require.Equal(t, expected, result.ResultLocations[0].PhysicalLocation.Region.StartLine)
				if c.suppress && isUnusual {
					require.Len(t, result.Suppressions, 1)
					require.Equal(t, "accepted", result.Suppressions[0].Status)
				} else {
					require.Empty(t, result.Suppressions)
				}
			}
		})
	}
}
