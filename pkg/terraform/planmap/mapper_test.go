/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

// Two roots declare the same bucket and module call; the plan is kept in a shared directory.
var mappingHCL = map[string]string{
	"env/prod/main.tf": `resource "aws_s3_bucket" "logs" {
  bucket = "prod-logs"
  acl    = "public-read"
}

module "network" {
  source = "../../modules/network"
  cidr   = "10.0.0.0/16"
}

resource "aws_instance" "web" {
  count = 2
  ami   = "ami-1"
}
`,
	"env/staging/main.tf": `resource "aws_s3_bucket" "logs" {
  bucket = "staging-logs"
  acl    = "public-read"
}

module "network" {
  source = "../../modules/network"
  cidr   = "10.1.0.0/16"
}
`,
	"modules/network/main.tf": `resource "aws_vpc" "this" {
  cidr_block         = var.cidr
  enable_dns_support = false
}
resource "aws_flow_log" "this" {
  traffic_type = var.traffic_type
}
module "subnets" {
  source = "../subnets"
  public = true
}
`,
	"modules/network/variables.tf": `variable "cidr" {}
variable "traffic_type" {
  default = "REJECT"
}
`,
	"modules/subnets/main.tf": `variable "public" {}
resource "aws_subnet" "this" {
  map_public_ip_on_launch = var.public
}
`,
}

const mappingPlan = `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
         "values": {"bucket": "prod-logs", "acl": "public-read"}},
        {"address": "aws_instance.web[0]", "mode": "managed", "type": "aws_instance", "name": "web", "index": 0,
         "values": {"ami": "ami-1"}},
        {"address": "aws_instance.web[1]", "mode": "managed", "type": "aws_instance", "name": "web", "index": 1,
         "values": {"ami": "ami-1"}}
      ],
      "child_modules": [
        {
          "address": "module.network",
          "resources": [
            {"address": "module.network.aws_vpc.this", "mode": "managed", "type": "aws_vpc", "name": "this",
             "values": {"cidr_block": "10.0.0.0/16", "enable_dns_support": false}},
            {"address": "module.network.aws_flow_log.this", "mode": "managed", "type": "aws_flow_log", "name": "this",
             "values": {"traffic_type": "REJECT"}}
          ],
          "child_modules": [
            {
              "address": "module.network.module.subnets",
              "resources": [
                {"address": "module.network.module.subnets.aws_subnet.this", "mode": "managed", "type": "aws_subnet",
                 "name": "this", "values": {"map_public_ip_on_launch": true}}
              ]
            }
          ]
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
         "expressions": {"acl": {"constant_value": "public-read"}}},
        {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
         "expressions": {"ami": {"constant_value": "ami-1"}}}
      ],
      "module_calls": {
        "network": {
          "source": "../../modules/network",
          "expressions": {"cidr": {"constant_value": "10.0.0.0/16"}},
          "module": {
            "resources": [
              {"address": "aws_vpc.this", "mode": "managed", "type": "aws_vpc", "name": "this",
               "expressions": {"cidr_block": {"references": ["var.cidr"]},
                               "enable_dns_support": {"constant_value": false}}},
              {"address": "aws_flow_log.this", "mode": "managed", "type": "aws_flow_log", "name": "this",
               "expressions": {"traffic_type": {"references": ["var.traffic_type"]}}}
            ],
            "variables": {"cidr": {}, "traffic_type": {"default": "REJECT"}},
            "module_calls": {
              "subnets": {
                "source": "../subnets",
                "expressions": {"public": {"constant_value": true}},
                "module": {
                  "resources": [
                    {"address": "aws_subnet.this", "mode": "managed", "type": "aws_subnet", "name": "this",
                     "expressions": {"map_public_ip_on_launch": {"references": ["var.public"]}}}
                  ],
                  "variables": {"public": {}}
                }
              }
            }
          }
        }
      }
    }
  }
}`

// mappingScan registers the HCL of mappingHCL under root, as the HCL parser does during a scan,
// and parses plan at planPath. The HCL is only reachable through the returned filesystem.
func mappingScan(t *testing.T, root, planPath, plan string) (*testMapping, *model.FileMetadata) {
	t.Helper()
	ctx := context.Background()
	reg := newTestRegistry()
	files := make(map[string][]byte, len(mappingHCL))
	for rel, content := range mappingHCL {
		path := filepath.Join(root, rel)
		files[path] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}

	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	file := &model.FileMetadata{
		FilePath:          planPath,
		Kind:              model.KindTerraformPlan,
		OriginalData:      plan,
		LineInfoDocument:  docs[0],
		LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	return reg.mapping(vfs.NewMemFS(files), hcl), file
}

func TestMapper_MapsToHCL(t *testing.T) {
	root := "/repo"
	tfplan, file := mappingScan(t, root, "/repo/plans/prod.tfplan.json", mappingPlan)
	prod := filepath.Join(root, "env/prod/main.tf")
	network := filepath.Join(root, "modules/network/main.tf")

	tests := []struct {
		name      string
		searchKey string
		wantFile  string
		wantLine  int
		wantKey   string
	}{
		{
			// The staging root declares the same bucket; the plan's content says prod.
			name: "root resource attribute", searchKey: "aws_s3_bucket[logs].acl",
			wantFile: prod, wantLine: 3, wantKey: "aws_s3_bucket[logs].acl",
		},
		{
			name: "root resource level", searchKey: "aws_s3_bucket[logs]",
			wantFile: prod, wantLine: 1, wantKey: "aws_s3_bucket[logs]",
		},
		{
			name: "count instance 0", searchKey: "aws_instance[web[0]].ami",
			wantFile: prod, wantLine: 13, wantKey: "aws_instance[web].ami",
		},
		{
			name: "count instance 1", searchKey: "aws_instance[web[1]].ami",
			wantFile: prod, wantLine: 13, wantKey: "aws_instance[web].ami",
		},
		{
			name: "value set by the module call", searchKey: "aws_vpc[module.network.this].cidr_block",
			wantFile: prod, wantLine: 8, wantKey: "module[network].cidr",
		},
		{
			name: "value hardcoded in the module", searchKey: "aws_vpc[module.network.this].enable_dns_support",
			wantFile: network, wantLine: 3, wantKey: "aws_vpc[this].enable_dns_support",
		},
		{
			name: "value from a module variable default", searchKey: "aws_flow_log[module.network.this].traffic_type",
			wantFile: filepath.Join(root, "modules/network/variables.tf"), wantLine: 3,
			wantKey: "variable[traffic_type].default",
		},
		{
			name: "nested module call", searchKey: "aws_subnet[module.network.module.subnets.this].map_public_ip_on_launch",
			wantFile: network, wantLine: 10, wantKey: "module[subnets].public",
		},
		{
			// A custom search key the plan document cannot be walked with is still mapped once
			// the plan line detector finds it.
			name: "custom search key", searchKey: "aws_s3_bucket.logs.acl",
			wantFile: prod, wantLine: 3, wantKey: "aws_s3_bucket[logs].acl",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tfplan.locate(context.Background(), file, tt.searchKey)
			require.Equal(t, tt.wantFile, got.ResolvedFile)
			require.Equal(t, tt.wantLine, got.Line)
			require.Equal(t, tt.wantKey, got.TransformedSearchKey)
			require.NotEmpty(t, got.LineWithVulnerability)
			fixable := strings.HasPrefix(tt.wantKey, "aws_")
			require.Equal(t, fixable, got.RemediationLocation.Start.Line > 0,
				"a fix is offered on the resource block only, not on a module call or variable")
			require.NotNil(t, got.TFPlanResource)
		})
	}
}

func TestMapper_UnmappedStaysOnPlan(t *testing.T) {
	tfplan, file := mappingScan(t, "/repo", "/repo/plans/prod.tfplan.json", `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q",
     "values": {"name": "q"}}
  ]}}
}`)
	got := tfplan.locate(context.Background(), file, "aws_sqs_queue[q].name")
	require.Equal(t, file.FilePath, got.ResolvedFile, "an address no HCL declares is reported on the plan")

	// Nor is any address when the scan registered no HCL at all.
	got = newTestRegistry().mapping(nil, detector.NewDetectLine(3)).locate(context.Background(), file, "aws_sqs_queue[q].name")
	require.Equal(t, file.FilePath, got.ResolvedFile)
}

func TestMapper_PlanWithoutConfiguration(t *testing.T) {
	// Without a configuration section, the root is matched from the plan's resource addresses.
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "values": {"acl": "public-read"}},
    {"address": "aws_instance.web[0]", "mode": "managed", "type": "aws_instance", "name": "web", "index": 0,
     "values": {"ami": "ami-1"}}
  ]}}
}`
	tfplan, file := mappingScan(t, "/repo", "/repo/plans/prod.tfplan.json", plan)
	got := tfplan.locate(context.Background(), file, "aws_s3_bucket[logs].acl")
	require.Equal(t, filepath.FromSlash("/repo/env/prod/main.tf"), got.ResolvedFile)
	require.Equal(t, 3, got.Line)
}

func TestMapper_PlanResource(t *testing.T) {
	tfplan, file := mappingScan(t, "/repo", "/repo/plans/prod.tfplan.json", mappingPlan)

	got := tfplan.locate(context.Background(), file, "aws_subnet[module.network.module.subnets.this].map_public_ip_on_launch")
	require.NotNil(t, got.TFPlanResource.ModuleCallComments, "the caller's comments, for its suppressions")
	got.TFPlanResource.ModuleCallComments = nil
	require.Equal(t, &model.TFPlanResource{
		Address:         "module.network.module.subnets.aws_subnet.this",
		DocumentKey:     "module.network.module.subnets.this",
		Name:            "this",
		DeclarationFile: filepath.FromSlash("/repo/modules/subnets/main.tf"),
		ModuleInstance:  "module.network.module.subnets",
		ModuleConfig:    "module.network.module.subnets",
		ModuleCallFile:  filepath.FromSlash("/repo/env/prod/main.tf"),
		ModuleCallLine:  6,
	}, got.TFPlanResource)

	got = tfplan.locate(context.Background(), file, "aws_instance[web[1]].ami")
	require.Equal(t, &model.TFPlanResource{
		Address:         "aws_instance.web[1]",
		DocumentKey:     "web[1]",
		Name:            "web",
		DeclarationFile: filepath.FromSlash("/repo/env/prod/main.tf"),
	}, got.TFPlanResource)
}

// A module the scan downloaded is outside the scanned code: a plan finding on its resources is
// reported at the scanned module call, as the HCL scan reports the module's own findings, while
// keeping the module file as the file it is declared in.
func TestMapper_DownloadedModuleReportedAtCall(t *testing.T) {
	ctx := context.Background()
	hclFiles := map[string]string{
		"/repo/root/main.tf": "module \"s3\" {\n  source = \"terraform-aws-modules/s3-bucket/aws\"\n  bucket = \"logs\"\n}\n",
		"/cache/s3/main.tf":  "variable \"bucket\" {}\nresource \"aws_s3_bucket\" \"this\" {\n  bucket = var.bucket\n  acl    = \"public-read\"\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}
	reg.remoteModules(func(_, source, _, _ string) (string, bool) {
		return "/cache/s3", source == "terraform-aws-modules/s3-bucket/aws"
	}, []string{"/cache"})
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.s3", "resources": [
    {"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"bucket": "logs", "acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"s3": {
    "source": "terraform-aws-modules/s3-bucket/aws",
    "expressions": {"bucket": {"constant_value": "logs"}},
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"bucket": {"references": ["var.bucket"]}, "acl": {"constant_value": "public-read"}}}],
      "variables": {"bucket": {}}}}}}}
}`
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), "/repo/root/plan.json", 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: "/repo/root/plan.json", Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	for _, searchKey := range []string{"aws_s3_bucket[module.s3.this].acl", "aws_s3_bucket[module.s3.this].bucket"} {
		got := tfplan.locate(ctx, file, searchKey)
		require.Equal(t, "/repo/root/main.tf", got.ResolvedFile, searchKey)
		require.NotNil(t, got.TFPlanResource, searchKey)
		require.Equal(t, "/cache/s3/main.tf", got.TFPlanResource.DeclarationFile, searchKey)
		require.Equal(t, "module.s3", got.TFPlanResource.ModuleInstance, searchKey)
	}
}

// A root resource only a downloaded module declares is not mapped there: the location would be
// outside the scanned code and the finding dropped, so it stays on the plan.
func TestMapper_RootResourceNotMappedToDownloadedModule(t *testing.T) {
	ctx := context.Background()
	hcl := "resource \"aws_s3_bucket\" \"logs\" {\n  acl = \"public-read\"\n}\n"
	reg := newTestRegistry()
	_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(hcl), "/cache/downloaded/main.tf", 1)
	require.NoError(t, err)
	reg.remoteModules(func(string, string, string, string) (string, bool) { return "", false }, []string{"/cache"})
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "values": {"acl": "public-read"}}]}},
  "configuration": {"root_module": {"resources": [{"address": "aws_s3_bucket.logs", "mode": "managed",
    "type": "aws_s3_bucket", "name": "logs", "expressions": {"acl": {"constant_value": "public-read"}}}]}}
}`
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), "/repo/plans/plan.json", 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: "/repo/plans/plan.json", Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	detectLine := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(map[string][]byte{"/cache/downloaded/main.tf": []byte(hcl)}), detectLine)

	got := tfplan.locate(ctx, file, "aws_s3_bucket[logs].acl")
	require.Equal(t, file.FilePath, got.ResolvedFile)
	require.Positive(t, got.Line)
}

// An HCL file checked out as a link placeholder (a symbolic link without symlink support) is read
// through to its target, as the Terraform parser reads it, for the finding's lines and comments.
func TestMapper_LinkPlaceholderSource(t *testing.T) {
	ctx := context.Background()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(repo, ".git"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(repo, "root"), 0o755))
	shared := "resource \"aws_s3_bucket\" \"logs\" {\n  # dd-iac-scan ignore-line\n  acl = \"public-read\"\n}\n"
	require.NoError(t, os.WriteFile(filepath.Join(repo, "shared.tf"), []byte(shared), 0o644))
	mainPath := filepath.Join(repo, "root", "main.tf")
	require.NoError(t, os.WriteFile(mainPath, []byte("../shared.tf"), 0o644))

	reg := newTestRegistry()
	parser := parserFor(reg)
	resolved, _, err := parser.Resolve(ctx, []byte("../shared.tf"), mainPath, 1)
	require.NoError(t, err)
	require.Equal(t, shared, string(resolved))
	_, _, _, _, err = parser.Parse(ctx, resolved, mainPath, 1)
	require.NoError(t, err)

	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "values": {"acl": "public-read"}}
  ]}},
  "resource_changes": [{"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket",
    "name": "logs", "change": {"actions": ["create"]}}]
}`
	planPath := filepath.Join(repo, "root", "plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.DiskFS{}, hcl)

	got := tfplan.locate(ctx, file, "aws_s3_bucket[logs].acl")
	require.Equal(t, mainPath, got.ResolvedFile)
	require.Equal(t, 3, got.Line)
	require.Contains(t, got.LineWithVulnerability, "public-read")
	require.NotNil(t, got.ReportedComments)
	require.Contains(t, got.ReportedComments.IgnoreLines, 3, "the target's ignore comment applies")
}

// A nested attribute is mapped by its own origin hint, not by a sibling's: http_tokens, hardcoded
// in the module, stays on the module's line next to an http_endpoint the module call sets.
func TestMapper_NestedAttributeOwnOrigin(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/compute/main.tf")
	hclFiles := map[string]string{
		root: "module \"compute\" {\n  source   = \"../modules/compute\"\n  endpoint = \"enabled\"\n}\n",
		module: "variable \"endpoint\" {}\n" +
			"resource \"aws_instance\" \"this\" {\n  metadata_options {\n    http_endpoint = var.endpoint\n" +
			"    http_tokens   = \"optional\"\n  }\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.compute", "resources": [
    {"address": "module.compute.aws_instance.this", "mode": "managed", "type": "aws_instance", "name": "this",
     "values": {"metadata_options": [{"http_endpoint": "enabled", "http_tokens": "optional"}]}}]}]}},
  "resource_changes": [{"address": "module.compute.aws_instance.this", "mode": "managed", "type": "aws_instance",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"compute": {
    "source": "../modules/compute",
    "expressions": {"endpoint": {"constant_value": "enabled"}},
    "module": {"resources": [{"address": "aws_instance.this", "mode": "managed", "type": "aws_instance",
      "name": "this", "expressions": {"metadata_options": [{
        "http_endpoint": {"references": ["var.endpoint"]}, "http_tokens": {"constant_value": "optional"}}]}}],
      "variables": {"endpoint": {}}}}}}}
}`
	planPath := filepath.FromSlash("/repo/root/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	got := tfplan.locate(ctx, file, "aws_instance[module.compute.this].metadata_options.http_tokens")
	require.Equal(t, module, got.ResolvedFile)
	require.Equal(t, 5, got.Line)

	got = tfplan.locate(ctx, file, "aws_instance[module.compute.this].metadata_options.http_endpoint")
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 3, got.Line)

	// A finding on the whole block still ranks its sub-attributes: the caller's input comes first.
	got = tfplan.locate(ctx, file, "aws_instance[module.compute.this].metadata_options")
	require.Equal(t, root, got.ResolvedFile)
}

// An ignore comment on a module call's header line suppresses the plan findings reported in that
// call, as it suppresses the HCL scan's findings of the module; one on another line of the call
// does not.
func TestMapper_ModuleCallHeaderIgnore(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/cache/s3/main.tf")
	hclFiles := map[string]string{
		root: "# dd-iac-scan ignore-line\n" +
			"module \"s3\" {\n  source = \"terraform-aws-modules/s3-bucket/aws\"\n  bucket = \"logs\"\n}\n" +
			"module \"other\" {\n  source = \"terraform-aws-modules/s3-bucket/aws\"\n  # dd-iac-scan ignore-line\n" +
			"  version = \"1.0.0\"\n  bucket  = \"other\"\n}\n",
		module: "variable \"bucket\" {}\nresource \"aws_s3_bucket\" \"this\" {\n  bucket = var.bucket\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}
	reg.remoteModules(func(_, source, _, _ string) (string, bool) {
		return filepath.FromSlash("/cache/s3"), source == "terraform-aws-modules/s3-bucket/aws"
	}, []string{filepath.FromSlash("/cache")})
	call := func(name, bucket string) string {
		return `"` + name + `": {"source": "terraform-aws-modules/s3-bucket/aws",
      "expressions": {"bucket": {"constant_value": "` + bucket + `"}},
      "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
        "name": "this", "expressions": {"bucket": {"references": ["var.bucket"]}}}], "variables": {"bucket": {}}}}`
	}
	resource := func(name, bucket string) string {
		return `{"address": "module.` + name + `", "resources": [{"address": "module.` + name + `.aws_s3_bucket.this",
      "mode": "managed", "type": "aws_s3_bucket", "name": "this", "values": {"bucket": "` + bucket + `"}}]}`
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [` + resource("s3", "logs") + `, ` + resource("other", "other") + `]}},
  "resource_changes": [
    {"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this", "change": {"actions": ["create"]}},
    {"address": "module.other.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this", "change": {"actions": ["create"]}}
  ],
  "configuration": {"root_module": {"module_calls": {` + call("s3", "logs") + `, ` + call("other", "other") + `}}}
}`
	planPath := filepath.FromSlash("/repo/root/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	got := tfplan.locate(ctx, file, "aws_s3_bucket[module.s3.this].bucket")
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 4, got.Line, "reported on the call's argument")
	require.Contains(t, got.ReportedComments.IgnoreLines, 4, "the header's ignore comment covers the call")

	got = tfplan.locate(ctx, file, "aws_s3_bucket[module.other.this].bucket")
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 10, got.Line)
	require.Contains(t, got.ReportedComments.IgnoreLines, 9, "the comment ignores its own next line")
	require.NotContains(t, got.ReportedComments.IgnoreLines, 10, "an ignore comment elsewhere in the call does not apply")
}

// A block of an override file replaces the arguments it sets: a finding on such an argument is
// reported at the last override file setting it, in lexical order, and any other at the primary
// block, even when an override file sorts before the primary file.
func TestMapper_OverrideFiles(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("main.tf"): "resource \"aws_db_instance\" \"db\" {\n  engine            = \"postgres\"\n" +
			"  storage_encrypted = true\n  publicly_accessible = true\n  port = 5432\n}\n",
		path("a_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  port = 5433\n}\n",
		path("override.tf"):   "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n  port = 5434\n}\n",
		path("z_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  # a comment\n  port = 5435\n}\n",
		// An override file of a sibling directory is not applied to this root.
		filepath.FromSlash("/other/override.tf"): "resource \"aws_db_instance\" \"db\" {\n  publicly_accessible = false\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
     "values": {"engine": "postgres", "storage_encrypted": false, "publicly_accessible": true, "port": 5435}}
  ]}},
  "resource_changes": [{"address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
    "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"resources": [{"address": "aws_db_instance.db", "mode": "managed",
    "type": "aws_db_instance", "name": "db", "expressions": {"engine": {"constant_value": "postgres"}}}]}}
}`
	planPath := path("plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	for _, tt := range []struct {
		searchKey string
		file      string
		line      int
	}{
		{"aws_db_instance[db].storage_encrypted", "override.tf", 2},
		{"aws_db_instance[db].port", "z_override.tf", 3},
		{"aws_db_instance[db].publicly_accessible", "main.tf", 4},
		{"aws_db_instance[db]", "main.tf", 1},
	} {
		got := tfplan.locate(ctx, file, tt.searchKey)
		require.Equal(t, path(tt.file), got.ResolvedFile, tt.searchKey)
		require.Equal(t, tt.line, got.Line, tt.searchKey)
	}
}

// A module argument whose value the module computes (acl = local.acl) is reported on the module
// call without a fix, which would rewrite the module for every caller; a constant next to it stays
// on the module's resource with its fix.
func TestMapper_ComputedModuleArgument(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/s3/main.tf")
	hclFiles := map[string]string{
		root: "module \"s3\" {\n  source = \"../modules/s3\"\n  public = true\n}\n",
		module: "variable \"public\" {}\nlocals {\n  acl = var.public ? \"public-read\" : \"private\"\n}\n" +
			"resource \"aws_s3_bucket\" \"this\" {\n  bucket = \"logs\"\n  acl    = local.acl\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.s3", "resources": [
    {"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"bucket": "logs", "acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.s3.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"s3": {
    "source": "../modules/s3",
    "expressions": {"public": {"constant_value": true}},
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"bucket": {"constant_value": "logs"}, "acl": {"references": ["local.acl"]}}}],
      "variables": {"public": {}}}}}}}
}`
	planPath := filepath.FromSlash("/repo/root/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	got := tfplan.locate(ctx, file, "aws_s3_bucket[module.s3.this].acl")
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 1, got.Line, "on the module call")
	require.Zero(t, got.RemediationLocation.Start.Line, "no fix of the shared module")

	got = tfplan.locate(ctx, file, "aws_s3_bucket[module.s3.this].bucket")
	require.Equal(t, module, got.ResolvedFile)
	require.Equal(t, 6, got.Line)
	require.Positive(t, got.RemediationLocation.Start.Line, "a constant of the module keeps its fix")
}

// A plan finding maps into a Terraform JSON configuration (.tf.json), at the block's name key and
// at the argument's key.
func TestMapper_JSONConfiguration(t *testing.T) {
	ctx := context.Background()
	path := filepath.FromSlash("/repo/main.tf.json")
	content := `{
  "variable": {"region": {"default": "eu-west-1"}},
  "resource": {
    "aws_instance": {
      "web": {
        "ami": "ami-1",
        "monitoring": false
      }
    }
  }
}
`
	reg := newTestRegistry()
	_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
	require.NoError(t, err)
	scope := reg.ScopeForPlan(path, func() *ConfigModule { return nil })
	location, ok := scope.Lookup("aws_instance.web")
	require.True(t, ok)
	require.Equal(t, 5, location.Line)
	require.Equal(t, map[string]string{"ami": "s:ami-1", "monitoring": "b:false"}, location.Literals)
	variable, ok := scope.Lookup("var.region")
	require.True(t, ok)
	require.Equal(t, "s:eu-west-1", variable.Literals["default"])

	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
     "values": {"ami": "ami-1", "monitoring": false}}
  ]}},
  "resource_changes": [{"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
    "change": {"actions": ["create"]}}]
}`
	planPath := filepath.FromSlash("/repo/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(map[string][]byte{path: []byte(content)}), hcl)

	got := tfplan.locate(ctx, file, "aws_instance[web]")
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 5, got.Line)
	got = tfplan.locate(ctx, file, "aws_instance[web].monitoring")
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 7, got.Line)
}

// Terraform applies override files in lexical filename order whatever their syntax: a JSON
// override file (override.tf.json) is resolved like a native one.
func TestMapper_JSONOverrideFile(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("main.tf"):       "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = true\n  port = 5432\n}\n",
		path("b_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = true\n  port = 5433\n}\n",
		path("override.tf.json"): `{
  "resource": {
    "aws_db_instance": {
      "db": {
        "storage_encrypted": false,
        "port": 5434
      }
    }
  }
}
`,
		path("z_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  port = 5435\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
     "values": {"storage_encrypted": false, "port": 5435}}
  ]}},
  "resource_changes": [{"address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
    "change": {"actions": ["create"]}}]
}`
	planPath := path("plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	got := tfplan.locate(ctx, file, "aws_db_instance[db].storage_encrypted")
	require.Equal(t, path("override.tf.json"), got.ResolvedFile, "the JSON override applies after b_override.tf")
	require.Equal(t, 5, got.Line)
	got = tfplan.locate(ctx, file, "aws_db_instance[db].port")
	require.Equal(t, path("z_override.tf"), got.ResolvedFile, "z_override.tf applies after the JSON override")
	require.Equal(t, 2, got.Line)
}

// A module call amended by an override file is named by its primary block, as the HCL scan names
// the call chain, even when the override file sorts first.
func TestMapper_ModuleCallOverride(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("root/main.tf"):       "module \"m\" {\n  source = \"../modules/m\"\n}\n",
		path("root/a_override.tf"): "module \"m\" {\n  public = true\n}\n",
		path("modules/m/main.tf"):  "variable \"public\" {\n  default = false\n}\nresource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.m", "resources": [
    {"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"m": {"source": "../modules/m",
    "expressions": {"public": {"constant_value": true}},
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"acl": {"constant_value": "public-read"}}}], "variables": {"public": {}}}}}}}
}`
	planPath := path("root/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	got := reg.mapping(vfs.NewMemFS(files), hcl).locate(ctx, file, "aws_s3_bucket[module.m.this].acl")
	require.Equal(t, path("modules/m/main.tf"), got.ResolvedFile)
	require.NotNil(t, got.TFPlanResource)
	require.Equal(t, path("root/main.tf"), got.TFPlanResource.ModuleCallFile)
	require.Equal(t, 1, got.TFPlanResource.ModuleCallLine)
}

// A module call argument or a module variable default an override file sets is reported at the
// override file's line, as the evaluation merges the override into the call or the variable.
func TestMapper_ModuleOverrides(t *testing.T) {
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	module := "variable \"acl\" {\n  default = \"private\"\n}\nresource \"aws_s3_bucket\" \"this\" {\n  acl = var.acl\n}\n"
	for _, tt := range []struct {
		name     string
		hclFiles map[string]string
		callSets bool
		file     string
		line     int
	}{
		{
			name: "module call argument",
			hclFiles: map[string]string{
				path("root/main.tf"):      "module \"m\" {\n  source = \"../modules/m\"\n  acl    = \"private\"\n}\n",
				path("root/override.tf"):  "module \"m\" {\n  acl = \"public-read\"\n}\n",
				path("modules/m/main.tf"): module,
			},
			callSets: true,
			file:     "root/override.tf",
			line:     2,
		},
		{
			name: "module variable default",
			hclFiles: map[string]string{
				path("root/main.tf"):          "module \"m\" {\n  source = \"../modules/m\"\n}\n",
				path("modules/m/main.tf"):     module,
				path("modules/m/override.tf"): "variable \"acl\" {\n  default = \"public-read\"\n}\n",
			},
			file: "modules/m/override.tf",
			line: 2,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			reg := newTestRegistry()
			files := make(map[string][]byte, len(tt.hclFiles))
			for p, content := range tt.hclFiles {
				files[p] = []byte(content)
				_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
				require.NoError(t, err)
			}
			expressions := `{}`
			if tt.callSets {
				expressions = `{"acl": {"constant_value": "public-read"}}`
			}
			plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.m", "resources": [
    {"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"m": {"source": "../modules/m",
    "expressions": ` + expressions + `,
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"acl": {"references": ["var.acl"]}}}],
      "variables": {"acl": {"default": "public-read"}}}}}}}
}`
			planPath := path("root/plan.json")
			_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
			require.NoError(t, err)
			file := &model.FileMetadata{
				FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
				LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
			}
			hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
			got := reg.mapping(vfs.NewMemFS(files), hcl).locate(ctx, file, "aws_s3_bucket[module.m.this].acl")
			require.Equal(t, path(tt.file), got.ResolvedFile)
			require.Equal(t, tt.line, got.Line)
			require.NotNil(t, got.TFPlanResource)
			require.Equal(t, path("root/main.tf"), got.TFPlanResource.ModuleCallFile, "the call is named by its primary block")
		})
	}
}

// Override files take part in root scoring: copied roots tell apart by the value their override
// gives, and an argument an override sets to an expression no longer agrees with the plan.
func TestMapper_RootScoringWithOverride(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("a/main.tf"):     "resource \"aws_instance\" \"web\" {\n  monitoring = false\n}\n",
		path("a/override.tf"): "resource \"aws_instance\" \"web\" {\n  monitoring = true\n}\n",
		path("b/main.tf"):     "resource \"aws_instance\" \"web\" {\n  monitoring = false\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web", "values": {"monitoring": false}}
  ]}},
  "resource_changes": [{"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
    "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"resources": [{"address": "aws_instance.web", "mode": "managed",
    "type": "aws_instance", "name": "web", "expressions": {"monitoring": {"constant_value": false}}}]}}
}`
	planPath := path("a/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	got := reg.mapping(vfs.NewMemFS(files), hcl).locate(ctx, file, "aws_instance[web].monitoring")
	require.Equal(t, path("b/main.tf"), got.ResolvedFile, "a's override sets true: the plan's false is b's")
	require.Equal(t, 2, got.Line)
}

// A search key naming a block's element index ([0]) is followed into the block in the HCL, down to
// the argument and its ignore comment.
func TestMapper_IndexedSearchKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.FromSlash("/repo/main.tf")
	content := "resource \"aws_instance\" \"web\" {\n  ami = \"ami-1\"\n  metadata_options {\n" +
		"    # dd-iac-scan ignore-line\n    http_tokens = \"optional\"\n  }\n}\n"
	reg := newTestRegistry()
	_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
	require.NoError(t, err)
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
     "values": {"ami": "ami-1", "metadata_options": [{"http_tokens": "optional"}]}}
  ]}},
  "resource_changes": [{"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
    "change": {"actions": ["create"]}}]
}`
	planPath := filepath.FromSlash("/repo/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	got := reg.mapping(vfs.NewMemFS(map[string][]byte{path: []byte(content)}), hcl).
		locate(ctx, file, "aws_instance[web].metadata_options[0].http_tokens")
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 5, got.Line)
	require.Contains(t, got.ReportedComments.IgnoreLines, 5)
}

// A nested argument the module leaves out (http_tokens, next to an http_endpoint the caller sets)
// is the module's own: it is reported on the module's resource, not on the sibling's input. A
// finding on the whole block still takes the ranking of its sub-attributes.
func TestMapper_OmittedNestedAttribute(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/compute/main.tf")
	hclFiles := map[string]string{
		root: "module \"compute\" {\n  source   = \"../modules/compute\"\n  endpoint = \"enabled\"\n}\n",
		module: "variable \"endpoint\" {}\n" +
			"resource \"aws_instance\" \"this\" {\n  metadata_options {\n    http_endpoint = var.endpoint\n  }\n}\n",
	}
	reg := newTestRegistry()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
		require.NoError(t, err)
	}
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.compute", "resources": [
    {"address": "module.compute.aws_instance.this", "mode": "managed", "type": "aws_instance", "name": "this",
     "values": {"metadata_options": [{"http_endpoint": "enabled", "http_tokens": "optional"}]}}]}]}},
  "resource_changes": [{"address": "module.compute.aws_instance.this", "mode": "managed", "type": "aws_instance",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"compute": {
    "source": "../modules/compute",
    "expressions": {"endpoint": {"constant_value": "enabled"}},
    "module": {"resources": [{"address": "aws_instance.this", "mode": "managed", "type": "aws_instance",
      "name": "this", "expressions": {"metadata_options": [{"http_endpoint": {"references": ["var.endpoint"]}}]}}],
      "variables": {"endpoint": {}}}}}}}
}`
	planPath := filepath.FromSlash("/repo/root/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(files), hcl)

	got := tfplan.locate(ctx, file, "aws_instance[module.compute.this].metadata_options.http_tokens")
	require.Equal(t, module, got.ResolvedFile, "the module leaves http_tokens out")

	got = tfplan.locate(ctx, file, "aws_instance[module.compute.this].metadata_options")
	require.Equal(t, root, got.ResolvedFile, "the whole block takes its sub-attributes' ranking")
	require.Equal(t, 3, got.Line)
}

// parserFor returns a Terraform parser registering the blocks it reads in reg.
func parserFor(reg *testRegistry) *terraformParser.Parser {
	p := terraformParser.NewDefault()
	p.SetAddressRegistry(reg.AddressRegistry)
	return p
}

// testMapping maps plan findings with a Mapper and the scan's line detector.
type testMapping struct {
	mapper   *Mapper
	detector *detector.DetectLine
}

// mapping returns the scan's Mapper, reading the HCL files through fsys, and its line detector d.
func (r *testRegistry) mapping(fsys vfs.FS, d *detector.DetectLine) *testMapping {
	r.opts.FS = fsys
	r.mapper = New(r.AddressRegistry, r.opts)
	return &testMapping{mapper: r.mapper, detector: d}
}

// locate locates a Terraform finding raised on a plan file as the scan does: mapped to its HCL,
// else detected in the plan file.
func (m *testMapping) locate(ctx context.Context, file *model.FileMetadata, searchKey string) model.VulnerabilityLines {
	if lines, ok := m.mapper.Locate(ctx, file, "terraform", searchKey, "", "", m.detector); ok {
		return lines
	}
	return m.detector.DetectLine(ctx, file, searchKey)
}

// Repeated blocks under a single block, which the plan orders by value: a search key naming the
// single block's index (default_cache_behavior[0]) still has its element matched to the HCL block
// it agrees with, not taken at the plan's position, onto the first block and its ignore comment.
func TestMapper_RepeatedBlocksUnderIndexedSingleBlock(t *testing.T) {
	ctx := context.Background()
	path := filepath.FromSlash("/repo/main.tf")
	content := `resource "aws_cloudfront_distribution" "d" {
  default_cache_behavior {
    lambda_function_association {
      # dd-iac-scan ignore-line
      event_type   = "viewer-request"
      lambda_arn   = "arn:a"
      include_body = false
    }
    lambda_function_association {
      event_type   = "origin-request"
      lambda_arn   = "arn:b"
      include_body = true
    }
  }
}
`
	reg := newTestRegistry()
	_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), path, 1)
	require.NoError(t, err)
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_cloudfront_distribution.d", "mode": "managed", "type": "aws_cloudfront_distribution", "name": "d",
     "values": {"default_cache_behavior": [{"lambda_function_association": [
       {"event_type": "origin-request",
        "lambda_arn": "arn:b",
        "include_body": true},
       {"event_type": "viewer-request",
        "lambda_arn": "arn:a",
        "include_body": false}
     ]}]}}
  ]}},
  "resource_changes": [{"address": "aws_cloudfront_distribution.d", "mode": "managed",
    "type": "aws_cloudfront_distribution", "name": "d", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"resources": [
    {"address": "aws_cloudfront_distribution.d", "mode": "managed", "type": "aws_cloudfront_distribution", "name": "d",
     "expressions": {"default_cache_behavior": [{"lambda_function_association": [
       {"event_type": {"constant_value": "viewer-request"}, "lambda_arn": {"constant_value": "arn:a"},
        "include_body": {"constant_value": false}},
       {"event_type": {"constant_value": "origin-request"}, "lambda_arn": {"constant_value": "arn:b"},
        "include_body": {"constant_value": true}}
     ]}]}}
  ]}}
}`
	// Indented as terraform show -json output is, so the finding's line is inside its element.
	var indented bytes.Buffer
	require.NoError(t, json.Indent(&indented, []byte(plan), "", "  "))
	plan = indented.String()
	planPath := filepath.FromSlash("/repo/plan.json")
	_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(plan), planPath, 1)
	require.NoError(t, err)
	file := &model.FileMetadata{
		FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: plan,
		LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(plan),
	}
	hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
	tfplan := reg.mapping(vfs.NewMemFS(map[string][]byte{path: []byte(content)}), hcl)
	for _, searchKey := range []string{
		"aws_cloudfront_distribution[d].default_cache_behavior.lambda_function_association[0].event_type",
		"aws_cloudfront_distribution[d].default_cache_behavior[0].lambda_function_association[0].event_type",
	} {
		got := tfplan.locate(ctx, file, searchKey)
		require.Equal(t, path, got.ResolvedFile, searchKey)
		require.Equal(t, 10, got.Line, searchKey)
		require.NotContains(t, got.ReportedComments.IgnoreLines, 10, searchKey)
	}
}

// An address declared in several primary files (one per cloud, say) is reported in the one whose
// constants the plan's configuration agrees with, under that file's comments, not in the first
// by file name: a module call's argument, a root resource, a module variable's default. The
// plan finding keeps the call chain the HCL scan names the module call by, the first file's.
func TestMapper_DuplicateDeclarationsFollowThePlan(t *testing.T) {
	ignored := "  # dd-iac-scan ignore-line\n"
	tests := map[string]struct {
		hcl       map[string]string
		plan      string
		searchKey string
		want      string
		line      int
		callFile  string
		chainFile string
	}{
		"module call argument": {
			hcl: map[string]string{
				"root/a.tf":      "module \"m\" {\n  source = \"../mods/x\"\n" + ignored + "  acl    = \"private\"\n}\n",
				"root/z.tf":      "module \"m\" {\n  source = \"../mods/x\"\n  acl    = \"public-read\"\n}\n",
				"mods/x/main.tf": "variable \"acl\" {}\nresource \"aws_s3_bucket\" \"this\" {\n  acl = var.acl\n}\n",
			},
			plan: `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.m", "resources": [
    {"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"m": {
    "source": "../mods/x",
    "expressions": {"acl": {"constant_value": "public-read"}},
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"acl": {"references": ["var.acl"]}}}],
      "variables": {"acl": {}}}}}}}
}`,
			searchKey: "aws_s3_bucket[module.m.this].acl",
			want:      "root/z.tf", line: 3, callFile: "root/z.tf", chainFile: "root/a.tf",
		},
		"root resource": {
			hcl: map[string]string{
				"root/a.tf": "resource \"aws_s3_bucket\" \"b\" {\n" + ignored + "  acl = \"private\"\n}\n",
				"root/z.tf": "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
			},
			plan: `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "values": {"acl": "public-read"}}]}},
  "resource_changes": [{"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
    "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"resources": [{"address": "aws_s3_bucket.b", "mode": "managed",
    "type": "aws_s3_bucket", "name": "b", "expressions": {"acl": {"constant_value": "public-read"}}}]}}
}`,
			searchKey: "aws_s3_bucket[b].acl",
			want:      "root/z.tf", line: 2,
		},
		"module variable default": {
			hcl: map[string]string{
				"root/main.tf":   "module \"m\" {\n  source = \"../mods/x\"\n}\n",
				"mods/x/a.tf":    "variable \"acl\" {\n" + ignored + "  default = \"private\"\n}\n",
				"mods/x/z.tf":    "variable \"acl\" {\n  default = \"public-read\"\n}\n",
				"mods/x/main.tf": "resource \"aws_s3_bucket\" \"this\" {\n  acl = var.acl\n}\n",
			},
			plan: `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"address": "module.m", "resources": [
    {"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
     "values": {"acl": "public-read"}}]}]}},
  "resource_changes": [{"address": "module.m.aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
    "name": "this", "change": {"actions": ["create"]}}],
  "configuration": {"root_module": {"module_calls": {"m": {
    "source": "../mods/x",
    "module": {"resources": [{"address": "aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket",
      "name": "this", "expressions": {"acl": {"references": ["var.acl"]}}}],
      "variables": {"acl": {"default": "public-read"}}}}}}}
}`,
			searchKey: "aws_s3_bucket[module.m.this].acl",
			want:      "mods/x/z.tf", line: 2, callFile: "root/main.tf",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			reg := newTestRegistry()
			files := make(map[string][]byte, len(tt.hcl))
			for rel, content := range tt.hcl {
				p := filepath.FromSlash("/repo/" + rel)
				files[p] = []byte(content)
				_, _, _, _, err := parserFor(reg).Parse(ctx, []byte(content), p, 1)
				require.NoError(t, err)
			}
			planPath := filepath.FromSlash("/repo/root/plan.json")
			_, docs, _, _, err := (&jsonParser.Parser{}).Parse(ctx, []byte(tt.plan), planPath, 1)
			require.NoError(t, err)
			file := &model.FileMetadata{
				FilePath: planPath, Kind: model.KindTerraformPlan, OriginalData: tt.plan,
				LineInfoDocument: docs[0], LinesOriginalData: utils.SplitLines(tt.plan),
			}
			hcl := detector.NewDetectLine(3).Add(&terraform.DetectKindLine{}, model.KindTerraform)
			got := reg.mapping(vfs.NewMemFS(files), hcl).locate(ctx, file, tt.searchKey)
			require.Equal(t, filepath.FromSlash("/repo/"+tt.want), got.ResolvedFile)
			require.Equal(t, tt.line, got.Line)
			require.NotContains(t, got.ReportedComments.IgnoreLines, tt.line)
			if tt.callFile != "" {
				require.NotNil(t, got.TFPlanResource)
				require.Equal(t, filepath.FromSlash("/repo/"+tt.callFile), got.TFPlanResource.ModuleCallFile)
				chainFile := ""
				if tt.chainFile != "" {
					chainFile = filepath.FromSlash("/repo/" + tt.chainFile)
				}
				require.Equal(t, chainFile, got.TFPlanResource.ModuleCallChainFile)
			}
		})
	}
}
