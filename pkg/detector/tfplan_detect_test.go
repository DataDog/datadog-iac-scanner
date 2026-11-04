/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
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
func mappingScan(t *testing.T, root, planPath, plan string) (*detector.TFPlanDetectLine, *model.FileMetadata) {
	t.Helper()
	ctx := context.Background()
	reg := registry.New()
	files := make(map[string][]byte, len(mappingHCL))
	for rel, content := range mappingHCL {
		path := filepath.Join(root, rel)
		files[path] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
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
	return detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl), file
}

func TestTFPlanDetectLine_MapsToHCL(t *testing.T) {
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
			got := tfplan.DetectLine(context.Background(), file, tt.searchKey, 3)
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

func TestTFPlanDetectLine_UnmappedStaysOnPlan(t *testing.T) {
	tfplan, file := mappingScan(t, "/repo", "/repo/plans/prod.tfplan.json", `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q",
     "values": {"name": "q"}}
  ]}}
}`)
	got := tfplan.DetectLine(context.Background(), file, "aws_sqs_queue[q].name", 3)
	require.Equal(t, file.FilePath, got.ResolvedFile, "an address no HCL declares is reported on the plan")
}

func TestTFPlanDetectLine_PlanWithoutConfiguration(t *testing.T) {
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
	got := tfplan.DetectLine(context.Background(), file, "aws_s3_bucket[logs].acl", 3)
	require.Equal(t, filepath.FromSlash("/repo/env/prod/main.tf"), got.ResolvedFile)
	require.Equal(t, 3, got.Line)
}

func TestTFPlanDetectLine_PlanResource(t *testing.T) {
	tfplan, file := mappingScan(t, "/repo", "/repo/plans/prod.tfplan.json", mappingPlan)

	got := tfplan.DetectLine(context.Background(), file, "aws_subnet[module.network.module.subnets.this].map_public_ip_on_launch", 3)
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

	got = tfplan.DetectLine(context.Background(), file, "aws_instance[web[1]].ami", 3)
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
func TestTFPlanDetectLine_DownloadedModuleReportedAtCall(t *testing.T) {
	ctx := context.Background()
	hclFiles := map[string]string{
		"/repo/root/main.tf": "module \"s3\" {\n  source = \"terraform-aws-modules/s3-bucket/aws\"\n  bucket = \"logs\"\n}\n",
		"/cache/s3/main.tf":  "variable \"bucket\" {}\nresource \"aws_s3_bucket\" \"this\" {\n  bucket = var.bucket\n  acl    = \"public-read\"\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}
	reg.SetRemoteModules(func(_, source, _, _ string) (string, bool) {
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	for _, searchKey := range []string{"aws_s3_bucket[module.s3.this].acl", "aws_s3_bucket[module.s3.this].bucket"} {
		got := tfplan.DetectLine(ctx, file, searchKey, 3)
		require.Equal(t, "/repo/root/main.tf", got.ResolvedFile, searchKey)
		require.NotNil(t, got.TFPlanResource, searchKey)
		require.Equal(t, "/cache/s3/main.tf", got.TFPlanResource.DeclarationFile, searchKey)
		require.Equal(t, "module.s3", got.TFPlanResource.ModuleInstance, searchKey)
	}
}

// An HCL file checked out as a link placeholder (a symbolic link without symlink support) is read
// through to its target, as the Terraform parser reads it, for the finding's lines and comments.
func TestTFPlanDetectLine_LinkPlaceholderSource(t *testing.T) {
	ctx := context.Background()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(repo, ".git"), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(repo, "root"), 0o755))
	shared := "resource \"aws_s3_bucket\" \"logs\" {\n  # dd-iac-scan ignore-line\n  acl = \"public-read\"\n}\n"
	require.NoError(t, os.WriteFile(filepath.Join(repo, "shared.tf"), []byte(shared), 0o644))
	mainPath := filepath.Join(repo, "root", "main.tf")
	require.NoError(t, os.WriteFile(mainPath, []byte("../shared.tf"), 0o644))

	reg := registry.New()
	parser := terraformParser.New(reg)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.DiskFS{}, hcl)

	got := tfplan.DetectLine(ctx, file, "aws_s3_bucket[logs].acl", 3)
	require.Equal(t, mainPath, got.ResolvedFile)
	require.Equal(t, 3, got.Line)
	require.Contains(t, got.LineWithVulnerability, "public-read")
	require.NotNil(t, got.ReportedComments)
	require.Contains(t, got.ReportedComments.IgnoreLines, 3, "the target's ignore comment applies")
}

// A nested attribute is mapped by its own origin hint, not by a sibling's: http_tokens, hardcoded
// in the module, stays on the module's line next to an http_endpoint the module call sets.
func TestTFPlanDetectLine_NestedAttributeOwnOrigin(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/compute/main.tf")
	hclFiles := map[string]string{
		root: "module \"compute\" {\n  source   = \"../modules/compute\"\n  endpoint = \"enabled\"\n}\n",
		module: "variable \"endpoint\" {}\n" +
			"resource \"aws_instance\" \"this\" {\n  metadata_options {\n    http_endpoint = var.endpoint\n" +
			"    http_tokens   = \"optional\"\n  }\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_instance[module.compute.this].metadata_options.http_tokens", 3)
	require.Equal(t, module, got.ResolvedFile)
	require.Equal(t, 5, got.Line)

	got = tfplan.DetectLine(ctx, file, "aws_instance[module.compute.this].metadata_options.http_endpoint", 3)
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 3, got.Line)

	// A finding on the whole block still ranks its sub-attributes: the caller's input comes first.
	got = tfplan.DetectLine(ctx, file, "aws_instance[module.compute.this].metadata_options", 3)
	require.Equal(t, root, got.ResolvedFile)
}

// An ignore comment on a module call's header line suppresses the plan findings reported in that
// call, as it suppresses the HCL scan's findings of the module; one on another line of the call
// does not.
func TestTFPlanDetectLine_ModuleCallHeaderIgnore(t *testing.T) {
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
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for path, content := range hclFiles {
		files[path] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
		require.NoError(t, err)
	}
	reg.SetRemoteModules(func(_, source, _, _ string) (string, bool) {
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_s3_bucket[module.s3.this].bucket", 3)
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 4, got.Line, "reported on the call's argument")
	require.Contains(t, got.ReportedComments.IgnoreLines, 4, "the header's ignore comment covers the call")

	got = tfplan.DetectLine(ctx, file, "aws_s3_bucket[module.other.this].bucket", 3)
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 10, got.Line)
	require.Contains(t, got.ReportedComments.IgnoreLines, 9, "the comment ignores its own next line")
	require.NotContains(t, got.ReportedComments.IgnoreLines, 10, "an ignore comment elsewhere in the call does not apply")
}

// A block of an override file replaces the arguments it sets: a finding on such an argument is
// reported at the last override file setting it, in lexical order, and any other at the primary
// block, even when an override file sorts before the primary file.
func TestTFPlanDetectLine_OverrideFiles(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("main.tf"): "resource \"aws_db_instance\" \"db\" {\n  engine            = \"postgres\"\n" +
			"  storage_encrypted = true\n  publicly_accessible = true\n  port = 5432\n}\n",
		path("a_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  port = 5433\n}\n",
		path("override.tf"):   "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n  port = 5434\n}\n",
		path("z_override.tf"): "resource \"aws_db_instance\" \"db\" {\n  # a comment\n  port = 5435\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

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
		got := tfplan.DetectLine(ctx, file, tt.searchKey, 3)
		require.Equal(t, path(tt.file), got.ResolvedFile, tt.searchKey)
		require.Equal(t, tt.line, got.Line, tt.searchKey)
	}
}

// A module argument whose value the module computes (acl = local.acl) is reported on the module
// call without a fix, which would rewrite the module for every caller; a constant next to it stays
// on the module's resource with its fix.
func TestTFPlanDetectLine_ComputedModuleArgument(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/s3/main.tf")
	hclFiles := map[string]string{
		root: "module \"s3\" {\n  source = \"../modules/s3\"\n  public = true\n}\n",
		module: "variable \"public\" {}\nlocals {\n  acl = var.public ? \"public-read\" : \"private\"\n}\n" +
			"resource \"aws_s3_bucket\" \"this\" {\n  bucket = \"logs\"\n  acl    = local.acl\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_s3_bucket[module.s3.this].acl", 3)
	require.Equal(t, root, got.ResolvedFile)
	require.Equal(t, 1, got.Line, "on the module call")
	require.Zero(t, got.RemediationLocation.Start.Line, "no fix of the shared module")

	got = tfplan.DetectLine(ctx, file, "aws_s3_bucket[module.s3.this].bucket", 3)
	require.Equal(t, module, got.ResolvedFile)
	require.Equal(t, 6, got.Line)
	require.Positive(t, got.RemediationLocation.Start.Line, "a constant of the module keeps its fix")
}

// A plan finding maps into a Terraform JSON configuration (.tf.json), at the block's name key and
// at the argument's key.
func TestTFPlanDetectLine_JSONConfiguration(t *testing.T) {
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
	reg := registry.New()
	_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
	require.NoError(t, err)
	location, ok := reg.LookupWithScope("aws_instance.web", path)
	require.True(t, ok)
	require.Equal(t, 5, location.Line)
	require.Equal(t, map[string]string{"ami": "s:ami-1", "monitoring": "b:false"}, location.Literals)
	variable, ok := reg.LookupWithScope("var.region", path)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(map[string][]byte{path: []byte(content)}), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_instance[web]", 3)
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 5, got.Line)
	got = tfplan.DetectLine(ctx, file, "aws_instance[web].monitoring", 3)
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 7, got.Line)
}

// Terraform applies override files in lexical filename order whatever their syntax: a JSON
// override file (override.tf.json) is resolved like a native one.
func TestTFPlanDetectLine_JSONOverrideFile(t *testing.T) {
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
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_db_instance[db].storage_encrypted", 3)
	require.Equal(t, path("override.tf.json"), got.ResolvedFile, "the JSON override applies after b_override.tf")
	require.Equal(t, 5, got.Line)
	got = tfplan.DetectLine(ctx, file, "aws_db_instance[db].port", 3)
	require.Equal(t, path("z_override.tf"), got.ResolvedFile, "z_override.tf applies after the JSON override")
	require.Equal(t, 2, got.Line)
}

// A module call amended by an override file is named by its primary block, as the HCL scan names
// the call chain, even when the override file sorts first.
func TestTFPlanDetectLine_ModuleCallOverride(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("root/main.tf"):       "module \"m\" {\n  source = \"../modules/m\"\n}\n",
		path("root/a_override.tf"): "module \"m\" {\n  public = true\n}\n",
		path("modules/m/main.tf"):  "variable \"public\" {\n  default = false\n}\nresource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	got := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl).DetectLine(ctx, file, "aws_s3_bucket[module.m.this].acl", 3)
	require.Equal(t, path("modules/m/main.tf"), got.ResolvedFile)
	require.NotNil(t, got.TFPlanResource)
	require.Equal(t, path("root/main.tf"), got.TFPlanResource.ModuleCallFile)
	require.Equal(t, 1, got.TFPlanResource.ModuleCallLine)
}

// Override files take part in root scoring: copied roots tell apart by the value their override
// gives, and an argument an override sets to an expression no longer agrees with the plan.
func TestTFPlanDetectLine_RootScoringWithOverride(t *testing.T) {
	ctx := context.Background()
	path := func(name string) string { return filepath.FromSlash("/repo/" + name) }
	hclFiles := map[string]string{
		path("a/main.tf"):     "resource \"aws_instance\" \"web\" {\n  monitoring = false\n}\n",
		path("a/override.tf"): "resource \"aws_instance\" \"web\" {\n  monitoring = true\n}\n",
		path("b/main.tf"):     "resource \"aws_instance\" \"web\" {\n  monitoring = false\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	got := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl).DetectLine(ctx, file, "aws_instance[web].monitoring", 3)
	require.Equal(t, path("b/main.tf"), got.ResolvedFile, "a's override sets true: the plan's false is b's")
	require.Equal(t, 2, got.Line)
}

// A search key naming a block's element index ([0]) is followed into the block in the HCL, down to
// the argument and its ignore comment.
func TestTFPlanDetectLine_IndexedSearchKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.FromSlash("/repo/main.tf")
	content := "resource \"aws_instance\" \"web\" {\n  ami = \"ami-1\"\n  metadata_options {\n" +
		"    # dd-iac-scan ignore-line\n    http_tokens = \"optional\"\n  }\n}\n"
	reg := registry.New()
	_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), path, 1)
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
	got := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(map[string][]byte{path: []byte(content)}), hcl).
		DetectLine(ctx, file, "aws_instance[web].metadata_options[0].http_tokens", 3)
	require.Equal(t, path, got.ResolvedFile)
	require.Equal(t, 5, got.Line)
	require.Contains(t, got.ReportedComments.IgnoreLines, 5)
}

// A nested argument the module leaves out (http_tokens, next to an http_endpoint the caller sets)
// is the module's own: it is reported on the module's resource, not on the sibling's input. A
// finding on the whole block still takes the ranking of its sub-attributes.
func TestTFPlanDetectLine_OmittedNestedAttribute(t *testing.T) {
	ctx := context.Background()
	root := filepath.FromSlash("/repo/root/main.tf")
	module := filepath.FromSlash("/repo/modules/compute/main.tf")
	hclFiles := map[string]string{
		root: "module \"compute\" {\n  source   = \"../modules/compute\"\n  endpoint = \"enabled\"\n}\n",
		module: "variable \"endpoint\" {}\n" +
			"resource \"aws_instance\" \"this\" {\n  metadata_options {\n    http_endpoint = var.endpoint\n  }\n}\n",
	}
	reg := registry.New()
	files := make(map[string][]byte, len(hclFiles))
	for p, content := range hclFiles {
		files[p] = []byte(content)
		_, _, _, _, err := terraformParser.New(reg).Parse(ctx, []byte(content), p, 1)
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
	tfplan := detector.NewTFPlanDetectLine(reg, vfs.NewMemFS(files), hcl)

	got := tfplan.DetectLine(ctx, file, "aws_instance[module.compute.this].metadata_options.http_tokens", 3)
	require.Equal(t, module, got.ResolvedFile, "the module leaves http_tokens out")

	got = tfplan.DetectLine(ctx, file, "aws_instance[module.compute.this].metadata_options", 3)
	require.Equal(t, root, got.ResolvedFile, "the whole block takes its sub-attributes' ranking")
	require.Equal(t, 3, got.Line)
}
