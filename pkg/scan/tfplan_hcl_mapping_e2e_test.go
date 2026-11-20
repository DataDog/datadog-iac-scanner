/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/stretchr/testify/require"
)

const tfplanMappingFixtures = "../../test/fixtures/tfplan_hcl_mapping_e2e"

// loadTFPlanMappingRules reads the rules of the plan mapping fixtures.
func loadTFPlanMappingRules(t *testing.T) []model.QueryMetadata {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(tfplanMappingFixtures, "rules", "terraform", "*"))
	require.NoError(t, err)
	queries := make([]model.QueryMetadata, 0, len(dirs))
	for _, dir := range dirs {
		content, err := os.ReadFile(filepath.Join(dir, "query.rego"))
		require.NoError(t, err)
		raw, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
		require.NoError(t, err)
		var metadata map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &metadata))
		queries = append(queries, model.QueryMetadata{
			Query: filepath.Base(dir), Content: string(content), InputData: "{}", Platform: "terraform", Metadata: metadata,
		})
	}
	return queries
}

// scanTFPlanMappingCase scans a fixture case with plan scanning and plan-to-HCL mapping on and
// describes each finding as "<rule> <file>:<line> <Terraform source> <module instance>", with
// " suppressed" appended for a suppressed finding.
func scanTFPlanMappingCase(t *testing.T, name string) []string {
	t.Helper()
	return scanTFPlanMappingCaseWithConfig(t, name, &config.IacConfig{})
}

// scanTFPlanMappingCaseWithConfig is scanTFPlanMappingCase with the scan configuration cfg.
func scanTFPlanMappingCaseWithConfig(t *testing.T, name string, cfg *config.IacConfig) []string {
	t.Helper()
	root := tfplanMappingCaseRoot(t, name)
	results := runTFPlanMappingScan(t, root, cfg, true)

	out := make([]string, 0, len(results.Results))
	for i := range results.Results {
		v := &results.Results[i]
		file, err := filepath.Rel(root, v.FileName)
		require.NoError(t, err)
		source, chain := "-", "-"
		if v.TerraformSource != "" {
			source = v.TerraformSource
		}
		if _, instance, found := strings.Cut(v.ModuleCallChain, "|"); found {
			chain = instance
		}
		line := fmt.Sprintf("%s %s:%d %s %s", v.QueryName, filepath.ToSlash(file), v.Line, source, chain)
		if v.IsSuppressed {
			line += " suppressed"
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// runTFPlanMappingScan scans root with the plan mapping rules and the scan configuration cfg, its
// plans included when plans is set.
func runTFPlanMappingScan(t *testing.T, root string, cfg *config.IacConfig, plans bool) *Results {
	t.Helper()
	scanParams := Parameters{
		Path:              []string{root},
		RepoPath:          root,
		QueriesPath:       []string{"."},
		PreviewLines:      3,
		Platform:          []string{"Terraform"},
		MaxFileSizeFlag:   100,
		ScanID:            "console",
		MaxResolverDepth:  15,
		FlagEvaluator:     featureflags.NewLocalEvaluator(),
		ShouldScanTfPlans: plans,
		Config:            *cfg,
	}
	ctx := context.Background()
	c, err := NewClient(ctx, &scanParams, &consolePrinter.Printer{})
	require.NoError(t, err)
	queries := loadTFPlanMappingRules(t)
	c.querySourceFactory = func(_ context.Context, _ []string) (source.QueriesSource, error) {
		return &stubQuerySource{queries: queries}, nil
	}
	results, err := c.executeScan(ctx)
	require.NoError(t, err)
	return results
}

// tfplanMappingBases names the case a variant case is laid over: the variant holds only the files
// it changes, such as its main.tf with a comment, and is scanned over a copy of its base, whose
// plan it shares.
var tfplanMappingBases = map[string]string{
	"disable_comment":               "count_and_data",
	"ignore_comment":                "count_and_data",
	"ignore_file":                   "count_and_data",
	"module_call_disable":           "module_call_suppression",
	"copied_roots_ignore":           "copied_roots",
	"duplicate_module_call_disable": "duplicate_module_call_arguments",
}

// tfplanMappingCaseRoot returns the directory to scan for a fixture case: the case itself or, for a
// variant, a copy of its base with the variant's files written over it.
func tfplanMappingCaseRoot(t *testing.T, name string) string {
	t.Helper()
	cases, err := filepath.Abs(filepath.Join(tfplanMappingFixtures, "cases"))
	require.NoError(t, err)
	base, ok := tfplanMappingBases[name]
	if !ok {
		return filepath.Join(cases, name)
	}
	// Resolved as the scan resolves the paths it reports: the temporary directory can sit behind a
	// symbolic link, as on macOS.
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, layer := range []string{base, name} {
		src := filepath.Join(cases, layer)
		require.NoError(t, filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(src, path)
			if err != nil {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			dst := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, content, 0o600)
		}))
	}
	return root
}

// TestTFPlanHCLMapping_Cases scans the plan mapping fixtures end to end: several Terraform roots
// declaring the same addresses with their plans kept in a shared directory, local, nested and
// for_each modules and the origin of their values, counted resources, data sources, plans
// without configuration, a remote module the scan did not download, ignore comments, and real
// plans written by terraform for the local provider, a module for_each the HCL scan cannot
// resolve, and repeated nested blocks.
func TestTFPlanHCLMapping_Cases(t *testing.T) {
	tests := map[string][]string{
		// The remote module was not downloaded: its findings go to the module call, not to the
		// unrelated local directory declaring the same blocks.
		"remote_module_not_downloaded": {
			"Review s3_custom_dotted root/main.tf:1 TFPLAN -",
			"Review s3_custom_text root/main.tf:1 TFPLAN -",
			"Review s3_public_acl root/main.tf:1 TFPLAN -",
		},
		// A disable directive at the top of the HCL file suppresses the mapped findings of its rules.
		"disable_comment": {
			"Review data_ami main.tf:9 TFPLAN_HCL -",
			"Review instance_monitoring main.tf:12 TFPLAN_HCL -",
			"Review s3_custom_dotted main.tf:6 TFPLAN -",
			"Review s3_custom_text main.tf:3 TFPLAN - suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - suppressed",
		},
		// A whole-file ignore directive suppresses every finding mapped into the file.
		"ignore_file": {
			"Review data_ami main.tf:9 TFPLAN - suppressed",
			"Review instance_monitoring main.tf:12 TFPLAN - suppressed",
			"Review s3_custom_dotted main.tf:6 TFPLAN - suppressed",
			"Review s3_custom_text main.tf:3 TFPLAN - suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - suppressed",
		},
		// An ignore comment in the HCL suppresses the plan findings mapped to its line, or shown there.
		"ignore_comment": {
			"Review data_ami main.tf:9 TFPLAN_HCL -",
			"Review instance_monitoring main.tf:12 TFPLAN_HCL -",
			"Review s3_custom_dotted main.tf:6 TFPLAN - suppressed",
			"Review s3_custom_text main.tf:2 TFPLAN - suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - suppressed",
		},
		// Plans written by terraform: alpha (in plans/) and beta next to its root, both calling the
		// same module with other values, so each plan maps its own finding into the module.
		"local_provider_plans": {
			"Local file is world writable modules/bundle/main.tf:13 TFPLAN_HCL module.bundle",
			"Local file is world writable modules/bundle/main.tf:19 TFPLAN_HCL module.bundle",
			"Local file is world writable modules/bundle/main.tf:19 TFPLAN_HCL module.bundle",
			"Local file is world writable modules/bundle/main.tf:25 TFPLAN_HCL module.bundle",
			"Local file is world writable modules/bundle/main.tf:25 TFPLAN_HCL module.bundle",
			"Local file is world writable modules/bundle/nested/main.tf:8 TFPLAN_HCL module.bundle.module.nested",
			"Local file is world writable roots/alpha/main.tf:12 TFPLAN_HCL -",
			"Local file is world writable roots/alpha/main.tf:19 TFPLAN_HCL -",
			"Local file is world writable roots/beta/main.tf:12 TFPLAN_HCL -",
			"Terraform data input is insecure roots/alpha/main.tf:23 TFPLAN_HCL -",
		},
		// Both plans sit in a shared directory, next to neither root; the count instances of web
		// merge into one finding.
		"aws_shared_plans": {
			"Review instance_monitoring env/prod/main.tf:6 TFPLAN_HCL -",
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_custom_dotted env/staging/main.tf:3 TFPLAN_HCL -",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL -",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL -",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_public_acl env/staging/main.tf:3 TFPLAN_HCL -",
			// The open ingress comes from the module variable's default; the port finding names
			// from_port, which the module hardcodes.
			"Security group ingress open to the internet modules/network/main.tf:7 TFPLAN module.network",
			"Security group ingress port open to the internet modules/network/main.tf:19 TFPLAN module.network",
		},
		// Two copies of one root, with their plans in a shared directory, declare the same addresses:
		// each plan maps to the root whose literals it agrees with.
		"copied_roots": {
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_custom_dotted env/staging/main.tf:3 TFPLAN_HCL -",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL -",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL -",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_public_acl env/staging/main.tf:3 TFPLAN_HCL -",
		},
		// An ignore comment in the staging copy suppresses the staging plan's findings on the line below
		// it, not the prod plan's findings at the same place in the prod copy.
		"copied_roots_ignore": {
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_custom_dotted env/staging/main.tf:4 TFPLAN_HCL - suppressed",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL -",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL -",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL -",
			"Review s3_public_acl env/staging/main.tf:4 TFPLAN_HCL - suppressed",
		},
		// Each plan maps to its own root, not to the other root declaring the same bucket.
		"plans_apart_from_roots": {
			"Review s3_custom_dotted envs/a/main.tf:4 TFPLAN -",
			"Review s3_custom_dotted envs/b/main.tf:8 TFPLAN -",
			"Review s3_custom_text envs/a/main.tf:2 TFPLAN -",
			"Review s3_custom_text envs/b/main.tf:6 TFPLAN -",
			"Review s3_public_acl envs/a/main.tf:4 TFPLAN -",
			"Review s3_public_acl envs/b/main.tf:8 TFPLAN -",
		},
		// Values set by the module call, the module itself, a variable default, through for_each
		// instances and nested modules; the plan has no instance of module.fe["y"].module.inner.
		"module_origins": {
			"Review s3_custom_dotted modules/defaulted/main.tf:3 TFPLAN_HCL module.defaulted",
			"Review s3_custom_dotted modules/inner/main.tf:3 HCL module.fe[\"y\"].module.inner",
			"Review s3_custom_dotted modules/inner/main.tf:3 TFPLAN_HCL module.fe[\"x\"].module.inner",
			"Review s3_custom_dotted modules/inner/main.tf:3 TFPLAN_HCL module.storage.module.inner",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"x\"]",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"y\"]",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.storage",
			"Review s3_custom_text modules/defaulted/main.tf:2 TFPLAN_HCL module.defaulted",
			"Review s3_custom_text modules/inner/main.tf:2 HCL module.fe[\"y\"].module.inner",
			"Review s3_custom_text modules/inner/main.tf:2 TFPLAN_HCL module.fe[\"x\"].module.inner",
			"Review s3_custom_text modules/inner/main.tf:2 TFPLAN_HCL module.storage.module.inner",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.fe[\"x\"]",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.fe[\"y\"]",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.storage",
			"Review s3_public_acl modules/defaulted/main.tf:3 TFPLAN_HCL module.defaulted",
			"Review s3_public_acl modules/inner/main.tf:3 HCL module.fe[\"y\"].module.inner",
			"Review s3_public_acl modules/inner/main.tf:3 TFPLAN_HCL module.fe[\"x\"].module.inner",
			"Review s3_public_acl modules/inner/main.tf:3 TFPLAN_HCL module.storage.module.inner",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"x\"]",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"y\"]",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.storage",
		},
		// The HCL scan cannot resolve the module's for_each and evaluates it once, unkeyed: both
		// plan instances merge with that finding. That evaluation leaves the bucket name unknown,
		// so the rule naming the bucket only finds the plan instances.
		"unresolved_module_key": {
			"Review s3_custom_dotted modules/store/main.tf:4 TFPLAN_HCL module.store",
			"Review s3_custom_text modules/store/main.tf:2 TFPLAN module.store[\"a\"]",
			"Review s3_custom_text modules/store/main.tf:2 TFPLAN module.store[\"b\"]",
			"Review s3_public_acl modules/store/main.tf:4 TFPLAN_HCL module.store",
		},
		// The plan lists the open ingress first, as Terraform orders a set by value; its constant
		// arguments match it to the second block, where the port finding goes, not to the first
		// block and its ignore comment. A finding naming only the ingress list stays on the first
		// block, as the HCL scan reports it.
		"repeated_blocks": {
			"Security group ingress open to the internet main.tf:6 TFPLAN - suppressed",
			"Security group ingress port open to the internet main.tf:14 TFPLAN -",
		},
		// The attribute is set in override.tf, which replaces main.tf's value: the plan finding goes
		// there, merges with the HCL finding, and main.tf's disable directive does not apply.
		"override_files": {
			"Review db_encryption override.tf:2 TFPLAN_HCL -",
		},
		// A Terraform JSON configuration is registered too: the plan finding maps to it and merges
		// with the HCL finding.
		"tf_json": {
			"Review instance_monitoring main.tf.json:4 TFPLAN_HCL -",
			"Review instance_monitoring_disabled main.tf.json:6 TFPLAN_HCL -",
		},
		// A local module's override file sets the flagged attribute: the plan finding is reported
		// there and merges with the HCL finding of the module.
		"module_override_files": {
			"Review db_encryption modules/db/override.tf:2 TFPLAN_HCL module.db",
		},
		// An override file sets the module call's argument from a root variable the HCL scan
		// cannot resolve: the plan finding on the argument is reported at the override file's line.
		"module_call_override": {
			"Review instance_monitoring modules/web/main.tf:3 TFPLAN_HCL module.web",
			"Review instance_monitoring_disabled override.tf:2 TFPLAN module.web",
		},
		// monitoring is set from a variable in override.tf, replacing main.tf's true: the attribute
		// finding is reported at override.tf, which main.tf's disable directive does not cover. The
		// resource-level finding stays on the primary block.
		"override_monitoring": {
			"Review instance_monitoring main.tf:2 TFPLAN_HCL -",
			"Review instance_monitoring_disabled override.tf:2 TFPLAN_HCL -",
		},
		// Plan-only findings mapped into a local module's own file: the caller's ignore comment on
		// the module call's header suppresses the one it reaches, not the other call's.
		"module_call_suppression": {
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db suppressed",
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db2",
		},
		// The caller file's disable directive suppresses it too.
		"module_call_disable": {
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db suppressed",
		},
		// Both ingress blocks have the same constant arguments: the open one cannot be told apart,
		// so the port finding goes to the resource's own line, which the first block's ignore
		// comment does not suppress.
		"repeated_blocks_unmatched": {
			"Security group ingress open to the internet main.tf:9 TFPLAN - suppressed",
			"Security group ingress port open to the internet main.tf:7 TFPLAN -",
		},
		// The plan lists the Lambda association reading the body first, under a single
		// default_cache_behavior block the search key names by index: its constants still match it
		// to the second block, not to the first block and its ignore comment.
		"repeated_blocks_under_single_block": {
			"CloudFront Lambda association reads the body main.tf:11 TFPLAN -",
		},
		// Count instances collapse with their HCL finding; data sources map too.
		"count_and_data": {
			"Review data_ami main.tf:8 TFPLAN_HCL -",
			"Review instance_monitoring main.tf:11 TFPLAN_HCL -",
			"Review s3_custom_dotted main.tf:5 TFPLAN -",
			"Review s3_custom_text main.tf:2 TFPLAN -",
			"Review s3_public_acl main.tf:5 TFPLAN -",
		},
		// The root declares module call m in two files, one per cloud, and another root calls the
		// same source: the call's constant arguments map the plan to its root whatever the parse
		// order.
		"duplicate_module_calls": {
			"Review s3_custom_dotted A/aws.tf:4 TFPLAN module.m",
			"Review s3_custom_dotted mods/x/main.tf:11 HCL module.m",
			"Review s3_custom_text A/aws.tf:4 TFPLAN module.m",
			"Review s3_public_acl A/aws.tf:4 TFPLAN module.m",
			"Review s3_public_acl mods/x/main.tf:11 HCL module.m",
		},
		// The root declares module call m twice with other arguments, a.tf's acl under an ignore
		// comment: the plan's acl is z.tf's, so the finding on the call is reported there and a.tf's
		// comment does not apply. The findings merged with the HCL scan's are reported as it
		// reports them: it names the call by a.tf and checks z.tf's acl line against a.tf's ignore
		// comment, which covers that line number.
		"duplicate_module_call_arguments": {
			"Review s3_custom_dotted mods/x/main.tf:11 TFPLAN_HCL module.m suppressed",
			"Review s3_custom_text A/z.tf:4 TFPLAN module.m",
			"Review s3_public_acl mods/x/main.tf:11 TFPLAN_HCL module.m suppressed",
		},
		// a.tf's disable directive does not suppress the finding reported on z.tf's call either. a.tf's
		// ignore comment, a line lower, no longer covers the line the HCL scan checks.
		"duplicate_module_call_disable": {
			"Review s3_custom_dotted mods/x/main.tf:11 TFPLAN_HCL module.m",
			"Review s3_custom_text A/z.tf:4 TFPLAN module.m",
			"Review s3_public_acl mods/x/main.tf:11 TFPLAN_HCL module.m",
		},
		// Two roots made only of the same module call: the plan's variable default maps it to its
		// root.
		"module_only_roots": {
			"Review s3_custom_dotted mods/collector/main.tf:11 HCL module.collector",
			"Review s3_custom_dotted mods/collector/main.tf:11 TFPLAN_HCL module.collector",
			"Review s3_custom_text roots/otel-a/main.tf:8 TFPLAN module.collector",
			"Review s3_public_acl mods/collector/main.tf:11 HCL module.collector",
			"Review s3_public_acl mods/collector/main.tf:11 TFPLAN_HCL module.collector",
		},
		// The plan sits in its own root, which also holds blocks the plan leaves out (another
		// cloud's files): its constants still map it there, not to the other root declaring the
		// same bucket with no extra blocks.
		"multicloud_root": {
			"Review s3_custom_dotted own/aws.tf:4 TFPLAN -",
			"Review s3_custom_text own/aws.tf:2 TFPLAN -",
			"Review s3_public_acl own/aws.tf:4 TFPLAN -",
		},
		// The plan declares no more than a bucket both roots declare, and sits as close to both: it is
		// not mapped rather than mapped to a guessed root.
		"ambiguous_root": {
			"Review s3_custom_dotted plans/b-emptyconfig.tfplan.json:16 TFPLAN -",
			"Review s3_custom_text plans/b-emptyconfig.tfplan.json:15 TFPLAN -",
			"Review s3_public_acl plans/b-emptyconfig.tfplan.json:16 TFPLAN -",
		},
		// main.tofu declares only locals and shadows main.tf: the plan findings stay on the plan,
		// not on the main.tf block the evaluation does not read.
		"tofu_locals_only": {
			"Review instance_monitoring main.tf:1 HCL -",
			"Review instance_monitoring plan.tfplan.json:14 TFPLAN -",
			"Review instance_monitoring_disabled main.tf:3 HCL -",
			"Review instance_monitoring_disabled plan.tfplan.json:16 TFPLAN -",
		},
	}
	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			got := scanTFPlanMappingCase(t, name)
			if os.Getenv("TFPLAN_MAPPING_PRINT") != "" {
				for _, line := range got {
					t.Logf("%q,", line)
				}
			}
			require.Equal(t, want, got)
		})
	}
}

// A rule's ignore-paths and only-paths apply to the HCL file a plan finding is mapped to, not to
// the plan file, which sits apart from its root here. The scanned paths are absolute, so the
// patterns start with **.
func TestTFPlanHCLMapping_RulePathFilters(t *testing.T) {
	ruleConfig := func(rc config.IacRuleConfig) *config.IacConfig {
		return &config.IacConfig{RuleConfigs: map[string]config.IacRuleConfig{"review-s3_public_acl": rc}}
	}
	tests := map[string]struct {
		cfg  *config.IacConfig
		want []string
	}{
		"no filter": {cfg: &config.IacConfig{}, want: []string{
			"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN -",
			"Review s3_custom_text infra/app/main.tf:2 TFPLAN -",
			"Review s3_public_acl infra/app/main.tf:4 TFPLAN -",
		}},
		"ignore-paths matching the mapped HCL file": {
			cfg: ruleConfig(config.IacRuleConfig{IgnorePaths: []string{"**/rule_path_filters/infra/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN -",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN -",
			},
		},
		"ignore-paths matching only the plan file": {
			cfg: ruleConfig(config.IacRuleConfig{IgnorePaths: []string{"**/rule_path_filters/plans/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN -",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN -",
				"Review s3_public_acl infra/app/main.tf:4 TFPLAN -",
			},
		},
		"only-paths matching the mapped HCL file": {
			cfg: ruleConfig(config.IacRuleConfig{OnlyPaths: []string{"**/rule_path_filters/infra/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN -",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN -",
				"Review s3_public_acl infra/app/main.tf:4 TFPLAN -",
			},
		},
		"only-paths matching only the plan file": {
			cfg: ruleConfig(config.IacRuleConfig{OnlyPaths: []string{"**/rule_path_filters/plans/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN -",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN -",
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, scanTFPlanMappingCaseWithConfig(t, "rule_path_filters", tc.cfg))
		})
	}
}

// A rule path filter excluding the caller drops a plan finding mapped into the module it calls,
// as it drops the HCL scan's findings of that module.
func TestTFPlanHCLMapping_ModuleCallerPathFilter(t *testing.T) {
	cfg := &config.IacConfig{RuleConfigs: map[string]config.IacRuleConfig{
		"review-db_encryption": {IgnorePaths: []string{"**/module_call_suppression/main.tf"}},
	}}
	require.Empty(t, scanTFPlanMappingCaseWithConfig(t, "module_call_suppression", cfg))
	cfg.RuleConfigs["review-db_encryption"] = config.IacRuleConfig{IgnorePaths: []string{"**/elsewhere/**"}}
	require.Len(t, scanTFPlanMappingCaseWithConfig(t, "module_call_suppression", cfg), 2)
}

// A plan finding merged with its HCL finding is reported with the fingerprint the scan reports for
// the HCL finding alone.
func TestTFPlanHCLMapping_MergedFindingKeepsHCLFingerprint(t *testing.T) {
	root := tfplanMappingCaseRoot(t, "count_and_data")
	fingerprints := func(plans bool) map[string]string {
		results := runTFPlanMappingScan(t, root, &config.IacConfig{}, plans)
		summary := model.CreateSummary(
			t.Context(), model.Counters{}, results.Results, "console", results.ExtractedPaths.ExtractionMap, root, model.SCIInfo{},
		)
		out := make(map[string]string)
		for _, query := range summary.Queries {
			for _, file := range query.Files {
				if !plans || file.TerraformSource == model.TerraformSourceTFPlanHCL {
					out[fmt.Sprintf("%s %s:%d", query.QueryName, file.FileName, file.Line)] = file.Fingerprint
				}
			}
		}
		return out
	}
	hclOnly, merged := fingerprints(false), fingerprints(true)
	require.Len(t, merged, 2, "the data source and instance findings merge")
	for finding, fingerprint := range merged {
		require.NotEmpty(t, fingerprint, finding)
		require.Equal(t, hclOnly[finding], fingerprint, finding)
	}
}
