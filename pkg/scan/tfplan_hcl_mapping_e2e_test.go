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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
	"github.com/DataDog/datadog-iac-scanner/pkg/report"
	"github.com/stretchr/testify/require"
)

const tfplanMappingFixtures = "../../test/fixtures/tfplan_hcl_mapping_e2e"

// loadTFPlanMappingRules reads the rules of the plan mapping fixtures.
func loadTFPlanMappingRules(t *testing.T) []model.QueryMetadata {
	t.Helper()
	return loadTFPlanMappingRuleSet(t, "rules")
}

// loadTFPlanMappingRuleSet reads the rules of the plan mapping fixtures in
// set, the directory holding them: "rules" or "scoped_rules".
func loadTFPlanMappingRuleSet(t *testing.T, set string) []model.QueryMetadata {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(tfplanMappingFixtures, set, "terraform", "*"))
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
// describes each finding as "<rule> <file>:<line> <Terraform source> <module instance> <detection
// sources> <change action>", the last two as reported in properties.iac_resource, with " importing"
// appended to the action of a change importing the resource and " suppressed" for a suppressed
// finding.
func scanTFPlanMappingCase(t *testing.T, name string) []string {
	t.Helper()
	return scanTFPlanMappingCaseWithConfig(t, name, &config.IacConfig{})
}

// scanTFPlanMappingCaseWithConfig is scanTFPlanMappingCase with the scan configuration cfg.
func scanTFPlanMappingCaseWithConfig(t *testing.T, name string, cfg *config.IacConfig) []string {
	t.Helper()
	return describeTFPlanMappingScan(t, tfplanMappingCaseRoot(t, name), cfg)
}

// describeTFPlanMappingScan scans root as scanTFPlanMappingCase does and describes its findings.
func describeTFPlanMappingScan(t *testing.T, root string, cfg *config.IacConfig) []string {
	t.Helper()
	return describeTFPlanMappingResults(t, root, runTFPlanMappingScan(t, root, cfg, true))
}

// describeTFPlanMappingResults describes the findings of a scan of root as
// scanTFPlanMappingCase does.
func describeTFPlanMappingResults(t *testing.T, root string, results *Results) []string {
	t.Helper()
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
		sources, action := "-", "-"
		if resource := model.IaCResourceForSARIF(v.ChangeAction, v.ChangeImporting, v.TerraformSource); resource != nil {
			sources = fmt.Sprint(resource.DetectionSources)
			if resource.Change != nil {
				action = resource.Change.Action
				if resource.Change.IsImporting {
					action += " importing"
				}
			}
		}
		line := fmt.Sprintf("%s %s:%d %s %s %s %s", v.QueryName, filepath.ToSlash(file), v.Line, source, chain, sources, action)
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
	return runTFPlanMappingScanWithRules(t, root, cfg, plans, loadTFPlanMappingRules(t))
}

// runTFPlanMappingScanWithRules is runTFPlanMappingScan with the rules queries.
func runTFPlanMappingScanWithRules(
	t *testing.T, root string, cfg *config.IacConfig, plans bool, queries []model.QueryMetadata,
) *Results {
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
	return copyTFPlanMappingCase(t, base, name)
}

// copyTFPlanMappingCase returns a copy of the fixture cases layers, each written over the previous.
func copyTFPlanMappingCase(t *testing.T, layers ...string) string {
	t.Helper()
	cases, err := filepath.Abs(filepath.Join(tfplanMappingFixtures, "cases"))
	require.NoError(t, err)
	// Resolved as the scan resolves the paths it reports: the temporary directory can sit behind a
	// symbolic link, as on macOS.
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, layer := range layers {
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
// resolve, repeated nested blocks, and the change action each finding reports.
func TestTFPlanHCLMapping_Cases(t *testing.T) {
	tests := map[string][]string{
		// The remote module was not downloaded: its findings go to the module call, not to the
		// unrelated local directory declaring the same blocks.
		"remote_module_not_downloaded": {
			"Review s3_custom_dotted root/main.tf:1 TFPLAN - [plan] create",
			"Review s3_custom_text root/main.tf:1 TFPLAN - [plan] create",
			"Review s3_public_acl root/main.tf:1 TFPLAN - [plan] create",
		},
		// A disable directive at the top of the HCL file suppresses the mapped findings of its rules.
		"disable_comment": {
			"Review data_ami main.tf:9 TFPLAN_HCL - [hcl plan] -",
			"Review instance_monitoring main.tf:12 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted main.tf:6 TFPLAN - [plan] create",
			"Review s3_custom_text main.tf:3 TFPLAN - [plan] create suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - [plan] create suppressed",
		},
		// A whole-file ignore directive suppresses every finding mapped into the file.
		"ignore_file": {
			"Review data_ami main.tf:9 TFPLAN - [plan] - suppressed",
			"Review instance_monitoring main.tf:12 TFPLAN - [plan] create suppressed",
			"Review s3_custom_dotted main.tf:6 TFPLAN - [plan] create suppressed",
			"Review s3_custom_text main.tf:3 TFPLAN - [plan] create suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - [plan] create suppressed",
		},
		// An ignore comment in the HCL suppresses the plan findings mapped to its line, or shown there.
		"ignore_comment": {
			"Review data_ami main.tf:9 TFPLAN_HCL - [hcl plan] -",
			"Review instance_monitoring main.tf:12 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted main.tf:6 TFPLAN - [plan] create suppressed",
			"Review s3_custom_text main.tf:2 TFPLAN - [plan] create suppressed",
			"Review s3_public_acl main.tf:6 TFPLAN - [plan] create suppressed",
		},
		// Plans written by terraform: alpha (in plans/) with a replace, delete, no-op, create and
		// update mix, beta next to its root, both calling the same module with other values, so each
		// plan maps its own finding into the module, with its own action.
		"local_provider_plans": {
			"Local file is world writable modules/bundle/main.tf:13 TFPLAN_HCL module.bundle [hcl plan] no_op",
			"Local file is world writable modules/bundle/main.tf:19 TFPLAN_HCL module.bundle [hcl plan] create",
			"Local file is world writable modules/bundle/main.tf:19 TFPLAN_HCL module.bundle [hcl plan] no_op",
			"Local file is world writable modules/bundle/main.tf:25 TFPLAN_HCL module.bundle [hcl plan] create",
			"Local file is world writable modules/bundle/main.tf:25 TFPLAN_HCL module.bundle [hcl plan] no_op",
			"Local file is world writable modules/bundle/nested/main.tf:8 TFPLAN_HCL module.bundle.module.nested [hcl plan] no_op",
			"Local file is world writable roots/alpha/main.tf:12 TFPLAN_HCL - [hcl plan] replace",
			"Local file is world writable roots/alpha/main.tf:19 TFPLAN_HCL - [hcl plan] create",
			"Local file is world writable roots/beta/main.tf:12 TFPLAN_HCL - [hcl plan] create",
			"Terraform data input is insecure roots/alpha/main.tf:23 TFPLAN_HCL - [hcl plan] update",
		},
		// Both plans sit in a shared directory, next to neither root; the count instances of web
		// merge into one finding, which keeps the change action of the instance that matters most
		// (web[0] is unchanged, web[1] created).
		"aws_shared_plans": {
			"Review instance_monitoring env/prod/main.tf:6 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] update",
			"Review s3_custom_dotted env/staging/main.tf:3 TFPLAN_HCL - [hcl plan] no_op",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL - [hcl plan] update",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL - [hcl plan] no_op",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] update",
			"Review s3_public_acl env/staging/main.tf:3 TFPLAN_HCL - [hcl plan] no_op",
			// The open ingress comes from the module variable's default; the port finding names
			// from_port, which the module hardcodes.
			"Security group ingress open to the internet modules/network/main.tf:7 TFPLAN module.network [plan] replace",
			"Security group ingress port open to the internet modules/network/main.tf:19 TFPLAN module.network [plan] replace",
		},
		// Two copies of one root, with their plans in a shared directory, declare the same addresses:
		// each plan maps to the root whose literals it agrees with.
		"copied_roots": {
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted env/staging/main.tf:3 TFPLAN_HCL - [hcl plan] no_op",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL - [hcl plan] no_op",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] create",
			"Review s3_public_acl env/staging/main.tf:3 TFPLAN_HCL - [hcl plan] no_op",
		},
		// An ignore comment in the staging copy suppresses the staging plan's findings on the line below
		// it, not the prod plan's findings at the same place in the prod copy.
		"copied_roots_ignore": {
			"Review s3_custom_dotted env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted env/staging/main.tf:4 TFPLAN_HCL - [hcl plan] no_op suppressed",
			"Review s3_custom_text env/prod/main.tf:2 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_text env/staging/main.tf:2 TFPLAN_HCL - [hcl plan] no_op",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] create",
			"Review s3_public_acl env/staging/main.tf:4 TFPLAN_HCL - [hcl plan] no_op suppressed",
		},
		// Each plan maps to its own root, not to the other root declaring the same bucket.
		"plans_apart_from_roots": {
			"Review s3_custom_dotted envs/a/main.tf:4 TFPLAN - [plan] create",
			"Review s3_custom_dotted envs/b/main.tf:8 TFPLAN - [plan] create",
			"Review s3_custom_text envs/a/main.tf:2 TFPLAN - [plan] create",
			"Review s3_custom_text envs/b/main.tf:6 TFPLAN - [plan] create",
			"Review s3_public_acl envs/a/main.tf:4 TFPLAN - [plan] create",
			"Review s3_public_acl envs/b/main.tf:8 TFPLAN - [plan] create",
		},
		// Values set by the module call, the module itself, a variable default, through for_each
		// instances and nested modules; the plan has no instance of module.fe["y"].module.inner.
		"module_origins": {
			"Review s3_custom_dotted modules/defaulted/main.tf:3 TFPLAN_HCL module.defaulted [hcl plan] create",
			"Review s3_custom_dotted modules/inner/main.tf:3 HCL module.fe[\"y\"].module.inner [hcl] -",
			"Review s3_custom_dotted modules/inner/main.tf:3 TFPLAN_HCL module.fe[\"x\"].module.inner [hcl plan] create",
			"Review s3_custom_dotted modules/inner/main.tf:3 TFPLAN_HCL module.storage.module.inner [hcl plan] create",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"x\"] [hcl plan] create",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"y\"] [hcl plan] create",
			"Review s3_custom_dotted modules/storage/main.tf:6 TFPLAN_HCL module.storage [hcl plan] create",
			"Review s3_custom_text modules/defaulted/main.tf:2 TFPLAN_HCL module.defaulted [hcl plan] create",
			"Review s3_custom_text modules/inner/main.tf:2 HCL module.fe[\"y\"].module.inner [hcl] -",
			"Review s3_custom_text modules/inner/main.tf:2 TFPLAN_HCL module.fe[\"x\"].module.inner [hcl plan] create",
			"Review s3_custom_text modules/inner/main.tf:2 TFPLAN_HCL module.storage.module.inner [hcl plan] create",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.fe[\"x\"] [hcl plan] create",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.fe[\"y\"] [hcl plan] create",
			"Review s3_custom_text modules/storage/main.tf:5 TFPLAN_HCL module.storage [hcl plan] create",
			"Review s3_public_acl modules/defaulted/main.tf:3 TFPLAN_HCL module.defaulted [hcl plan] create",
			"Review s3_public_acl modules/inner/main.tf:3 HCL module.fe[\"y\"].module.inner [hcl] -",
			"Review s3_public_acl modules/inner/main.tf:3 TFPLAN_HCL module.fe[\"x\"].module.inner [hcl plan] create",
			"Review s3_public_acl modules/inner/main.tf:3 TFPLAN_HCL module.storage.module.inner [hcl plan] create",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"x\"] [hcl plan] create",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.fe[\"y\"] [hcl plan] create",
			"Review s3_public_acl modules/storage/main.tf:6 TFPLAN_HCL module.storage [hcl plan] create",
		},
		// The HCL scan cannot resolve the module's for_each and evaluates it once, unkeyed: both
		// plan instances merge with that finding, which keeps the action that matters most. That
		// evaluation leaves the bucket name unknown, so the rule naming the bucket only finds the
		// plan instances, each reported with its own action.
		"unresolved_module_key": {
			"Review s3_custom_dotted modules/store/main.tf:4 TFPLAN_HCL module.store [hcl plan] create",
			"Review s3_custom_text modules/store/main.tf:2 TFPLAN module.store[\"a\"] [plan] no_op",
			"Review s3_custom_text modules/store/main.tf:2 TFPLAN module.store[\"b\"] [plan] create",
			"Review s3_public_acl modules/store/main.tf:4 TFPLAN_HCL module.store [hcl plan] create",
		},
		// The plan lists the open ingress first, as Terraform orders a set by value; its constant
		// arguments match it to the second block, where the port finding goes, not to the first
		// block and its ignore comment. A finding naming only the ingress list stays on the first
		// block, as the HCL scan reports it.
		"repeated_blocks": {
			"Security group ingress open to the internet main.tf:6 TFPLAN - [plan] update suppressed",
			"Security group ingress port open to the internet main.tf:14 TFPLAN - [plan] update",
		},
		// The attribute is set in override.tf, which replaces main.tf's value: the plan finding goes
		// there, merges with the HCL finding, and main.tf's disable directive does not apply.
		"override_files": {
			"Review db_encryption override.tf:2 TFPLAN_HCL - [hcl plan] create",
		},
		// A Terraform JSON configuration is registered too: the plan finding maps to it and merges
		// with the HCL finding.
		"tf_json": {
			"Review instance_monitoring main.tf.json:4 TFPLAN_HCL - [hcl plan] create",
			"Review instance_monitoring_disabled main.tf.json:6 TFPLAN_HCL - [hcl plan] create",
		},
		// A local module's override file sets the flagged attribute: the plan finding is reported
		// there and merges with the HCL finding of the module.
		"module_override_files": {
			"Review db_encryption modules/db/override.tf:2 TFPLAN_HCL module.db [hcl plan] create",
		},
		// An override file sets the module call's argument from a root variable the HCL scan
		// cannot resolve: the plan finding on the argument is reported at the override file's line.
		"module_call_override": {
			"Review instance_monitoring modules/web/main.tf:3 TFPLAN_HCL module.web [hcl plan] create",
			"Review instance_monitoring_disabled override.tf:2 TFPLAN module.web [plan] create",
		},
		// monitoring is set from a variable in override.tf, replacing main.tf's true: the attribute
		// finding is reported at override.tf, which main.tf's disable directive does not cover. The
		// resource-level finding stays on the primary block.
		"override_monitoring": {
			"Review instance_monitoring main.tf:2 TFPLAN_HCL - [hcl plan] create",
			"Review instance_monitoring_disabled override.tf:2 TFPLAN_HCL - [hcl plan] create",
		},
		// Plan-only findings mapped into a local module's own file: the caller's ignore comment on
		// the module call's header suppresses the one it reaches, not the other call's.
		"module_call_suppression": {
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db [plan] create suppressed",
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db2 [plan] create",
		},
		// The caller file's disable directive suppresses it too.
		"module_call_disable": {
			"Review db_encryption modules/db/main.tf:3 TFPLAN module.db [plan] create suppressed",
		},
		// Both ingress blocks have the same constant arguments: the open one cannot be told apart,
		// so the port finding goes to the resource's own line, which the first block's ignore
		// comment does not suppress.
		"repeated_blocks_unmatched": {
			"Security group ingress open to the internet main.tf:9 TFPLAN - [plan] update suppressed",
			"Security group ingress port open to the internet main.tf:7 TFPLAN - [plan] update",
		},
		// The plan lists the Lambda association reading the body first, under a single
		// default_cache_behavior block the search key names by index: its constants still match it
		// to the second block, not to the first block and its ignore comment.
		"repeated_blocks_under_single_block": {
			"CloudFront Lambda association reads the body main.tf:11 TFPLAN - [plan] create",
		},
		// Count instances collapse with their HCL finding; data sources map too.
		"count_and_data": {
			"Review data_ami main.tf:8 TFPLAN_HCL - [hcl plan] -",
			"Review instance_monitoring main.tf:11 TFPLAN_HCL - [hcl plan] create",
			"Review s3_custom_dotted main.tf:5 TFPLAN - [plan] create",
			"Review s3_custom_text main.tf:2 TFPLAN - [plan] create",
			"Review s3_public_acl main.tf:5 TFPLAN - [plan] create",
		},
		// The root declares module call m in two files, one per cloud, and another root calls the
		// same source: the call's constant arguments map the plan to its root whatever the parse
		// order.
		"duplicate_module_calls": {
			"Review s3_custom_dotted A/aws.tf:4 TFPLAN module.m [plan] create",
			"Review s3_custom_dotted mods/x/main.tf:11 HCL module.m [hcl] -",
			"Review s3_custom_text A/aws.tf:4 TFPLAN module.m [plan] create",
			"Review s3_public_acl A/aws.tf:4 TFPLAN module.m [plan] create",
			"Review s3_public_acl mods/x/main.tf:11 HCL module.m [hcl] -",
		},
		// The root declares module call m twice with other arguments, a.tf's acl under an ignore
		// comment: the plan's acl is z.tf's, so the finding on the call is reported there and a.tf's
		// comment does not apply. The findings merged with the HCL scan's are reported as it
		// reports them: it names the call by a.tf and checks z.tf's acl line against a.tf's ignore
		// comment, which covers that line number.
		"duplicate_module_call_arguments": {
			"Review s3_custom_dotted mods/x/main.tf:11 TFPLAN_HCL module.m [hcl plan] create suppressed",
			"Review s3_custom_text A/z.tf:4 TFPLAN module.m [plan] create",
			"Review s3_public_acl mods/x/main.tf:11 TFPLAN_HCL module.m [hcl plan] create suppressed",
		},
		// a.tf's disable directive does not suppress the finding reported on z.tf's call either. a.tf's
		// ignore comment, a line lower, no longer covers the line the HCL scan checks.
		"duplicate_module_call_disable": {
			"Review s3_custom_dotted mods/x/main.tf:11 TFPLAN_HCL module.m [hcl plan] create",
			"Review s3_custom_text A/z.tf:4 TFPLAN module.m [plan] create",
			"Review s3_public_acl mods/x/main.tf:11 TFPLAN_HCL module.m [hcl plan] create",
		},
		// Two roots made only of the same module call: the plan's variable default maps it to its
		// root.
		"module_only_roots": {
			"Review s3_custom_dotted mods/collector/main.tf:11 HCL module.collector [hcl] -",
			"Review s3_custom_dotted mods/collector/main.tf:11 TFPLAN_HCL module.collector [hcl plan] create",
			"Review s3_custom_text roots/otel-a/main.tf:8 TFPLAN module.collector [plan] create",
			"Review s3_public_acl mods/collector/main.tf:11 HCL module.collector [hcl] -",
			"Review s3_public_acl mods/collector/main.tf:11 TFPLAN_HCL module.collector [hcl plan] create",
		},
		// The plan sits in its own root, which also holds blocks the plan leaves out (another
		// cloud's files): its constants still map it there, not to the other root declaring the
		// same bucket with no extra blocks.
		"multicloud_root": {
			"Review s3_custom_dotted own/aws.tf:4 TFPLAN - [plan] create",
			"Review s3_custom_text own/aws.tf:2 TFPLAN - [plan] create",
			"Review s3_public_acl own/aws.tf:4 TFPLAN - [plan] create",
		},
		// The plan declares no more than a bucket both roots declare, and sits as close to both: it is
		// not mapped rather than mapped to a guessed root.
		"ambiguous_root": {
			"Review s3_custom_dotted plans/b-emptyconfig.tfplan.json:16 TFPLAN - [plan] create",
			"Review s3_custom_text plans/b-emptyconfig.tfplan.json:15 TFPLAN - [plan] create",
			"Review s3_public_acl plans/b-emptyconfig.tfplan.json:16 TFPLAN - [plan] create",
		},
		// Each change action of a plan: create, update, replace (planned in either order or forgetting
		// the replaced object), no_op, read for a data source the plan reads again, delete and forget
		// for resources the configuration no longer declares, whose findings stay on the plan (the
		// deleted one names its change by position and is on the line of that change), and none for a
		// data source the plan only refreshed. Count instances whose actions differ, in either order,
		// merge into a finding with the action that matters most. An unchanged resource the plan
		// imports is reported importing, and so are count instances one of which is imported. A deleted
		// module bucket named like a root bucket keeps its own delete, not the root bucket's no_op.
		"plan_actions": {
			"Review data_ami main.tf:57 TFPLAN_HCL - [hcl plan] -",
			"Review data_ami main.tf:61 TFPLAN_HCL - [hcl plan] read",
			"Review instance_monitoring main.tf:1 TFPLAN_HCL - [hcl plan] create",
			"Review instance_monitoring main.tf:13 TFPLAN_HCL - [hcl plan] replace",
			"Review instance_monitoring main.tf:20 TFPLAN_HCL - [hcl plan] no_op",
			"Review instance_monitoring main.tf:24 TFPLAN_HCL - [hcl plan] update",
			"Review instance_monitoring main.tf:29 TFPLAN_HCL - [hcl plan] update",
			"Review instance_monitoring main.tf:34 TFPLAN_HCL - [hcl plan] replace",
			"Review instance_monitoring main.tf:39 TFPLAN_HCL - [hcl plan] replace",
			"Review instance_monitoring main.tf:43 TFPLAN_HCL - [hcl plan] no_op importing",
			"Review instance_monitoring main.tf:47 TFPLAN_HCL - [hcl plan] update importing",
			"Review instance_monitoring main.tf:5 TFPLAN_HCL - [hcl plan] update",
			"Review instance_monitoring main.tf:52 TFPLAN_HCL - [hcl plan] no_op",
			"Review instance_monitoring main.tf:9 TFPLAN_HCL - [hcl plan] replace",
			"Review s3_changed_acl plan.tfplan.json:305 TFPLAN - [plan] delete",
			"Review s3_changed_acl plan.tfplan.json:321 TFPLAN - [plan] forget",
			"Review s3_changed_acl plan.tfplan.json:555 TFPLAN - [plan] delete",
		},
		// A data source the plan reads at apply, named like the bucket it reads: the bucket's finding is
		// on the bucket, with its create, not on the data source, which planned_values lists after it.
		"data_named_like_resource": {
			"Review s3_custom_dotted main.tf:2 TFPLAN_HCL - [hcl plan] create",
			"Review s3_public_acl main.tf:2 TFPLAN_HCL - [hcl plan] create",
		},
		// main.tofu declares only locals and shadows main.tf: the plan findings stay on the plan,
		// not on the main.tf block the evaluation does not read.
		"tofu_locals_only": {
			"Review instance_monitoring main.tf:1 HCL - [hcl] -",
			"Review instance_monitoring plan.tfplan.json:14 TFPLAN - [plan] create",
			"Review instance_monitoring_disabled main.tf:3 HCL - [hcl] -",
			"Review instance_monitoring_disabled plan.tfplan.json:16 TFPLAN - [plan] create",
		},
		// A deposed object left by an interrupted replacement shares the address of the live bucket:
		// the finding on the deposed object reports its delete, not the live bucket's update, whether
		// its search key names the object by position, by its deposed key, or by a prior value only the
		// deposed object holds.
		"deposed_object": {
			"Review s3_changed_acl main.tf:2 TFPLAN - [plan] delete",
			"Review s3_deposed_acl main.tf:2 TFPLAN - [plan] delete",
			"Review s3_deposed_acl_value main.tf:2 TFPLAN - [plan] delete",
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
			"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN - [plan] create",
			"Review s3_custom_text infra/app/main.tf:2 TFPLAN - [plan] create",
			"Review s3_public_acl infra/app/main.tf:4 TFPLAN - [plan] create",
		}},
		"ignore-paths matching the mapped HCL file": {
			cfg: ruleConfig(config.IacRuleConfig{IgnorePaths: []string{"**/rule_path_filters/infra/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN - [plan] create",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN - [plan] create",
			},
		},
		"ignore-paths matching only the plan file": {
			cfg: ruleConfig(config.IacRuleConfig{IgnorePaths: []string{"**/rule_path_filters/plans/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN - [plan] create",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN - [plan] create",
				"Review s3_public_acl infra/app/main.tf:4 TFPLAN - [plan] create",
			},
		},
		"only-paths matching the mapped HCL file": {
			cfg: ruleConfig(config.IacRuleConfig{OnlyPaths: []string{"**/rule_path_filters/infra/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN - [plan] create",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN - [plan] create",
				"Review s3_public_acl infra/app/main.tf:4 TFPLAN - [plan] create",
			},
		},
		"only-paths matching only the plan file": {
			cfg: ruleConfig(config.IacRuleConfig{OnlyPaths: []string{"**/rule_path_filters/plans/**"}}),
			want: []string{
				"Review s3_custom_dotted infra/app/main.tf:4 TFPLAN - [plan] create",
				"Review s3_custom_text infra/app/main.tf:2 TFPLAN - [plan] create",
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

// The SARIF report written from a scan's summary carries the detection sources and change of each
// plan finding in properties.iac_resource: a finding merged with its HCL finding, with or without
// an import, one only the plan holds, deleted or forgotten, and one whose change the plan does not
// give. A finding left in the plan has the columns line detection gives its key: its line's
// indent to its end for a key the text matcher locates, none for one located from the plan
// document, as a key naming a change by its position is.
func TestTFPlanHCLMapping_SARIFIaCResource(t *testing.T) {
	got, regions := tfplanMappingSARIF(t, tfplanMappingCaseRoot(t, "plan_actions"))
	for finding, want := range map[string]string{
		"Review instance_monitoring main.tf:2":       `{"detection_sources":["hcl","plan"],"change":{"action":"create","is_importing":false}}`,
		"Review instance_monitoring main.tf:6":       `{"detection_sources":["hcl","plan"],"change":{"action":"update","is_importing":false}}`,
		"Review instance_monitoring main.tf:40":      `{"detection_sources":["hcl","plan"],"change":{"action":"replace","is_importing":false}}`,
		"Review instance_monitoring main.tf:44":      `{"detection_sources":["hcl","plan"],"change":{"action":"no_op","is_importing":true}}`,
		"Review instance_monitoring main.tf:49":      `{"detection_sources":["hcl","plan"],"change":{"action":"update","is_importing":true}}`,
		"Review data_ami main.tf:57":                 `{"detection_sources":["hcl","plan"]}`,
		"Review data_ami main.tf:61":                 `{"detection_sources":["hcl","plan"],"change":{"action":"read","is_importing":false}}`,
		"Review s3_changed_acl plan.tfplan.json:305": `{"detection_sources":["plan"],"change":{"action":"delete","is_importing":false}}`,
		"Review s3_changed_acl plan.tfplan.json:321": `{"detection_sources":["plan"],"change":{"action":"forget","is_importing":false}}`,
		"Review s3_changed_acl plan.tfplan.json:555": `{"detection_sources":["plan"],"change":{"action":"delete","is_importing":false}}`,
	} {
		require.Contains(t, got, finding)
		require.JSONEq(t, want, got[finding], finding)
	}
	for finding, want := range map[string]string{
		"Review s3_changed_acl plan.tfplan.json:305": "305:1-305:1",
		"Review s3_changed_acl plan.tfplan.json:321": "321:10-321:36",
	} {
		require.Equal(t, want, regions[finding], finding)
	}
}

// tfplanMappingSARIF scans root with the plan mapping rules, prints the SARIF report and returns the
// properties.iac_resource and the region of each finding, by "<rule> <file>:<line>".
func tfplanMappingSARIF(t *testing.T, root string) (iacResources, regions map[string]string) {
	t.Helper()
	results := runTFPlanMappingScan(t, root, &config.IacConfig{}, true)
	summary := model.CreateSummary(
		t.Context(), model.Counters{}, results.Results, "console", results.ExtractedPaths.ExtractionMap, root, model.SCIInfo{},
	)
	out := t.TempDir()
	require.NoError(t, printOutput(t.Context(), out, "results", &summary, []string{report.FormatSarif}, &model.SCIInfo{}))
	raw, err := os.ReadFile(filepath.Join(out, "results.sarif"))
	require.NoError(t, err)
	var sarif struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
							EndLine     int `json:"endLine"`
							EndColumn   int `json:"endColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties struct {
					IaCResource json.RawMessage `json:"iac_resource"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(raw, &sarif))
	require.Len(t, sarif.Runs, 1)
	iacResources, regions = make(map[string]string), make(map[string]string)
	for _, r := range sarif.Runs[0].Results {
		location := r.Locations[0].PhysicalLocation
		finding := fmt.Sprintf("%s %s:%d", r.RuleID, location.ArtifactLocation.URI, location.Region.StartLine)
		iacResources[finding] = string(r.Properties.IaCResource)
		region := location.Region
		regions[finding] = fmt.Sprintf("%d:%d-%d:%d", region.StartLine, region.StartColumn, region.EndLine, region.EndColumn)
	}
	return iacResources, regions
}

// A plan written by another serializer, or another Terraform run, says the same: compact, with its
// keys sorted, listing its changes in reverse (a deposed object before the live one), or with a
// prior state, which sorted keys list first. Every
// finding reports what the plan as written reports, a line of the plan by its text.
func TestTFPlanHCLMapping_PlanSerializations(t *testing.T) {
	variants := map[string]func(t *testing.T, plan []byte) []byte{
		"compact": func(t *testing.T, plan []byte) []byte {
			var out bytes.Buffer
			require.NoError(t, json.Compact(&out, plan))
			return out.Bytes()
		},
		"sorted keys":                   func(t *testing.T, plan []byte) []byte { return sortedKeysPlan(t, plan, false) },
		"changes reversed, sorted keys": func(t *testing.T, plan []byte) []byte { return sortedKeysPlan(t, plan, true) },
		"with a prior state, sorted keys": func(t *testing.T, plan []byte) []byte {
			return sortedKeysPlan(t, withPriorState(t, plan), false)
		},
	}
	for _, name := range []string{"plan_actions", "deposed_object", "data_named_like_resource"} {
		root := tfplanMappingCaseRoot(t, name)
		want := planLinesByText(t, root, describeTFPlanMappingScan(t, root, &config.IacConfig{}))
		for variant, rewrite := range variants {
			t.Run(name+", "+variant, func(t *testing.T) {
				root := copyTFPlanMappingCase(t, name)
				path := filepath.Join(root, "plan.tfplan.json")
				plan, err := os.ReadFile(path)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(path, rewrite(t, plan), 0o600))
				require.Equal(t, want, planLinesByText(t, root, describeTFPlanMappingScan(t, root, &config.IacConfig{})))
			})
		}
	}
}

// sortedKeysPlan returns plan with its keys sorted, as a JSON serializer sorting them writes it, its
// changes reversed when reverse is set.
func sortedKeysPlan(t *testing.T, plan []byte, reverse bool) []byte {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(plan, &doc))
	if changes, ok := doc["resource_changes"].([]interface{}); ok && reverse {
		slices.Reverse(changes)
	}
	sorted, err := json.MarshalIndent(doc, "", "  ")
	require.NoError(t, err)
	return sorted
}

// planLineRef matches the plan line a finding description reports.
var planLineRef = regexp.MustCompile(`plan\.tfplan\.json:(\d+)`)

// planLinesByText returns findings with the plan line each reports replaced by its text, as the scan
// pretty-prints the plan of root, which does not depend on the plan's order.
func planLinesByText(t *testing.T, root string, findings []string) []string {
	t.Helper()
	plan, err := os.ReadFile(filepath.Join(root, "plan.tfplan.json"))
	require.NoError(t, err)
	var indented bytes.Buffer
	require.NoError(t, json.Indent(&indented, plan, "", "  "))
	lines := strings.Split(indented.String(), "\n")
	out := make([]string, len(findings))
	for i, finding := range findings {
		out[i] = planLineRef.ReplaceAllStringFunc(finding, func(ref string) string {
			line, err := strconv.Atoi(planLineRef.FindStringSubmatch(ref)[1])
			require.NoError(t, err)
			require.Positive(t, line)
			return "plan.tfplan.json:" + strings.TrimSuffix(strings.TrimSpace(lines[line-1]), ",")
		})
	}
	sort.Strings(out)
	return out
}

// A rule naming a bucket and a prior value only its deposed object holds (acl={{public-read-write}})
// reports the deposed object's change in SARIF, not the live object's, in either order of the
// plan's changes, and with a prior state holding a copy of each object listed first.
func TestTFPlanHCLMapping_SARIFNestedValueAnchor(t *testing.T) {
	for _, variant := range []struct{ reverse, priorState bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		root := copyTFPlanMappingCase(t, "deposed_object")
		path := filepath.Join(root, "plan.tfplan.json")
		if variant.reverse || variant.priorState {
			plan, err := os.ReadFile(path)
			require.NoError(t, err)
			if variant.priorState {
				plan = withPriorState(t, plan)
			}
			require.NoError(t, os.WriteFile(path, sortedKeysPlan(t, plan, variant.reverse), 0o600))
		}
		got, _ := tfplanMappingSARIF(t, root)
		require.Contains(t, got, "Review s3_deposed_acl_value main.tf:2")
		require.JSONEq(t, `{"detection_sources":["plan"],"change":{"action":"delete","is_importing":false}}`, got["Review s3_deposed_acl_value main.tf:2"])
	}
}

// withPriorState returns plan with a prior_state, as Terraform writes it, if it has none: each change object's prior
// values, a deposed object's under its deposed_key.
func withPriorState(t *testing.T, plan []byte) []byte {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(plan, &doc))
	if _, ok := doc["prior_state"]; ok {
		return plan
	}
	changes, _ := doc["resource_changes"].([]interface{})
	resources := make([]interface{}, 0, len(changes))
	for _, c := range changes {
		change, _ := c.(map[string]interface{})
		values, _ := change["change"].(map[string]interface{})
		resource := map[string]interface{}{
			"address": change["address"], "mode": change["mode"], "type": change["type"], "name": change["name"], "values": values["before"],
		}
		if deposed, ok := change["deposed"]; ok {
			resource["deposed_key"] = deposed
		}
		resources = append(resources, resource)
	}
	doc["prior_state"] = map[string]interface{}{"format_version": "1.0", "values": map[string]interface{}{
		"root_module": map[string]interface{}{"resources": resources},
	}}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return out
}

// scopedMappingDivergences are the cases where a scoped rule reads the
// configuration as Terraform evaluates it and so reports what its legacy rule
// does not, with the findings it reports, without and with plans.
var scopedMappingDivergences = map[string]struct{ hcl, plans []string }{
	// prod's network module keeps the 0.0.0.0/0 default of allowed_cidr: its
	// security group is open, and the plan findings merge with the HCL ones.
	"aws_shared_plans": {
		hcl: []string{
			"Review instance_monitoring env/prod/main.tf:6 HCL - [hcl] -",
			"Review s3_public_acl env/prod/main.tf:3 HCL - [hcl] -",
			"Review s3_public_acl env/staging/main.tf:3 HCL - [hcl] -",
			"Security group ingress open to the internet modules/network/main.tf:18 HCL module.network [hcl] -",
		},
		plans: []string{
			"Review instance_monitoring env/prod/main.tf:6 TFPLAN_HCL - [hcl plan] create",
			"Review s3_public_acl env/prod/main.tf:3 TFPLAN_HCL - [hcl plan] update",
			"Review s3_public_acl env/staging/main.tf:3 TFPLAN_HCL - [hcl plan] no_op",
			"Security group ingress open to the internet modules/network/main.tf:18 TFPLAN_HCL module.network [hcl plan] replace",
		},
	},
	// override.tf sets monitoring from a variable given no value: unknown
	// without a plan, so a scoped rule does not report it.
	"module_call_override": {
		plans: []string{
			"Review instance_monitoring modules/web/main.tf:3 TFPLAN module.web [plan] create",
		},
	},
	// A single block reads as the plan has it, so the HCL finding is there to
	// merge with the plan one.
	"repeated_blocks_under_single_block": {
		hcl:   []string{"CloudFront Lambda association reads the body main.tf:11 HCL - [hcl] -"},
		plans: []string{"CloudFront Lambda association reads the body main.tf:11 TFPLAN_HCL - [hcl plan] create"},
	},
	// main.tofu shadows main.tf, which the evaluation does not read.
	"tofu_locals_only": {
		plans: []string{
			"Review instance_monitoring plan.tfplan.json:14 TFPLAN - [plan] create",
		},
	},
}

// A scoped rule reports its findings as the legacy rule it is written after
// does: on the same lines, from the same Terraform source and module
// instance, with plan findings mapped to HCL and suppressed alike, except
// where reading the configuration as Terraform evaluates it differs (see
// scopedMappingDivergences). Each scoped fixture rule shares the metadata of
// the legacy rule of its name.
func TestTFPlanHCLMapping_ScopedRulesMatchLegacy(t *testing.T) {
	scoped := loadTFPlanMappingRuleSet(t, "scoped_rules")
	ported := make(map[string]bool, len(scoped))
	for _, q := range scoped {
		ported[q.Query] = true
	}
	var legacy []model.QueryMetadata
	for _, q := range loadTFPlanMappingRules(t) {
		if ported[q.Query] {
			legacy = append(legacy, q)
		}
	}
	require.Len(t, legacy, len(scoped))

	cases, err := os.ReadDir(filepath.Join(tfplanMappingFixtures, "cases"))
	require.NoError(t, err)
	for _, c := range cases {
		for _, plans := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plans=%t", c.Name(), plans), func(t *testing.T) {
				root := tfplanMappingCaseRoot(t, c.Name())
				cfg := &config.IacConfig{}
				got := describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, cfg, plans, scoped))
				if d, ok := scopedMappingDivergences[c.Name()]; ok {
					want := d.hcl
					if plans {
						want = d.plans
					}
					require.ElementsMatch(t, want, got)
					return
				}
				want := describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, cfg, plans, legacy))
				require.Equal(t, want, got)
			})
		}
	}
}

// tfplanEdgesMain is a Terraform root whose public access block names its
// bucket by ID; tfplanEdgesPlan is its plan, made with prefix = "prod". The
// plan only keeps the references of the expression, and the bucket ID is
// unknown until apply, so the plan alone makes the link possible.
const (
	tfplanEdgesMain = `variable "prefix" {
  default = "hcl"
}

resource "aws_s3_bucket" "main" {
  bucket = "${var.prefix}-main"
}

resource "aws_s3_bucket_public_access_block" "main" {
  bucket            = aws_s3_bucket.main.id
  block_public_acls = false
}
`
	tfplanEdgesPlan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main", "values": {"bucket": "prod-main"}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
     "values": {"block_public_acls": false}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main",
     "change": {"actions": ["create"], "after_unknown": {"id": true}}},
    {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
     "change": {"actions": ["create"], "after_unknown": {"bucket": true, "id": true}}}
  ],
  "configuration": {"root_module": {
    "variables": {"prefix": {"default": "hcl"}},
    "resources": [
      {"address": "aws_s3_bucket.main", "mode": "managed", "type": "aws_s3_bucket", "name": "main",
       "expressions": {"bucket": {"references": ["var.prefix"]}}},
      {"address": "aws_s3_bucket_public_access_block.main", "mode": "managed", "type": "aws_s3_bucket_public_access_block", "name": "main",
       "expressions": {"bucket": {"references": ["aws_s3_bucket.main.id", "aws_s3_bucket.main"]}, "block_public_acls": {"constant_value": false}}}
    ]
  }}
}`
	// tfplanEdgesRule fires on a bucket named as only the plan names it whose
	// public access block is confirmed to be its own.
	tfplanEdgesRule = `package datadog

import data.datadog.output as dd_output
import data.datadog.scoped as dd

results contains result if {
	some bucket in input.resources.aws_s3_bucket
	bucket.attrs.bucket == "prod-main"
	some id in dd.linking(bucket, "aws_s3_bucket_public_access_block", ["bucket"])
	result := dd_output.format(bucket, ["bucket"], null)
}
`
)

// The scan parses the HCL and the plan in two services, each evaluated apart
// and in either order. The plan still builds its edges on the HCL root it was
// made from: the link the plan alone makes possible is confirmed.
func TestTFPlanHCLEdges_PlanBuildsOnItsHCLRootAcrossServices(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "app"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "plans"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "app", "main.tf"), []byte(tfplanEdgesMain), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "plans", "app.tfplan.json"), []byte(tfplanEdgesPlan), 0o600))
	rules := []model.QueryMetadata{{
		Query: "plan_confirmed_public_access_block", Content: tfplanEdgesRule, InputData: "{}", Platform: "terraform",
		Metadata: map[string]interface{}{
			"id": "plan-confirmed-public-access-block", "queryName": "Plan confirmed public access block", "severity": "HIGH",
			"category": "Insecure Configurations", "descriptionText": "test", "descriptionUrl": "https://example.com",
			"platform": "Terraform", "descriptionID": "0a1b2c3d", "cloudProvider": "aws", "cwe": "693",
		},
	}}

	require.Empty(t, describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, &config.IacConfig{}, false, rules)),
		"the HCL alone does not name the bucket prod-main")
	got := describeTFPlanMappingResults(t, root, runTFPlanMappingScanWithRules(t, root, &config.IacConfig{}, true, rules))
	// The finding is the plan's, mapped to the HCL as every plan finding is.
	require.Equal(t, []string{"Plan confirmed public access block app/main.tf:6 TFPLAN - [plan] create"}, got,
		"the plan's link to its public access block is confirmed")
}
