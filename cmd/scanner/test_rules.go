package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/ruletest"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	cli "github.com/urfave/cli/v3"
)

const defaultRuleTestTimeoutSecs = 60

// platformsRequiringResourceKeys is the set of platforms whose Rego results
// must include resourceType and resourceName.
var platformsRequiringResourceKeys = map[string]struct{}{
	"terraform":               {},
	"cloudformation":          {},
	"ansible":                 {},
	"kubernetes":              {},
	"k8s":                     {},
	"googledeploymentmanager": {},
	"crossplane":              {},
	"azureresourcemanager":    {},
	"pulumi":                  {},
}

type ruleOutcome struct {
	id         string
	mismatches []string
}

var testRulesAction = &cli.Command{
	Name:  "test-rules",
	Usage: "runs the rule tests stored in the Datadog backend against the local engine",
	Flags: []cli.Flag{
		&cli.StringSliceFlag{
			Name:  "rule",
			Usage: "only test rules with these IDs or names (default: all rules)",
		},
		&cli.StringSliceFlag{
			Name:    "type",
			Aliases: []string{"t"},
			Usage:   "only test rules for these platforms",
		},
	},
	Action: runTestRules,
}

func runTestRules(ctx context.Context, c *cli.Command) error {
	client := datadog.NewDatadogClient()
	defaultRuleset, err := client.GetDefaultRulesetWithTests(ctx)
	if err != nil {
		return fmt.Errorf("fetching default rules with tests: %w", err)
	}
	customRuleset, err := client.GetCustomRulesetWithTests(ctx)
	if err != nil {
		return fmt.Errorf("fetching custom rules with tests: %w", err)
	}
	ruleset := datadog.MergeRulesets(defaultRuleset, customRuleset)

	libSource, err := source.NewDatadogSource(client)
	if err != nil {
		return fmt.Errorf("preparing library source: %w", err)
	}

	ruleFilter := c.StringSlice("rule")
	platformFilter := c.StringSlice("type")

	var results []ruleOutcome
	allPass := true

	for _, rule := range ruleset.Rules {
		if !shouldRunRule(rule, platformFilter, ruleFilter) {
			continue
		}

		mismatches, err := runRule(ctx, rule, libSource)
		if err != nil {
			return fmt.Errorf("testing rule %s: %w", rule.ID, err)
		}
		results = append(results, ruleOutcome{id: rule.ID, mismatches: mismatches})
		allPass = allPass && len(mismatches) == 0
	}

	return finishTests(results, allPass)
}

func shouldRunRule(rule *datadog.Rule, platformFilter, ruleFilter []string) bool {
	if !rule.IsPublished || rule.Tests == nil {
		return false
	}
	if len(platformFilter) > 0 && !slices.ContainsFunc(platformFilter, func(p string) bool {
		return strings.EqualFold(p, rule.Platform)
	}) {
		return false
	}
	if len(ruleFilter) == 0 {
		return true
	}
	legacyID := ""
	if rule.LegacyId != nil {
		legacyID = *rule.LegacyId
	}
	for _, ref := range ruleFilter {
		if scanUtils.RuleIDMatches(rule.ID, legacyID, rule.LegacyIds, ref) {
			return true
		}
	}
	return false
}

func finishTests(results []ruleOutcome, allPass bool) error {
	if allPass {
		if len(results) == 0 {
			fmt.Println("No rules with tests were found")
			os.Exit(1)
		}
		fmt.Printf("PASS: %s\n", plural("%d rule", "%d rules", len(results)))
		return nil
	}

	var failed, passed int
	for _, r := range results {
		if len(r.mismatches) == 0 {
			passed++
			fmt.Printf("PASS: %s\n", r.id)
		} else {
			failed++
			fmt.Printf("FAIL: %s\n", r.id)
			for _, m := range r.mismatches {
				fmt.Printf("  %s\n", m)
			}
		}
	}
	fmt.Printf("FAIL: %s, %s\n",
		plural("%d rule failed", "%d rules failed", failed),
		plural("%d rule passed", "%d rules passed", passed))
	os.Exit(1)
	return nil
}

// runRule runs a rule's fixtures as the rules' harness does (ruletest).
func runRule(ctx context.Context, rule *datadog.Rule, libSource source.QueriesSource) ([]string, error) {
	// Bound each rule's test run so a non-terminating or pathologically slow rule
	// is canceled instead of hanging CI. rego eval runs on this context, so the
	// deadline propagates into the engine without any engine-level timeout knob.
	ctx, cancel := context.WithTimeout(ctx, defaultRuleTestTimeoutSecs*time.Second)
	defer cancel()
	// The compiled-query cache keeps every rule it has seen.
	defer engine.ResetCompiledQueryCachesForTest()

	query := source.ConvertRule(rule)
	platform, _ := query.Metadata["platform"].(string)
	opts := ruletest.Options{
		Query:     query,
		Libraries: libSource,
		Validator: scan.ScopedContract(),
	}
	if _, ok := platformsRequiringResourceKeys[strings.ToLower(platform)]; ok {
		opts.ResourcePlatforms = map[string]struct{}{platform: {}}
	}
	files := make([]ruletest.File, len(rule.Tests.Files))
	for i, tf := range rule.Tests.Files {
		files[i] = ruletest.File{Name: tf.FileName, Content: tf.Content}
	}
	expected := make([]ruletest.Finding, len(rule.Tests.Expected))
	for i, ef := range rule.Tests.Expected {
		expected[i] = ruletest.Finding{ShortDescription: ef.ShortDescription, Severity: ef.Severity, Line: ef.Line, FileName: ef.FileName}
	}

	return ruletest.RunFixtures(ctx, &opts, files, expected)
}
