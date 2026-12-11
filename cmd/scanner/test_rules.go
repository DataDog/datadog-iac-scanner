package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/runner"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	tfengine "github.com/DataDog/datadog-iac-scanner/pkg/terraform/engine"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/open-policy-agent/opa/v1/ast"
	cli "github.com/urfave/cli/v3"
)

const (
	defaultRuleTestTimeoutSecs      = 60
	defaultRuleTestMaxResolverDepth = 15
	fixtureDirPerm                  = 0700
	fixtureFilePerm                 = 0600
)

// resultShape is the per-rule Rego result contract checked during tests.
var resultShape = struct {
	Required     []string
	ResourceKeys []string
}{
	Required: []string{
		"documentId",
		"searchKey",
	},
	ResourceKeys: []string{"resourceType", "resourceName"},
}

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

// ruleFinding is one result emitted by a rule's DatadogPolicy evaluation.
type ruleFinding struct {
	QueryName string
	Severity  string
	Line      int
	FileName  string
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

// runRule materializes a rule's fixtures into a temp directory and runs them.
func runRule(ctx context.Context, rule *datadog.Rule, libSource source.QueriesSource) ([]string, error) {
	// Bound each rule's test run so a non-terminating or pathologically slow rule
	// is canceled instead of hanging CI. rego eval runs on this context, so the
	// deadline propagates into the engine without any engine-level timeout knob.
	ctx, cancel := context.WithTimeout(ctx, defaultRuleTestTimeoutSecs*time.Second)
	defer cancel()

	tmpDir, err := os.MkdirTemp("", "iac-rule-test-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir) // nolint:errcheck

	query := source.ConvertRule(rule)
	includeSupportTF := isScopedTerraformRule(&query)

	posDir, negDir, positiveFiles, negativeFiles, err := stageRuleFixtures(tmpDir, rule.Tests.Files, includeSupportTF)
	if err != nil {
		return nil, err
	}

	if len(positiveFiles) == 0 && len(negativeFiles) == 0 {
		return nil, nil
	}

	expected := make([]ruleFinding, len(rule.Tests.Expected))
	for i, ef := range rule.Tests.Expected {
		expected[i] = ruleFinding{
			QueryName: ef.ShortDescription,
			Severity:  ef.Severity,
			Line:      ef.Line,
			FileName:  ef.FileName,
		}
	}

	var mismatches []string

	positiveGot, positiveShape, err := runFiles(ctx, posDir, rule.ID, &query, positiveFiles, libSource)
	if err != nil {
		return nil, err
	}
	negativeGot, negativeShape, err := runFiles(ctx, negDir, rule.ID, &query, negativeFiles, libSource)
	if err != nil {
		return nil, err
	}

	mismatches = append(mismatches, positiveShape...)
	mismatches = append(mismatches, negativeShape...)
	mismatches = append(mismatches, compareFindings(expected, positiveGot)...)
	mismatches = append(mismatches, compareFindings([]ruleFinding{}, negativeGot)...)

	return mismatches, nil
}

func isScopedTerraformRule(q *model.QueryMetadata) bool {
	if q == nil || !strings.EqualFold(q.Platform, platforms.Terraform) {
		return false
	}
	mod, err := ast.ParseModuleWithOpts(q.Query, q.Content, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		return false
	}
	return engine.RuleInputFormat(mod) == engine.InputFormatResources
}

// stageRuleFixtures writes positive and negative fixtures into isolated temp
// directories so directory-scoped evaluators never read opposite-polarity
// sibling files from disk, copying shared support files into both directories.
// For scoped Terraform rules (isolateScopedRoots == true), each top-level
// positive*/negative* fixture is placed in its own root subdirectory so
// independent fixtures never collide on duplicate addresses or cross-satisfy
// reference checks.
func stageRuleFixtures(
	tmpDir string,
	files []datadog.TestFile,
	isolateScopedRoots bool,
) (posDir, negDir string, positiveFiles, negativeFiles []string, err error) {
	posDir = filepath.Join(tmpDir, "positive")
	negDir = filepath.Join(tmpDir, "negative")
	if mkErr := os.MkdirAll(posDir, fixtureDirPerm); mkErr != nil {
		return "", "", nil, nil, mkErr
	}
	if mkErr := os.MkdirAll(negDir, fixtureDirPerm); mkErr != nil {
		return "", "", nil, nil, mkErr
	}
	if isolateScopedRoots {
		positiveFiles, err = stageScopedFixturePolarity(posDir, files, "positive")
		if err != nil {
			return "", "", nil, nil, err
		}
		negativeFiles, err = stageScopedFixturePolarity(negDir, files, "negative")
		if err != nil {
			return "", "", nil, nil, err
		}
		return posDir, negDir, positiveFiles, negativeFiles, nil
	}
	for _, tf := range files {
		base := filepath.Base(tf.FileName)
		switch {
		case strings.HasPrefix(base, "positive"):
			dest, wErr := writeFixtureFile(posDir, tf.FileName, tf.Content)
			if wErr != nil {
				return "", "", nil, nil, wErr
			}
			positiveFiles = append(positiveFiles, dest)
		case strings.HasPrefix(base, "negative"):
			dest, wErr := writeFixtureFile(negDir, tf.FileName, tf.Content)
			if wErr != nil {
				return "", "", nil, nil, wErr
			}
			negativeFiles = append(negativeFiles, dest)
		default:
			if _, wErr := writeFixtureFile(posDir, tf.FileName, tf.Content); wErr != nil {
				return "", "", nil, nil, wErr
			}
			if _, wErr := writeFixtureFile(negDir, tf.FileName, tf.Content); wErr != nil {
				return "", "", nil, nil, wErr
			}
		}
	}
	return posDir, negDir, positiveFiles, negativeFiles, nil
}

func stageScopedFixturePolarity(polarityDir string, files []datadog.TestFile, prefix string) ([]string, error) {
	var support []datadog.TestFile
	groups := make(map[string][]datadog.TestFile)
	var groupOrder []string

	for _, tf := range files {
		rel := filepath.ToSlash(tf.FileName)
		base := filepath.Base(rel)
		if strings.HasPrefix(base, "positive") || strings.HasPrefix(base, "negative") {
			if !strings.HasPrefix(base, prefix) || base == "positive_expected_result.json" {
				continue
			}
			gkey := scopedFixtureGroupKey(rel, base)
			if _, seen := groups[gkey]; !seen {
				groupOrder = append(groupOrder, gkey)
			}
			groups[gkey] = append(groups[gkey], tf)
			continue
		}
		support = append(support, tf)
	}

	var staged []string
	for _, gkey := range groupOrder {
		subDir := filepath.Join(polarityDir, gkey)
		groupFiles, err := writeScopedFixtureGroup(subDir, groups[gkey], support)
		if err != nil {
			return nil, err
		}
		staged = append(staged, groupFiles...)
	}
	return staged, nil
}

func scopedFixtureGroupKey(rel, base string) string {
	if strings.Contains(rel, "/") {
		return "sub_" + strings.SplitN(rel, "/", 2)[0]
	}
	suffix := fixtureFormatSuffix(base)
	stem := strings.TrimSuffix(base, suffix)
	if strings.Contains(stem, "_providers") || strings.Contains(stem, "_resources") {
		return "companions_" + strings.SplitN(stem, "_", 2)[0] + suffix
	}
	return base
}

func fixtureFormatSuffix(base string) string {
	lower := strings.ToLower(base)
	for _, s := range []string{".tf.json", ".tofu.json", ".tf", ".tofu"} {
		if strings.HasSuffix(lower, s) {
			return base[len(base)-len(s):]
		}
	}
	return filepath.Ext(base)
}

func writeScopedFixtureGroup(subDir string, group, support []datadog.TestFile) ([]string, error) {
	var staged []string
	var seeds []datadog.TestFile
	for _, tf := range group {
		dest, err := writeFixtureFile(subDir, tf.FileName, tf.Content)
		if err != nil {
			return nil, err
		}
		staged = append(staged, dest)
		seeds = append(seeds, tf)
	}
	for _, sup := range support {
		if !strings.Contains(filepath.ToSlash(sup.FileName), "/") {
			seeds = append(seeds, sup)
		}
	}
	// A nested fixture's directory is a directory of the configuration Terraform reads together:
	// its sibling files are part of the fixture, not uncalled support modules.
	groupDirs := make(map[string]bool)
	for _, tf := range group {
		if rel := filepath.ToSlash(tf.FileName); strings.Contains(rel, "/") {
			groupDirs[filepath.ToSlash(filepath.Dir(rel))] = true
		}
	}
	for _, sup := range support {
		if supDir := filepath.ToSlash(filepath.Dir(filepath.ToSlash(sup.FileName))); groupDirs[supDir] {
			seeds = append(seeds, sup)
		}
	}
	calledModuleDirs := resolveCalledModuleDirs(seeds, support)
	for _, sup := range support {
		supRel := filepath.ToSlash(sup.FileName)
		dest, err := writeFixtureFile(subDir, sup.FileName, sup.Content)
		if err != nil {
			return nil, err
		}
		if !isTerraformSupportConfig(sup.FileName) {
			continue
		}
		supDir := filepath.ToSlash(filepath.Dir(supRel))
		if !strings.Contains(supRel, "/") || calledModuleDirs[supDir] || groupDirs[supDir] {
			staged = append(staged, dest)
		}
	}
	return staged, nil
}

// resolveCalledModuleDirs parses static local module `source` paths starting
// from root seeds (group fixtures + top-level support files) and walks
// transitive local module calls (`./child -> ../shared`). All support files are
// written to disk so `file()`/`templatefile()` calls always resolve, while only
// genuinely called module directories are added to parsed file metadata so
// uncalled support modules are never evaluated as stray roots.
func resolveCalledModuleDirs(seeds, support []datadog.TestFile) map[string]bool {
	filesByDir := make(map[string][]datadog.TestFile)
	for _, sup := range support {
		supRel := filepath.ToSlash(sup.FileName)
		if !strings.Contains(supRel, "/") || !isTerraformSupportConfig(sup.FileName) {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(supRel))
		filesByDir[dir] = append(filesByDir[dir], sup)
	}
	called := make(map[string]bool)
	queue := make([]datadog.TestFile, 0, len(seeds))
	queue = append(queue, seeds...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curDir := filepath.ToSlash(filepath.Dir(filepath.ToSlash(cur.FileName)))
		for _, src := range extractStaticLocalModuleSources(cur.FileName, cur.Content) {
			targetDir := filepath.ToSlash(filepath.Clean(filepath.Join(curDir, src)))
			if targetDir == "." || strings.HasPrefix(targetDir, "..") || called[targetDir] {
				continue
			}
			called[targetDir] = true
			queue = append(queue, filesByDir[targetDir]...)
		}
	}
	return called
}

func extractStaticLocalModuleSources(name string, content []byte) []string {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".tf.json") || strings.HasSuffix(lower, ".tofu.json") {
		return extractJSONLocalModuleSources(content)
	}
	if !strings.HasSuffix(lower, ".tf") && !strings.HasSuffix(lower, ".tofu") {
		return nil
	}
	file, diags := hclsyntax.ParseConfig(content, name, hcl.InitialPos)
	if diags.HasErrors() || file == nil {
		return nil
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	var out []string
	for _, blk := range body.Blocks {
		if src, ok := staticHCLModuleSource(blk); ok {
			out = append(out, src)
		}
	}
	return out
}

func staticHCLModuleSource(blk *hclsyntax.Block) (string, bool) {
	if blk.Type != "module" || blk.Body == nil {
		return "", false
	}
	srcAttr := blk.Body.Attributes["source"]
	if srcAttr == nil {
		return "", false
	}
	val, vDiags := srcAttr.Expr.Value(nil)
	if vDiags.HasErrors() || !val.IsKnown() || val.IsNull() || val.Type().FriendlyName() != "string" {
		return "", false
	}
	s := val.AsString()
	return s, isLocalModuleSource(s)
}

func extractJSONLocalModuleSources(content []byte) []string {
	var raw map[string]any
	if err := json.Unmarshal(content, &raw); err != nil {
		return nil
	}
	modObj, ok := raw["module"].(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for _, entry := range modObj {
		out = appendJSONModuleEntrySources(out, entry)
	}
	return out
}

func appendJSONModuleEntrySources(out []string, entry any) []string {
	switch m := entry.(type) {
	case map[string]any:
		if s, ok := m["source"].(string); ok && isLocalModuleSource(s) {
			return append(out, s)
		}
	case []any:
		for _, elem := range m {
			out = appendJSONModuleEntrySources(out, elem)
		}
	}
	return out
}

func isLocalModuleSource(src string) bool {
	return strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../")
}

func isTerraformSupportConfig(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tofu") ||
		strings.HasSuffix(lower, ".tf.json") || strings.HasSuffix(lower, ".tofu.json")
}

func writeFixtureFile(root, rel string, content []byte) (string, error) {
	dest := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), fixtureDirPerm); err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, content, fixtureFilePerm); err != nil {
		return "", err
	}
	return dest, nil
}

// runFiles evaluates the rule against the given files and returns findings
// plus any result-shape errors.
func runFiles(
	ctx context.Context,
	rootPath, ruleID string,
	query *model.QueryMetadata,
	files []string,
	libSource source.QueriesSource,
) ([]ruleFinding, []string, error) {
	var allFiles model.FileMetadatas
	platformStr, _ := query.Metadata["platform"].(string)
	for _, f := range files {
		parsed, err := parseFixtureFile(ctx, rootPath, f, platformStr)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing %s: %w", f, err)
		}
		allFiles = append(allFiles, parsed...)
	}

	var shapeErrs []string
	builder := wrapShapeValidator(
		strings.ToLower(platformStr),
		ruleID,
		&shapeErrs,
	)

	inspector, err := engine.NewInspector(ctx, &engine.InspectorOptions{
		QueriesSource: &singleRuleSource{query: query, librarySource: libSource},
		VulnBuilder:   builder,
		Tracker:       &noopTracker{},
		QueryParams: &source.QueryInspectorParameters{
			FlagEvaluator: featureflags.NewLocalEvaluator(),
		},
		RuleConfigs:   map[string]config.IacRuleConfig{},
		RepoPath:      rootPath,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		FS:            vfs.DiskFS{},
	})
	if err != nil {
		return nil, nil, err
	}

	inspector.SetPlatformHook(tfengine.NewOrchestrator())
	// A scoped rule's malformed result is dropped by the engine: the fixture fails on it instead.
	var scopedMu sync.Mutex
	inspector.SetScopedResultValidator(func(unit *engine.ScopedUnit, item any) {
		msgs := validateScopedResultShape(unit, item)
		if len(msgs) == 0 {
			return
		}
		scopedMu.Lock()
		defer scopedMu.Unlock()
		for _, msg := range msgs {
			shapeErrs = append(shapeErrs, fmt.Sprintf("%s (rule %s)", msg, ruleID))
		}
	})

	allFiles.SortByDocumentKey()
	vulns, err := inspector.Inspect(ctx, "test", allFiles, []string{platformStr})
	if err != nil {
		return nil, nil, err
	}

	out := make([]ruleFinding, len(vulns))
	for i := range vulns {
		v := vulns[i]
		out[i] = ruleFinding{
			QueryName: v.QueryName,
			Severity:  string(v.Severity),
			Line:      v.Line,
			FileName:  filepath.Base(v.FileName),
		}
		// Instantiated module findings are reported at the call site, as in SARIF.
		if attr := v.ModuleAttribution; attr != nil && attr.CallSite.Filename != "" {
			out[i].Line = attr.CallSite.LineStart
			out[i].FileName = filepath.Base(attr.CallSite.Filename)
		}
	}
	return out, shapeErrs, nil
}

func wrapShapeValidator(
	platform string,
	ruleID string,
	errs *[]string,
) engine.VulnerabilityBuilder {
	return func(ctx context.Context, qCtx *engine.QueryContext, tracker engine.Tracker, v interface{},
		dl *detector.DetectLine, queryDuration time.Duration) (*model.Vulnerability, error) {
		if m, ok := v.(map[string]interface{}); ok {
			*errs = append(*errs, validateResultShape(m, platform, ruleID)...)
		}
		return engine.DefaultVulnerabilityBuilder(ctx, qCtx, tracker, v, dl, queryDuration)
	}
}

// validateScopedResultShape returns the shape errors of an item a scoped rule returned for unit:
// an item that is not an object, has no resource_id or one the unit lacks, or a path that is not
// an array. Each is a result the engine would drop.
func validateScopedResultShape(unit *engine.ScopedUnit, item any) []string {
	m, ok := item.(map[string]any)
	if !ok {
		return []string{fmt.Sprintf("Scoped result is %T, not an object", item)}
	}
	id, _ := m["resource_id"].(string)
	var errs []string
	switch {
	case id == "":
		errs = append(errs, "Scoped result has no resource_id")
	case unit != nil && unit.ByID[id] == nil:
		errs = append(errs, fmt.Sprintf("Scoped result resource_id %q is not a resource of the unit", id))
	}
	if raw, present := m["path"]; present {
		if _, isArray := raw.([]any); !isArray {
			errs = append(errs, fmt.Sprintf("Scoped result path is %T, not an array", raw))
		}
	}
	return errs
}

func validateResultShape(m map[string]interface{}, platform, ruleID string) []string {
	var errs []string
	for _, key := range resultShape.Required {
		if _, ok := m[key]; !ok {
			errs = append(errs, fmt.Sprintf("Result missing required field %q", key))
		}
	}
	if _, ok := platformsRequiringResourceKeys[platform]; ok {
		for _, key := range resultShape.ResourceKeys {
			if _, ok := m[key]; !ok {
				errs = append(errs, fmt.Sprintf("Result missing required field %q for platform %q in rule %s", key, platform, ruleID))
			}
		}
	}
	_, hasRemediation := m["remediation"]
	_, hasRemediationType := m["remediationType"]
	if hasRemediation != hasRemediationType {
		errs = append(errs, "Result has remediation/remediationType only on one side; both must be set together")
	}
	return errs
}

// compareFindings returns mismatch messages between expected and actual findings.
// An empty FileName in an expected finding acts as a wildcard.
func compareFindings(expected, got []ruleFinding) []string {
	remaining := slices.Clone(got)

	sorted := slices.Clone(expected)
	slices.SortStableFunc(sorted, func(a, b ruleFinding) int {
		if (a.FileName == "") == (b.FileName == "") {
			return 0
		}
		if a.FileName != "" {
			return -1
		}
		return 1
	})

	var mismatches []string
	for _, exp := range sorted {
		idx := slices.IndexFunc(remaining, func(g ruleFinding) bool {
			return findingsMatch(exp, g)
		})
		if idx == -1 {
			mismatches = append(mismatches, fmt.Sprintf("Missing expected: %#v", exp))
		} else {
			remaining = slices.Delete(remaining, idx, idx+1)
		}
	}
	for _, g := range remaining {
		mismatches = append(mismatches, fmt.Sprintf("Unexpected finding: %#v", g))
	}
	return mismatches
}

func findingsMatch(exp, got ruleFinding) bool {
	return exp.QueryName == got.QueryName &&
		exp.Severity == got.Severity &&
		exp.Line == got.Line &&
		(exp.FileName == "" || exp.FileName == got.FileName)
}

func parseFixtureFile(ctx context.Context, tmpRoot, filePath, platform string) (model.FileMetadatas, error) {
	cleanRoot := filepath.Clean(tmpRoot)
	cleanPath := filepath.Clean(filePath)
	rel, err := filepath.Rel(cleanRoot, cleanPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("test file path %q escapes fixture root", filePath)
	}

	content, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, err
	}

	ps, err := getFixtureParsers(ctx)
	if err != nil {
		return nil, err
	}

	var files model.FileMetadatas
	for _, p := range ps {
		if !p.Parsers.SupportedTypes()[normalizePlatform(platform)] {
			continue
		}
		docs, _ := p.Parse(ctx, cleanPath, content, false, defaultRuleTestMaxResolverDepth)
		// Computed once per file and shared across every document's
		// FileMetadata below; docs.Content is identical for every document.
		linesOriginalData := scanUtils.SplitLines(docs.Content)
		for i, doc := range docs.Docs {
			key := model.DocumentKey{
				Path:          model.DocumentPath(rel, "", nil),
				Kind:          docs.Kind,
				Platform:      p.DocumentPlatform(),
				DocumentIndex: i,
			}
			files = append(files, &model.FileMetadata{
				DocumentKey:       key,
				ID:                key.ID(),
				ScanID:            "test",
				Document:          runner.PrepareScanDocument(ctx, doc, docs.Kind),
				LineInfoDocument:  doc,
				OriginalData:      docs.Content,
				Kind:              docs.Kind,
				FilePath:          cleanPath,
				ResolvedFiles:     docs.ResolvedFiles,
				LinesOriginalData: linesOriginalData,
			})
		}
	}
	return files, nil
}

func normalizePlatform(platform string) string {
	if strings.EqualFold(platform, "k8s") {
		return "kubernetes"
	}
	return strings.ToLower(platform)
}

var (
	fixtureParsersOnce sync.Once
	fixtureParsers     []*parser.Parser
	fixtureParsersErr  error
)

func getFixtureParsers(ctx context.Context) ([]*parser.Parser, error) {
	fixtureParsersOnce.Do(func() {
		fixtureParsers, fixtureParsersErr = scan.BuildDefaultParsers(ctx, &scan.ParserOptions{
			IncludeJSON: true,
			Types:       []string{""},
		})
	})
	return fixtureParsers, fixtureParsersErr
}

type singleRuleSource struct {
	query         *model.QueryMetadata
	librarySource source.QueriesSource
}

func (s *singleRuleSource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return []model.QueryMetadata{*s.query}, nil
}

func (s *singleRuleSource) GetQueryLibrary(ctx context.Context, platform string) (source.RegoLibraries, error) {
	return s.librarySource.GetQueryLibrary(ctx, platform)
}

type noopTracker struct{}

func (t *noopTracker) TrackQueryLoad(int)      {}
func (t *noopTracker) TrackQueryExecuting(int) {}
func (t *noopTracker) TrackQueryExecution(int) {}
func (t *noopTracker) FailedDetectLine()       {}
func (t *noopTracker) FailedLineInfoDocument() {}
func (t *noopTracker) GetOutputLines() int     { return 0 }
