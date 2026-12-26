package main

import (
	"context"
	"fmt"
	"os"
	"path"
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
	"github.com/DataDog/datadog-iac-scanner/pkg/runner"
	"github.com/DataDog/datadog-iac-scanner/pkg/scan"
	tfengine "github.com/DataDog/datadog-iac-scanner/pkg/terraform/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	scanUtils "github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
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

// stageScoped writes the fixtures of a results rule under dir as the rules'
// harness does, each in a root of its own, so that each is evaluated as a
// Terraform root without the declarations of the others: dir/<polarity>/<group>
// holds the files of a fixture group (fixtureGroup) and every support file,
// those that are neither positive nor negative, so its module calls and file
// reads resolve. A top-level support configuration documents a known gap and
// is left out. Each root gets the lock file of facts.FixtureLock. It returns
// the positive and negative groups, each its files, in the order of files.
func stageScoped(ctx context.Context, dir string, files []datadog.TestFile) (positive, negative [][]string, err error) {
	var support []datadog.TestFile
	groups := map[string][]string{}
	var order []string
	for _, tf := range files {
		rel := filepath.ToSlash(tf.FileName)
		base := path.Base(rel)
		polarity := ""
		switch {
		case base == "positive_expected_result.json":
			continue
		case strings.HasPrefix(base, "positive"):
			polarity = "positive"
		case strings.HasPrefix(base, "negative"):
			polarity = "negative"
		case !strings.Contains(rel, "/") && (strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".json")):
			continue
		default:
			support = append(support, tf)
			continue
		}
		group := filepath.Join(dir, polarity, fixtureGroup(rel, files))
		if _, ok := groups[group]; !ok {
			order = append(order, group)
		}
		dest := filepath.Join(group, filepath.FromSlash(rel))
		if err := writeFixture(dest, tf.Content); err != nil {
			return nil, nil, err
		}
		groups[group] = append(groups[group], dest)
	}
	for _, group := range order {
		for _, tf := range support {
			if err := writeFixture(filepath.Join(group, filepath.FromSlash(tf.FileName)), tf.Content); err != nil {
				return nil, nil, err
			}
		}
		if err := lockRoots(ctx, groups[group]); err != nil {
			return nil, nil, err
		}
		if strings.HasPrefix(group, filepath.Join(dir, "positive")+string(filepath.Separator)) {
			positive = append(positive, groups[group])
		} else {
			negative = append(negative, groups[group])
		}
	}
	return positive, negative, nil
}

// lockRoots writes, in each directory of files that holds a configuration,
// the lock file of facts.FixtureLock.
func lockRoots(ctx context.Context, files []string) error {
	roots := map[string]bool{}
	for _, f := range files {
		if isTerraformConfig(f) {
			roots[filepath.Dir(f)] = true
		}
	}
	for root := range roots {
		if lock := facts.FixtureLock(ctx, vfs.DiskFS{}, root); lock != nil {
			if err := os.WriteFile(filepath.Join(root, ".terraform.lock.hcl"), lock, fixtureFilePerm); err != nil {
				return err
			}
		}
	}
	return nil
}

// fixtureGroup is the group of the fixture file rel, as the rules' harness
// groups them: the directory of a file in a subdirectory, the stem before
// _providers or _resources of a split fixture, else the file itself. A plan
// is in the group of the configuration it is the twin of: X.tf for X.json,
// X_main.tf for X_plan.json.
func fixtureGroup(rel string, files []datadog.TestFile) string {
	if !strings.Contains(rel, "/") && strings.HasSuffix(rel, ".json") && !strings.HasSuffix(rel, ".tf.json") {
		stem := strings.TrimSuffix(rel, ".json")
		twins := []string{stem + ".tf"}
		if s, ok := strings.CutSuffix(stem, "_plan"); ok {
			twins = append(twins, s+"_main.tf")
		}
		for _, f := range files {
			if slices.Contains(twins, filepath.ToSlash(f.FileName)) {
				rel = filepath.ToSlash(f.FileName)
				break
			}
		}
	}
	if top, _, ok := strings.Cut(rel, "/"); ok {
		return "sub_" + top
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(rel, ".json"), ".tf")
	for _, sep := range []string{"_providers", "_resources"} {
		if i := strings.Index(stem, sep); i > 0 {
			return stem[:i]
		}
	}
	return rel
}

// isTerraformConfig reports whether name is a Terraform configuration file,
// not a plan.
func isTerraformConfig(name string) bool {
	return strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tf.json")
}

// writeFixture writes a fixture file and its directory.
func writeFixture(dest string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(dest), fixtureDirPerm); err != nil {
		return err
	}
	return os.WriteFile(dest, content, fixtureFilePerm)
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
	var positive, negative [][]string
	if scan.IsScopedRuleSource(query.Content) {
		if positive, negative, err = stageScoped(ctx, tmpDir, rule.Tests.Files); err != nil {
			return nil, err
		}
	} else {
		// A rule of the legacy contract reads each file alone: its fixtures
		// share one directory.
		var positiveFiles, negativeFiles []string
		for _, tf := range rule.Tests.Files {
			dest := filepath.Join(tmpDir, filepath.FromSlash(tf.FileName))
			if err := writeFixture(dest, tf.Content); err != nil {
				return nil, err
			}
			base := filepath.Base(tf.FileName)
			switch {
			case strings.HasPrefix(base, "positive"):
				positiveFiles = append(positiveFiles, dest)
			case strings.HasPrefix(base, "negative"):
				negativeFiles = append(negativeFiles, dest)
			}
		}
		positive, negative = [][]string{positiveFiles}, [][]string{negativeFiles}
	}
	if !slices.ContainsFunc(append(slices.Clone(positive), negative...), func(g []string) bool { return len(g) > 0 }) {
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

	positiveGot, positiveShape, err := runGroups(ctx, tmpDir, rule.ID, &query, positive, libSource)
	if err != nil {
		return nil, err
	}
	negativeGot, negativeShape, err := runGroups(ctx, tmpDir, rule.ID, &query, negative, libSource)
	if err != nil {
		return nil, err
	}

	mismatches = append(mismatches, positiveShape...)
	mismatches = append(mismatches, negativeShape...)
	mismatches = append(mismatches, compareFindings(expected, positiveGot)...)
	mismatches = append(mismatches, compareFindings([]ruleFinding{}, negativeGot)...)

	return mismatches, nil
}

// runGroups is runFiles over groups of fixture files, as the rules' harness
// runs them: the groups with a configuration file share one scan, and a group
// of plans only is scanned alone, so that it merges with no other fixture's
// root. A problem of the rule shows in each scan, and is reported once.
func runGroups(
	ctx context.Context,
	rootPath, ruleID string,
	query *model.QueryMetadata,
	groups [][]string,
	libSource source.QueriesSource,
) ([]ruleFinding, []string, error) {
	var shared []string
	var plans [][]string
	for _, g := range groups {
		if slices.ContainsFunc(g, isTerraformConfig) {
			shared = append(shared, g...)
		} else {
			plans = append(plans, g)
		}
	}
	var findings []ruleFinding
	var shape []string
	for _, files := range append([][]string{shared}, plans...) {
		if len(files) == 0 {
			continue
		}
		got, runShape, err := runFiles(ctx, rootPath, ruleID, query, files, libSource)
		if err != nil {
			return nil, nil, err
		}
		findings = append(findings, got...)
		for _, e := range runShape {
			if !slices.Contains(shape, e) {
				shape = append(shape, e)
			}
		}
	}
	return findings, shape, nil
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
		// The same validation and libraries as a scan: the rule loader runs the
		// Regal rules and the schema paths, then compiles with ScopedModules.
		ScopedValidator: scan.ScopedContract(),
	})
	if err != nil {
		return nil, nil, err
	}

	inspector.SetPlatformHook(tfengine.NewOrchestrator())

	allFiles.SortByDocumentKey()
	vulns, err := inspector.Inspect(ctx, "test", allFiles, []string{platformStr})
	if err != nil {
		return nil, nil, err
	}
	if scan.IsScopedRuleSource(query.Content) {
		// A results rule that fails validation, compilation or evaluation is
		// left out of the scan, so its tests fail on the error, not on findings.
		for name, failure := range inspector.GetFailedQueries() {
			shapeErrs = append(shapeErrs, fmt.Sprintf("%s: %v", name, failure))
		}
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

// GetQueryLibrary returns the library of librarySource.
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
