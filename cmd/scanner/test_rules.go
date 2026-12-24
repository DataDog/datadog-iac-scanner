package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

	var selected []*datadog.Rule
	for _, rule := range ruleset.Rules {
		if shouldRunRule(rule, platformFilter, ruleFilter) {
			selected = append(selected, rule)
		}
	}

	results, allPass, err := runSelectedRules(ctx, selected, libSource)
	if err != nil {
		return err
	}

	return finishTests(results, allPass)
}

func runSelectedRules(
	ctx context.Context,
	selected []*datadog.Rule,
	libSource source.QueriesSource,
) ([]ruleOutcome, bool, error) {
	if len(selected) == 0 {
		return nil, true, nil
	}

	queries := make([]model.QueryMetadata, len(selected))
	for i, rule := range selected {
		queries[i] = source.ConvertRule(rule)
	}
	precompiled, err := engine.PrecompileQueries(ctx, queries, libSource)
	if err != nil {
		return nil, false, fmt.Errorf("precompiling rule queries: %w", err)
	}

	results := make([]ruleOutcome, len(selected))
	workers := min(runtime.GOMAXPROCS(0), len(selected))

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		nextIdx  atomic.Int64
		firstErr error
		errOnce  sync.Once
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for range workers {
		parsers, pErr := scan.BuildDefaultParsers(runCtx, &scan.ParserOptions{
			IncludeJSON: true,
			Types:       []string{""},
		})
		if pErr != nil {
			return nil, false, fmt.Errorf("building fixture parsers: %w", pErr)
		}
		wg.Go(func() {
			for {
				if runCtx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(selected) {
					return
				}
				rule := selected[idx]
				mismatches, rErr := runRule(runCtx, rule, &queries[idx], libSource, precompiled, parsers)
				if rErr != nil {
					recordErr(fmt.Errorf("testing rule %s: %w", rule.ID, rErr))
					return
				}
				results[idx] = ruleOutcome{id: rule.ID, mismatches: mismatches}
			}
		})
	}
	wg.Wait()

	if firstErr != nil {
		return nil, false, firstErr
	}

	allPass := true
	for i := range results {
		if len(results[i].mismatches) > 0 {
			allPass = false
			break
		}
	}
	return results, allPass, nil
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
func runRule(
	ctx context.Context,
	rule *datadog.Rule,
	query *model.QueryMetadata,
	libSource source.QueriesSource,
	precompiled *engine.PrecompiledQueries,
	parsers []*parser.Parser,
) ([]string, error) {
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

	var positiveFiles, negativeFiles []string
	for _, tf := range rule.Tests.Files {
		dest := filepath.Join(tmpDir, filepath.FromSlash(tf.FileName))
		if err := os.MkdirAll(filepath.Dir(dest), fixtureDirPerm); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dest, tf.Content, fixtureFilePerm); err != nil {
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

	var positiveGot []ruleFinding
	if len(positiveFiles) > 0 {
		var positiveShape []string
		positiveGot, positiveShape, err = runFiles(ctx, tmpDir, rule.ID, query, positiveFiles, libSource, precompiled, parsers)
		if err != nil {
			return nil, err
		}
		mismatches = append(mismatches, positiveShape...)
	}

	var negativeGot []ruleFinding
	if len(negativeFiles) > 0 {
		var negativeShape []string
		negativeGot, negativeShape, err = runFiles(ctx, tmpDir, rule.ID, query, negativeFiles, libSource, precompiled, parsers)
		if err != nil {
			return nil, err
		}
		mismatches = append(mismatches, negativeShape...)
	}

	mismatches = append(mismatches, compareFindings(expected, positiveGot)...)
	mismatches = append(mismatches, compareFindings([]ruleFinding{}, negativeGot)...)

	return mismatches, nil
}

// runFiles evaluates the rule against the given files and returns findings
// plus any result-shape errors.
func runFiles(
	ctx context.Context,
	rootPath, ruleID string,
	query *model.QueryMetadata,
	files []string,
	libSource source.QueriesSource,
	precompiled *engine.PrecompiledQueries,
	parsers []*parser.Parser,
) ([]ruleFinding, []string, error) {
	var allFiles model.FileMetadatas
	platformStr, _ := query.Metadata["platform"].(string)
	for _, f := range files {
		parsed, err := parseFixtureFile(ctx, rootPath, f, platformStr, parsers)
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
		NumWorkers:    1,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		FS:            vfs.DiskFS{},
		Precompiled:   precompiled,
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
	var mu sync.Mutex
	return func(ctx context.Context, qCtx *engine.QueryContext, tracker engine.Tracker, v interface{},
		dl *detector.DetectLine, queryDuration time.Duration) (*model.Vulnerability, error) {
		if m, ok := v.(map[string]interface{}); ok {
			if shapeErrs := validateResultShape(m, platform, ruleID); len(shapeErrs) > 0 {
				mu.Lock()
				*errs = append(*errs, shapeErrs...)
				mu.Unlock()
			}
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

func parseFixtureFile(ctx context.Context, tmpRoot, filePath, platform string, ps []*parser.Parser) (model.FileMetadatas, error) {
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
