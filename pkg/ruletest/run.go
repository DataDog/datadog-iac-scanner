package ruletest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/open-policy-agent/opa/v1/cover"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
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
)

const maxResolverDepth = 15

// Finding is a finding of a rule as its expected results write it. Its fields
// are those of the rules repository's TestFinding, in its order, so either
// converts to the other.
type Finding struct {
	ShortDescription string
	FileName         string
	Line             int
	Severity         string
}

// Options are what a run of a rule's fixtures needs besides the files.
type Options struct {
	Query model.QueryMetadata
	// Dir is the fixture root: the scan's repository path, and the directory
	// the reversed run compares finding paths under.
	Dir string
	// Libraries gives the Rego libraries (GetQueryLibrary).
	Libraries source.QueriesSource
	// Validator checks each results rule and the terraform_policy library.
	Validator engine.ScopedValidator
	// ResourcePlatforms are the platforms whose results must name a resource
	// (ValidateResultShape).
	ResourcePlatforms map[string]struct{}
	// RuleConfigs are the rule arguments.
	RuleConfigs map[string]config.IacRuleConfig
	// Coverage collects the Rego coverage report.
	Coverage bool
}

// Result is the outcome of one evaluation.
type Result struct {
	Findings []Finding
	Vulns    []model.Vulnerability
	// Paths holds each finding's path relative to Dir, where Findings keeps
	// only the file name, as the expected results do.
	Paths     []string
	ShapeErrs []string
	Coverage  cover.Report
	// QueryErr is set when the engine failed to validate, load or evaluate
	// the rule; the engine reports these without failing Inspect.
	QueryErr error
}

// RunFixtures runs the fixtures of a rule as its tests do and returns the
// mismatches: the problems of each scan (runBothOrders), each expected
// finding the positive fixtures miss and each they add, and each finding of
// the negative fixtures. A rule with no positive or no negative fixture fails,
// and so does a positive fixture group of a results rule that gives no
// finding: the expected findings are compared only for all the positive
// fixtures together, so a positive that tests nothing would otherwise pass.
// The fixtures of a results rule (scan.IsScopedRuleSource) are staged by
// StageTerraform, scanned by ScanSets, and expect what the scan reports, one
// finding per identity (Evaluate); those of another rule are read each
// alone and expect each result. RunFixtures sets Dir on a copy of options.
func RunFixtures(ctx context.Context, options *Options, files []File, expected []Finding) ([]string, error) {
	opts := *options
	scoped := scan.IsScopedRuleSource(opts.Query.Content)
	var mismatches []string
	var dirs [2]string
	var sets [2][][]string
	var positiveKeys []string
	defer func() {
		for _, dir := range dirs {
			_ = os.RemoveAll(dir)
		}
	}()
	for i, polarity := range []string{"positive", "negative"} {
		dir, s, keys, err := stageFixtures(ctx, files, polarity, scoped)
		if err != nil {
			return nil, err
		}
		dirs[i], sets[i] = dir, s
		if i == 0 {
			positiveKeys = keys
		}
		if len(s) == 0 {
			mismatches = append(mismatches, fmt.Sprintf("No %s* sample files found", polarity))
		}
	}
	if len(mismatches) > 0 {
		return mismatches, nil
	}
	var got [2][]Finding
	var positivePaths []string
	for i := range sets {
		opts.Dir = dirs[i]
		for _, set := range sets[i] {
			res, shape, err := runBothOrders(ctx, &opts, set)
			if err != nil {
				return nil, err
			}
			got[i] = append(got[i], res.Findings...)
			if i == 0 {
				positivePaths = append(positivePaths, res.Paths...)
			}
			// A problem of the rule shows in each scan, and is reported once.
			for _, e := range shape {
				if !slices.Contains(mismatches, e) {
					mismatches = append(mismatches, e)
				}
			}
		}
	}
	mismatches = append(mismatches, silentGroups(positiveKeys, positivePaths)...)
	same := func(f Finding) Finding { return f }
	mismatches = append(mismatches, CompareFindings(expected, got[0], same)...)
	return append(mismatches, CompareFindings(nil, got[1], same)...), nil
}

// silentGroups returns a mismatch for each group key that no finding path, a
// path relative to the staging directory, falls in: a group is staged in a
// directory named after its key.
func silentGroups(keys, paths []string) []string {
	fired := map[string]bool{}
	for _, p := range paths {
		key, _, _ := strings.Cut(filepath.ToSlash(p), "/")
		fired[key] = true
	}
	var mismatches []string
	for _, key := range keys {
		if !fired[key] {
			mismatches = append(mismatches, fmt.Sprintf("Positive fixture %s gives no finding", key))
		}
	}
	return mismatches
}

// stageFixtures writes the files of a rule into a new temporary directory,
// which the caller removes, and returns the sets of fixtures of polarity to
// scan. A results rule's are staged by StageTerraform; another rule reads
// each file alone, so its fixtures are written where they are, all in one set.
// keys are the keys of a results rule's groups.
func stageFixtures(
	ctx context.Context, files []File, polarity string, scoped bool,
) (dir string, sets [][]string, keys []string, err error) {
	if scoped {
		dir, groups, err := StageTerraform(ctx, files, polarity)
		for i := range groups {
			keys = append(keys, groups[i].Key)
		}
		return dir, ScanSets(groups), keys, err
	}
	if err := checkNames(files); err != nil {
		return "", nil, nil, err
	}
	dir, err = os.MkdirTemp("", "iac-rule-test-*")
	if err != nil {
		return "", nil, nil, err
	}
	var set []string
	for _, tf := range files {
		dest := filepath.Join(dir, filepath.FromSlash(tf.Name))
		if err := writeFile(dest, tf.Content); err != nil {
			_ = os.RemoveAll(dir)
			return "", nil, nil, err
		}
		if strings.HasPrefix(filepath.Base(dest), polarity) {
			set = append(set, dest)
		}
	}
	if set == nil {
		return dir, nil, nil, nil
	}
	return dir, [][]string{set}, nil, nil
}

// runBothOrders evaluates the rule against files twice, the second time with
// the documents reversed, and reports a mismatch when the findings differ. A
// scan gives documents in no fixed order and with new ids each time, so a rule
// that picks a document by position or by id moves its finding between scans
// of the same commit.
func runBothOrders(ctx context.Context, opts *Options, files []string) (Result, []string, error) {
	first, err := Evaluate(ctx, opts, files, false)
	if err != nil {
		return Result{}, nil, err
	}
	reversed, err := Evaluate(ctx, opts, files, true)
	if err != nil {
		return Result{}, nil, err
	}
	shape := first.ShapeErrs
	// Errors the first run already reported would only repeat; a rule that
	// fails only in the reversed order would otherwise pass with no findings.
	var newShape []string
	for _, e := range reversed.ShapeErrs {
		if !slices.Contains(shape, e) {
			newShape = append(newShape, e)
		}
	}
	shape = append(shape, Prefix("documents reversed", newShape)...)
	// Compared by path, not by file name: copies in dev/ and prod/ share a name.
	shape = append(shape, Prefix("documents reversed, compared with the first run",
		CompareFindings(first.byPath(), reversed.byPath(), func(f Finding) Finding { return f }))...)
	return first, shape, nil
}

// Evaluate parses files and evaluates the rule on them (Inspect), with the
// engine's errors added to ShapeErrs. Document ids follow the document order,
// so with reverse set both the order and the order of the ids are the
// opposite of a run without it.
func Evaluate(ctx context.Context, opts *Options, files []string, reverse bool) (Result, error) {
	docs, err := ParseFiles(ctx, files, opts.Query.Platform)
	if err != nil {
		return Result{}, err
	}
	if reverse {
		slices.Reverse(docs)
	}
	for i, f := range docs {
		f.ID = fmt.Sprintf("%08x-0000-4000-8000-000000000000", i)
	}
	res, err := Inspect(ctx, opts, docs)
	if err != nil {
		return Result{}, err
	}
	// Surface engine evaluation errors as mismatches instead of letting the
	// test compare empty findings against the expectations.
	if res.QueryErr != nil {
		res.ShapeErrs = append(res.ShapeErrs, res.QueryErr.Error())
	}
	return res, nil
}

// Inspect evaluates the rule against already-parsed documents through the
// engine path of a scan.
func Inspect(ctx context.Context, opts *Options, docs model.FileMetadatas) (Result, error) {
	platform, _ := opts.Query.Metadata["platform"].(string)
	var shapeErrs []string
	builder := func(ctx context.Context, qCtx *engine.QueryContext, tracker engine.Tracker, v interface{},
		dl *detector.DetectLine, queryDuration time.Duration) (*model.Vulnerability, error) {
		if m, ok := v.(map[string]interface{}); ok {
			shapeErrs = append(shapeErrs, ValidateResultShape(m, platform, opts.ResourcePlatforms)...)
		}
		return engine.DefaultVulnerabilityBuilder(ctx, qCtx, tracker, v, dl, queryDuration)
	}
	ruleConfigs := opts.RuleConfigs
	if ruleConfigs == nil {
		ruleConfigs = map[string]config.IacRuleConfig{}
	}
	inspector, err := engine.NewInspector(ctx, &engine.InspectorOptions{
		QueriesSource: &oneRule{query: opts.Query, libraries: opts.Libraries},
		VulnBuilder:   builder,
		Tracker:       noopTracker{},
		QueryParams:   &source.QueryInspectorParameters{FlagEvaluator: featureflags.NewLocalEvaluator()},
		RuleConfigs:   ruleConfigs,
		RepoPath:      opts.Dir,
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		FS:            vfs.DiskFS{},
		UseRulesCache: true,
		PlatformHook:  tfengine.NewOrchestrator(),
		// A results rule or the terraform_policy library that the validator
		// rejects is not loaded, and its problems are in the failed queries.
		// The engine checks each result item itself and records a malformed
		// one (engine.ErrInvalidResult) there too, so the fixture fails on it
		// instead of passing on a missing finding.
		ScopedValidator: opts.Validator,
	})
	if err != nil {
		return Result{}, err
	}
	if opts.Coverage {
		inspector.EnableCoverageReport()
	}
	vulns, err := inspector.Inspect(ctx, "test", docs, []string{platform})
	if err != nil {
		return Result{}, err
	}
	// The findings of a results rule are what the scan reports, one per
	// identity: its storage keeps the first, and merges an HCL finding with
	// the plan findings of its identity, so a plan merged with its root is
	// reported once, as the root reports it.
	if scan.IsScopedRuleSource(opts.Query.Content) {
		vulns = model.FirstFindingPerIdentity(vulns)
	}
	// A terraform_policy library the validator rejects fails every rule run
	// with it: the rules run without it, so their fixtures would pass on
	// missing findings.
	failed := inspector.GetFailedQueries()
	var queryErrs []error
	for _, name := range slices.Sorted(maps.Keys(failed)) {
		queryErrs = append(queryErrs, failed[name])
	}

	res := Result{
		Findings:  make([]Finding, len(vulns)),
		Vulns:     vulns,
		Paths:     make([]string, len(vulns)),
		ShapeErrs: shapeErrs,
		QueryErr:  errors.Join(queryErrs...),
	}
	for i := range vulns {
		v := &vulns[i]
		file := v.FileName
		// Instantiated module findings are reported (SARIF primary location)
		// at the caller, not at the resource in the module body.
		line := v.Line
		if attr := v.ModuleAttribution; attr != nil && attr.CallSite.Filename != "" {
			file, line = attr.CallSite.Filename, attr.CallSite.LineStart
		}
		res.Findings[i] = Finding{ShortDescription: v.QueryName, Severity: string(v.Severity), Line: line, FileName: filepath.Base(file)}
		res.Paths[i] = relativePath(opts.Dir, file)
	}
	if opts.Coverage {
		res.Coverage = inspector.GetCoverageReport()
	}
	return res, nil
}

// byPath returns the findings with FileName set to the path relative to the
// fixture directory instead of the file name.
func (r *Result) byPath() []Finding {
	out := slices.Clone(r.Findings)
	for i := range out {
		out[i].FileName = r.Paths[i]
	}
	return out
}

// relativePath returns path relative to dir, or path itself when it is not
// under dir.
func relativePath(dir, path string) string {
	rel, err := filepath.Rel(dir, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.ToSlash(rel)
}

// resultShape is the per-rule Rego result contract.
var resultShape = struct {
	Required     []string
	ResourceKeys []string
}{
	Required:     []string{"documentId", "searchKey"},
	ResourceKeys: []string{"resourceType", "resourceName"},
}

// ValidateResultShape returns one message per missing required key of the
// Rego result m, per missing resource key when platform is one of
// resourcePlatforms, and for any half of the remediation pair appearing
// without the other.
func ValidateResultShape(m map[string]interface{}, platform string, resourcePlatforms map[string]struct{}) []string {
	var errs []string
	for _, key := range resultShape.Required {
		if _, ok := m[key]; !ok {
			errs = append(errs, fmt.Sprintf("Result missing required field %q", key))
		}
	}
	if _, ok := resourcePlatforms[platform]; ok {
		for _, key := range resultShape.ResourceKeys {
			if _, ok := m[key]; !ok {
				errs = append(errs, fmt.Sprintf("Result missing required field %q for platform %q", key, platform))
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

// CompareFindings returns one mismatch per expected finding with no match in
// got, and one per finding of got left over, each showing the finding (%#v).
// key gives what is compared. An empty FileName in an expected finding
// matches any file; expectations with a FileName are matched first, so a
// wildcard cannot take their finding.
func CompareFindings[F any](expected, got []F, key func(F) Finding) []string {
	remaining := slices.Clone(got)
	sorted := slices.Clone(expected)
	slices.SortStableFunc(sorted, func(a, b F) int {
		ka, kb := key(a), key(b)
		if (ka.FileName == "") == (kb.FileName == "") {
			return 0
		}
		if ka.FileName != "" {
			return -1
		}
		return 1
	})
	var mismatches []string
	for _, exp := range sorted {
		e := key(exp)
		idx := slices.IndexFunc(remaining, func(g F) bool {
			k := key(g)
			return e.ShortDescription == k.ShortDescription && e.Severity == k.Severity && e.Line == k.Line &&
				(e.FileName == "" || e.FileName == k.FileName)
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

// Prefix returns the mismatches, each prefixed by prefix.
func Prefix(prefix string, mismatches []string) []string {
	if len(mismatches) == 0 {
		return nil
	}
	out := make([]string, 0, len(mismatches))
	for _, m := range mismatches {
		out = append(out, prefix+": "+m)
	}
	return out
}

// ParseFiles parses each file with the parsers of a scan, keeping the
// documents of platform, each with a new id.
func ParseFiles(ctx context.Context, files []string, platform string) (model.FileMetadatas, error) {
	ps, err := parsers(ctx)
	if err != nil {
		return nil, err
	}
	var out model.FileMetadatas
	for _, f := range files {
		content, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", f, err)
		}
		for _, p := range ps {
			if !p.Parsers.SupportedTypes()[normalizePlatform(platform)] {
				continue
			}
			docs, _ := p.Parse(ctx, f, content, false, maxResolverDepth)
			lines := scanUtils.SplitLines(docs.Content)
			for _, doc := range docs.Docs {
				out = append(out, &model.FileMetadata{
					ID:                uuid.NewString(),
					ScanID:            "test",
					Document:          runner.PrepareScanDocument(ctx, doc, docs.Kind),
					LineInfoDocument:  doc,
					OriginalData:      docs.Content,
					Kind:              docs.Kind,
					FilePath:          f,
					ResolvedFiles:     docs.ResolvedFiles,
					LinesOriginalData: lines,
				})
			}
		}
	}
	return out, nil
}

func normalizePlatform(platform string) string {
	if platform == "k8s" {
		return "kubernetes"
	}
	return strings.ToLower(platform)
}

var (
	parsersOnce sync.Once
	parsersList []*parser.Parser
	parsersErr  error
)

// parsers are the parsers of a scan for every platform, built once.
func parsers(ctx context.Context) ([]*parser.Parser, error) {
	parsersOnce.Do(func() {
		parsersList, parsersErr = scan.BuildDefaultParsers(ctx, &scan.ParserOptions{IncludeJSON: true, Types: []string{""}})
	})
	return parsersList, parsersErr
}

// oneRule is the query source of one rule, with the libraries of libraries.
type oneRule struct {
	query     model.QueryMetadata
	libraries source.QueriesSource
}

func (s *oneRule) GetQueries(context.Context, *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return []model.QueryMetadata{s.query}, nil
}

func (s *oneRule) GetQueryLibrary(ctx context.Context, platform string) (source.RegoLibraries, error) {
	return s.libraries.GetQueryLibrary(ctx, platform)
}

type noopTracker struct{}

func (noopTracker) TrackQueryLoad(int)      {}
func (noopTracker) TrackQueryExecuting(int) {}
func (noopTracker) TrackQueryExecution(int) {}
func (noopTracker) FailedDetectLine()       {}
func (noopTracker) FailedLineInfoDocument() {}
func (noopTracker) GetOutputLines() int     { return 0 }
