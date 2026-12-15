package test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

const (
	filePerm     = 0o600
	dirPerm      = 0o750
	positive     = "positive.tf"
	positiveYaml = "test/fixtures/test_critical_custom_queries/amazon_mq_broker_encryption_disabled/test/positive1.yaml"
)

// RepoRoot walks up from the current working directory until it finds a directory containing go.mod.
func RepoRoot() (string, error) {
	startDir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("error getting current directory: %w", err)
	}
	currentDir := startDir
	for {
		if _, statErr := os.Stat(filepath.Join(currentDir, "go.mod")); statErr == nil {
			return currentDir, nil
		}
		newDir := filepath.Dir(currentDir)
		if newDir == currentDir || newDir == "." {
			return "", fmt.Errorf("could not find repository root (go.mod) above `%s`", startDir)
		}
		currentDir = newDir
	}
}

// ChangeToRepoRoot changes the working directory to the repository root located via go.mod.
func ChangeToRepoRoot() error {
	root, err := RepoRoot()
	if err != nil {
		return err
	}
	if err = os.Chdir(root); err != nil {
		return fmt.Errorf("could not change working directory to `%s`: %w", root, err)
	}
	return nil
}

// ChangeCurrentDir gets current working directory and changes to its parent until it finds the desired directory
// or fails. For "datadog-iac-scanner", if no ancestor has that basename (e.g. in a renamed checkout or worktree),
// it falls back to locating the repository root via go.mod.
func ChangeCurrentDir(desiredDir string) error {
	startDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("error getting current directory: %w", err)
	}
	currentDir := startDir
	for filepath.Base(currentDir) != desiredDir {
		newDir := filepath.Dir(currentDir)
		if newDir == currentDir || newDir == "." {
			if desiredDir == "datadog-iac-scanner" {
				return ChangeToRepoRoot()
			}
			return fmt.Errorf("could not find a `%s` subdirectory in path `%s`", desiredDir, startDir)
		}
		currentDir = newDir
	}
	if err = os.Chdir(currentDir); err != nil {
		return fmt.Errorf("could not change working directory to `%s`: %w", currentDir, err)
	}
	return nil
}

// WriteTemplateChain writes templates t0.yml..t<depth>.yml in dir, each with a
// job with a condition and fanout references to the previous template, each
// file starting with header. A DAG of fanout^depth paths leads from the
// returned outermost template to t0.yml, which a copy of every reference
// would expand, but a resolution that shares the referenced content does not.
func WriteTemplateChain(dir string, fanout, depth int, header string) (string, error) {
	write := func(name, content string) error {
		return os.WriteFile(filepath.Join(dir, name), []byte(header+content), filePerm)
	}
	if err := write("t0.yml", "jobs:\n  - job: leaf\n    condition: succeeded()\n"); err != nil {
		return "", err
	}
	for k := 1; k <= depth; k++ {
		var b strings.Builder
		fmt.Fprintf(&b, "jobs:\n  - job: level%d\n    condition: succeeded()\n", k)
		for range fanout {
			fmt.Fprintf(&b, "  - template: t%d.yml\n", k-1)
		}
		if err := write(fmt.Sprintf("t%d.yml", k), b.String()); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, fmt.Sprintf("t%d.yml", depth)), nil
}

// GetCurrentDirName returns current working directory
func GetCurrentDirName(path string) string {
	dirs := strings.Split(path, string(os.PathSeparator))
	if dirs[len(dirs)-1] == "" && len(dirs) > 1 {
		return dirs[len(dirs)-2]
	}
	return dirs[len(dirs)-1]
}

// StringifyStruct stringify struct for pretty print
func StringifyStruct(v interface{}) (string, error) {
	jsonValue, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(jsonValue), nil
}

// MapToStringSlice extract slice of keys from a map[string]string
func MapToStringSlice(stringKeyMap map[string]string) []string {
	keys := make([]string, len(stringKeyMap))

	i := 0
	for k := range stringKeyMap {
		keys[i] = k
		i++
	}
	return keys
}

var queryHigh = model.QueryResult{ //nolint
	QueryName:     "ALB protocol is HTTP",
	QueryID:       "de7f5e83-da88-4046-871f-ea18504b1d43",
	Description:   "ALB protocol is HTTP Description",
	DescriptionID: "504b1d43",
	Severity:      model.SeverityHigh,
	Files: []model.VulnerableFile{
		{
			FileName:  positive,
			Line:      25,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
		{
			FileName:  positive,
			Line:      19,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
	},
	CWE: "",
}

var queryMedium = model.QueryResult{
	QueryName:     "AmazonMQ Broker Encryption Disabled",
	Description:   "AmazonMQ Broker should have Encryption Options defined",
	QueryID:       "3db3f534-e3a3-487f-88c7-0a9fbf64b702",
	CloudProvider: "AWS",
	Severity:      model.SeverityMedium,
	Files: []model.VulnerableFile{
		{
			FileName:  positive,
			Line:      1,
			SearchKey: "resource.aws_mq_broker[positive1]",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
	},
	CWE: "",
}

var queryHighCWE = model.QueryResult{ //nolint
	QueryName:     "AMI Not Encrypted",
	QueryID:       "97707503-a22c-4cd7-b7c0-f088fa7cf830",
	Description:   "AWS AMI Encryption is not enabled",
	DescriptionID: "a4342f0",
	Severity:      model.SeverityHigh,
	Files: []model.VulnerableFile{
		{
			FileName:  positive,
			Line:      30,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
		{
			FileName:  positive,
			Line:      35,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
	},
	CWE: "22",
}

var queryCritical = model.QueryResult{
	QueryName:     "AmazonMQ Broker Encryption Disabled",
	QueryID:       "316278b3-87ac-444c-8f8f-a733a28da609",
	Description:   "AmazonMQ Broker should have Encryption Options defined",
	DescriptionID: "c5d562d9",
	CloudProvider: "AWS",
	Severity:      model.SeverityCritical,
	Files: []model.VulnerableFile{
		{
			FileName:  positiveYaml,
			Line:      6,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
	},
}

var queryCriticalCLI = model.QueryResult{
	QueryName:     "Run Block Injection",
	QueryID:       "20f14e1a-a899-4e79-9f09-b6a84cd4649b",
	Description:   "GitHub Actions workflows can be triggered by a variety of events. Every workflow trigger is provided with a GitHub context that contains information about the triggering event, such as which user triggered it, the branch name, and other event context details. Some of this event data, like the base repository name, hash value of a changeset, or pull request number, is unlikely to be controlled or used for injection by the user that triggered the event.", //nolint
	DescriptionID: "02044a75",
	Severity:      model.SeverityCritical,
	Files: []model.VulnerableFile{
		{
			FileName:  positive,
			Line:      10,
			SearchKey: "aws_alb_listener[front_end].default_action.redirect",
			Value:     nil,
			VulnLines: &[]model.CodeLine{},
		},
	},
	CWE: "",
}

var SummaryMockCritical = model.Summary{
	Counters: model.Counters{
		ScannedFiles:           2,
		ParsedFiles:            2,
		FailedToScanFiles:      0,
		TotalQueries:           1,
		FailedToExecuteQueries: 0,
	},
	Queries: []model.QueryResult{
		queryCritical,
	},
	SeveritySummary: model.SeveritySummary{
		ScanID: "console",
		SeverityCounters: map[model.Severity]int{
			model.SeverityInfo:     0,
			model.SeverityLow:      0,
			model.SeverityMedium:   0,
			model.SeverityHigh:     0,
			model.SeverityCritical: 1,
		},
		TotalCounter: 1,
	},
	ScannedPaths: []string{
		"./",
	},
}

// SummaryMock a summary to be used without running a scan
var SummaryMock = model.Summary{
	Counters: model.Counters{
		ScannedFiles:           1,
		ParsedFiles:            1,
		FailedToScanFiles:      0,
		TotalQueries:           1,
		FailedToExecuteQueries: 0,
	},
	Queries: []model.QueryResult{
		queryHigh,
	},
	SeveritySummary: model.SeveritySummary{
		ScanID: "console",
		SeverityCounters: map[model.Severity]int{
			model.SeverityInfo:     0,
			model.SeverityLow:      0,
			model.SeverityMedium:   0,
			model.SeverityHigh:     2,
			model.SeverityCritical: 0,
		},
		TotalCounter: 2,
	},
	ScannedPaths: []string{
		"./",
	},
}

// ComplexSummaryMock a summary with more results to be used without running a scan
var ComplexSummaryMock = model.Summary{
	Counters: model.Counters{
		ScannedFiles:           2,
		ParsedFiles:            2,
		FailedToScanFiles:      0,
		TotalQueries:           3,
		FailedToExecuteQueries: 0,
	},
	Queries: []model.QueryResult{
		queryHigh,
		queryMedium,
		queryHighCWE,
		queryCriticalCLI,
	},
	SeveritySummary: model.SeveritySummary{
		ScanID: "console",
		SeverityCounters: map[model.Severity]int{
			model.SeverityInfo:     0,
			model.SeverityLow:      0,
			model.SeverityMedium:   1,
			model.SeverityHigh:     2,
			model.SeverityCritical: 2,
		},
		TotalCounter: 5,
	},
}

// SkipOrFailInCIf skips the test when a prerequisite is missing, such as a
// binary or a tool. When the CI environment variable is set it fails the test
// instead, so a missing prerequisite can never turn a check into a pass.
func SkipOrFailInCIf(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// RequireConformancePlans skips the test unless every conformance case and
// every seed fixture of test/e2e has the plans and states that
// testdata/conformance/generate.sh writes. They are not committed, so a
// checkout has them only after `make conformance-plans`. Under CI, or with
// CI_REQUIRE_CONFORMANCE_PLANS set, a missing plan fails the test instead.
func RequireConformancePlans(t testing.TB) {
	t.Helper()
	conformancePlans.once.Do(func() { conformancePlans.missing = missingConformancePlans() })
	missing := conformancePlans.missing
	if len(missing) == 0 {
		return
	}
	msg := fmt.Sprintf("%d conformance plans are missing, such as %s; run "+
		"`TERRAFORM=<terraform of pkg/terraform/schema/versions.tf> TF_PLUGIN_CACHE_DIR=<dir> make conformance-plans`",
		len(missing), missing[0])
	if os.Getenv("CI_REQUIRE_CONFORMANCE_PLANS") != "" {
		t.Fatal(msg)
	}
	SkipOrFailInCIf(t, "%s", msg)
}

var conformancePlans struct {
	once    sync.Once
	missing []string
}

// CaseOptions says which files of a conformance case ConformanceCase leaves
// out or replaces. The JSON twin directory, json/, is always left out: it is
// the case's main.tf in another syntax, which Terraform and the decoder would
// read beside main.tf as more declarations.
type CaseOptions struct {
	// NoPlan leaves out plan.json.
	NoPlan bool
	// NoPrior leaves out prior.tf, the configuration generate.sh applies before
	// it plans main.tf.
	NoPrior bool
	// Twin puts the JSON twin, json/main.tf.json, at main.tf.json in place of
	// main.tf.
	Twin bool
}

// ConformanceCase returns the files of the conformance case dir, by their
// slash-separated path relative to it, as opts selects them.
func ConformanceCase(t testing.TB, dir string, opts CaseOptions) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch {
		case d.IsDir() && rel == "json":
			return filepath.SkipDir
		case d.IsDir(),
			opts.NoPlan && rel == "plan.json",
			opts.NoPrior && rel == "prior.tf",
			opts.Twin && rel == "main.tf":
			return nil
		}
		raw, err := os.ReadFile(filepath.Clean(path))
		files[rel] = string(raw)
		return err
	})
	if err == nil && opts.Twin {
		var raw []byte
		raw, err = os.ReadFile(filepath.Join(dir, "json", "main.tf.json"))
		files["main.tf.json"] = string(raw)
	}
	if err != nil {
		t.Fatalf("read the conformance case %s: %v", dir, err)
	}
	return files
}

// StageConformanceCase writes the files of the conformance case dir that
// opts selects (ConformanceCase) under to, at their paths relative to dir.
func StageConformanceCase(t testing.TB, dir, to string, opts CaseOptions) {
	t.Helper()
	for rel, content := range ConformanceCase(t, dir, opts) {
		path := filepath.Join(to, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), filePerm); err != nil {
			t.Fatal(err)
		}
	}
}

// missingConformancePlans lists, relative to the repository root, the first
// file generate.sh writes for each case that lacks it: plan.json, or
// sigma/1.plan.json for a case with sigma.json, and o2/1.state.json for a case
// of group 13.
func missingConformancePlans() []string {
	root, err := RepoRoot()
	if err != nil {
		return []string{err.Error()}
	}
	var dirs []string
	for _, pattern := range []string{"testdata/conformance/*/*", "test/e2e/testdata/scoped_rules/*/test/*"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		dirs = append(dirs, matches...)
	}
	var missing []string
	for _, dir := range dirs {
		tf, _ := filepath.Glob(filepath.Join(dir, "*.tf"))
		tfJSON, _ := filepath.Glob(filepath.Join(dir, "*.tf.json"))
		if len(tf)+len(tfJSON) == 0 {
			continue
		}
		want := []string{"plan.json"}
		if _, err := os.Stat(filepath.Join(dir, "sigma.json")); err == nil {
			want = []string{filepath.Join("sigma", "1.plan.json")}
		}
		if filepath.Base(filepath.Dir(dir)) == "13" {
			want = append(want, filepath.Join("o2", "1.state.json"))
		}
		// A case of the oracle O5 is not planned (generate.sh).
		for _, name := range []string{"broken.tf", "refused.tf"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				want = []string{"validate.json"}
			}
		}
		for _, name := range want {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				rel, _ := filepath.Rel(root, filepath.Join(dir, name))
				missing = append(missing, filepath.ToSlash(rel))
			}
		}
	}
	return missing
}
