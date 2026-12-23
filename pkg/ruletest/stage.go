// Package ruletest runs the fixtures of a rule as its tests do. The scanner's
// test-rules command and the rules repository's test command both call it, so
// a rule passes or fails the same way in both.
package ruletest

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

const (
	dirPerm  = 0o700
	filePerm = 0o600
)

// File is a test file of a rule: its path relative to the rule's test
// directory, with forward or OS separators, and its content.
type File struct {
	Name    string
	Content []byte
}

// Group is a group of fixtures (FixtureGroup) that StageTerraform staged in a
// directory of its own. Path, Configs, Plans and Twin are relative to the
// rule's test directory, with forward slashes, as File names are.
type Group struct {
	// Key is the FixtureGroup of its fixtures.
	Key string
	// Root is the staged directory evaluated as the Terraform root: the
	// shallowest directory that holds a configuration fixture of the group,
	// the first in path order. It is empty for a group of plans only.
	Root string
	// Path is Root relative to the rule's test directory: "." for a
	// top-level fixture.
	Path string
	// Configs are the configuration fixtures in Root, and Plans the fixtures
	// in Root the scanner reads as a Terraform plan.
	Configs, Plans []string
	// Twin is the plan of Plans that is planned from Root: the only one, else
	// the first named after a configuration (TwinNames). It is empty when
	// several plans are in Root and none is named after a configuration.
	Twin string
	// Files are the staged files to parse: the fixtures, then the support
	// files of the local modules the group calls.
	Files []string
}

// StageTerraform writes the fixtures of polarity ("positive" or "negative") of
// a results rule into a new temporary directory, each group of fixtures
// (FixtureGroup) in a directory of its own, so that each is evaluated as a
// Terraform root without the declarations of the others. Every support file,
// one that is neither positive nor negative, is written in each group, so
// file() and templatefile() resolve, and each root gets the lock file of
// facts.FixtureLock. It returns the directory, which the caller removes, and
// the groups in the order their first fixture comes in files.
func StageTerraform(ctx context.Context, files []File, polarity string) (dir string, groups []Group, err error) {
	if err := checkNames(files); err != nil {
		return "", nil, err
	}
	dir, err = os.MkdirTemp("", "iac-scoped-test-*")
	if err != nil {
		return "", nil, err
	}
	groups, err = stage(ctx, dir, files, polarity)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	return dir, groups, nil
}

// ScanSets returns the sets of files of groups that are scanned together: the
// groups with a root share one scan, first; a group of plans only, a plan
// with no configuration beside it, is scanned alone, so that it merges with
// no other fixture's root.
func ScanSets(groups []Group) [][]string {
	var shared []string
	var plans [][]string
	for i := range groups {
		g := &groups[i]
		if g.Root != "" {
			shared = append(shared, g.Files...)
		} else {
			plans = append(plans, g.Files)
		}
	}
	if len(shared) == 0 {
		return plans
	}
	return append([][]string{shared}, plans...)
}

// checkNames fails on a file whose name is not a local path, one that would
// be written outside the directory it is staged in.
func checkNames(files []File) error {
	for _, f := range files {
		if !filepath.IsLocal(filepath.FromSlash(f.Name)) {
			return fmt.Errorf("test file %q escapes the fixture root", f.Name)
		}
	}
	return nil
}

func stage(ctx context.Context, dir string, files []File, polarity string) ([]Group, error) {
	fixtures, order, support := groupFixtures(files, polarity)
	groups := make([]Group, 0, len(order))
	for _, key := range order {
		staged, err := stageGroup(ctx, filepath.Join(dir, key), fixtures[key], support)
		if err != nil {
			return nil, err
		}
		g := describeGroup(filepath.Join(dir, key), fixtures[key])
		g.Key, g.Files = key, staged
		groups = append(groups, g)
	}
	return groups, nil
}

// groupFixtures splits files into the fixtures of polarity, by group in the
// order they come, and the support files, which are neither positive nor
// negative.
func groupFixtures(files []File, polarity string) (groups map[string][]File, order []string, support []File) {
	groups = map[string][]File{}
	for _, tf := range files {
		rel := filepath.ToSlash(tf.Name)
		base := filepath.Base(rel)
		if !strings.HasPrefix(base, "positive") && !strings.HasPrefix(base, "negative") {
			support = append(support, tf)
			continue
		}
		if !strings.HasPrefix(base, polarity) || base == "positive_expected_result.json" {
			continue
		}
		g := FixtureGroup(rel, files)
		if _, seen := groups[g]; !seen {
			order = append(order, g)
		}
		groups[g] = append(groups[g], tf)
	}
	return groups, order, support
}

// describeGroup returns the root, configurations, plans and twin of the
// fixtures of a group staged under groupDir.
func describeGroup(groupDir string, fixtures []File) Group {
	var dirs [][]string
	for _, f := range fixtures {
		if name := filepath.ToSlash(f.Name); tfpath.IsConfig(name) {
			dirs = append(dirs, strings.Split(path.Dir(name), "/"))
		}
	}
	if len(dirs) == 0 {
		return Group{}
	}
	// The shallowest, then the first in path order.
	root := slices.MinFunc(dirs, func(a, b []string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return slices.Compare(a, b)
	})
	g := Group{Path: strings.Join(root, "/")}
	g.Root = filepath.Join(groupDir, filepath.FromSlash(g.Path))
	for _, f := range fixtures {
		name := filepath.ToSlash(f.Name)
		switch {
		case path.Dir(name) != g.Path:
		case tfpath.IsConfig(name):
			g.Configs = append(g.Configs, name)
		case strings.HasSuffix(name, ".json") && isPlan(f.Content):
			g.Plans = append(g.Plans, name)
		}
	}
	g.Twin = twinPlan(g.Configs, g.Plans)
	return g
}

// twinPlan returns the plan of plans that is planned from the root of
// configs: the only one, else the first named after a configuration.
func twinPlan(configs, plans []string) string {
	if len(plans) == 1 {
		return plans[0]
	}
	for _, c := range configs {
		for _, name := range TwinNames(c) {
			if p := path.Join(path.Dir(c), name); slices.Contains(plans, p) {
				return p
			}
		}
	}
	return ""
}

// isPlan reports whether the scanner reads content as a Terraform plan.
func isPlan(content []byte) bool {
	kind, ok := (&jsonParser.Parser{}).KindForContent(content)
	return ok && kind == model.KindTerraformPlan
}

// stageGroup writes the fixtures of a group and the support files under root,
// and returns the fixtures, then the support files of the local modules the
// group calls.
func stageGroup(ctx context.Context, root string, fixtures, support []File) ([]string, error) {
	var staged []string
	for _, tf := range fixtures {
		dest := filepath.Join(root, filepath.FromSlash(tf.Name))
		if err := writeFile(dest, tf.Content); err != nil {
			return nil, err
		}
		staged = append(staged, dest)
	}
	// Only the directories of the modules the group calls are parsed, so an
	// uncalled support module is never evaluated as a root of its own.
	for _, sup := range support {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(sup.Name)), sup.Content); err != nil {
			return nil, err
		}
	}
	// Each root of the group is planned with the embedded versions, but for
	// the providers it declares a version of: the scanner reads its provider
	// majors from the lock file terraform init then writes.
	if err := lockRoots(ctx, root, fixtures); err != nil {
		return nil, err
	}
	called := calledLocalModuleDirs(root, configDirs(root, fixtures))
	for _, sup := range support {
		if called[path.Dir(filepath.ToSlash(sup.Name))] {
			staged = append(staged, filepath.Join(root, filepath.FromSlash(sup.Name)))
		}
	}
	return staged, nil
}

// FixtureGroup is the group of the fixture file rel among files: the
// directory of a file in a subdirectory, the stem before _providers or
// _resources of a split fixture, else the file itself. A top-level plan is in
// the group of the configuration it is the twin of (TwinNames).
func FixtureGroup(rel string, files []File) string {
	if twin, ok := twinConfig(rel, files); ok {
		rel = twin
	}
	if top, _, ok := strings.Cut(rel, "/"); ok {
		return "sub_" + top
	}
	base := filepath.Base(rel)
	if stem, ok := splitStem(base); ok {
		return stem
	}
	return base
}

// splitStem returns the stem before _providers or _resources of the file
// name of a split fixture.
func splitStem(name string) (string, bool) {
	stem := strings.TrimSuffix(strings.TrimSuffix(name, ".json"), ".tf")
	for _, sep := range []string{"_providers", "_resources"} {
		if i := strings.Index(stem, sep); i > 0 {
			return stem[:i], true
		}
	}
	return "", false
}

// twinConfig returns the top-level configuration file of files whose plan
// twin is the top-level plan rel.
func twinConfig(rel string, files []File) (string, bool) {
	if strings.Contains(rel, "/") || !strings.HasSuffix(rel, ".json") || tfpath.IsConfig(rel) {
		return "", false
	}
	for _, f := range files {
		name := filepath.ToSlash(f.Name)
		if strings.Contains(name, "/") || !tfpath.IsConfig(name) {
			continue
		}
		if slices.Contains(TwinNames(name), rel) {
			return name, true
		}
	}
	return "", false
}

// TwinNames are the file names of the plan twin of the configuration file
// config: X.tf has X.json, X_main.tf has X_main.json or X_plan.json, and
// X_providers.tf or X_resources.tf, a part of the split fixture X, has also
// X.json.
func TwinNames(config string) []string {
	base := filepath.Base(config)
	stem := strings.TrimSuffix(strings.TrimSuffix(base, ".json"), ".tf")
	out := []string{stem + ".json"}
	if s, ok := strings.CutSuffix(stem, "_main"); ok {
		out = append(out, s+"_plan.json")
	}
	if s, ok := splitStem(base); ok {
		out = append(out, s+".json")
	}
	return out
}

// lockRoots writes, in each directory of root that holds a configuration of
// files, the lock file of facts.FixtureLock.
func lockRoots(ctx context.Context, root string, files []File) error {
	for _, dir := range configDirs(root, files) {
		if lock := facts.FixtureLock(ctx, vfs.DiskFS{}, dir); lock != nil {
			if err := os.WriteFile(filepath.Join(dir, ".terraform.lock.hcl"), lock, filePerm); err != nil {
				return err
			}
		}
	}
	return nil
}

// configDirs are the directories under root that hold a configuration of
// files, sorted.
func configDirs(root string, files []File) []string {
	var dirs []string
	for _, tf := range files {
		if tfpath.IsConfig(tf.Name) {
			dirs = append(dirs, filepath.Join(root, filepath.Dir(filepath.FromSlash(tf.Name))))
		}
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// calledLocalModuleDirs returns the path, relative to root and slash
// separated, of each directory under root that the configuration of a
// directory of starts calls as a module, directly or through the modules it
// calls (tfeval.CalledModuleDirs, local sources only).
func calledLocalModuleDirs(root string, starts []string) map[string]bool {
	dirs := map[string]bool{}
	seen := map[string]bool{}
	for _, d := range starts {
		seen[d] = true
	}
	queue := slices.Clone(starts)
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		for _, called := range tfeval.CalledModuleDirs(dir, nil, nil) {
			called = filepath.Clean(called)
			rel, err := filepath.Rel(root, called)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || seen[called] {
				continue
			}
			seen[called] = true
			dirs[filepath.ToSlash(rel)] = true
			queue = append(queue, called)
		}
	}
	return dirs
}

// writeFile writes a file and its directory.
func writeFile(dest string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(dest), dirPerm); err != nil {
		return err
	}
	return os.WriteFile(dest, content, filePerm)
}
