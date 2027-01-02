/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// decodeConfig is config.Decode; tests replace it to plant a panic.
var decodeConfig = config.Decode

// scopedRoots are the configuration files of a scan and its Terraform root
// modules, found once for its plans and its configuration units: a root is a
// directory of configuration files that no other directory of files calls as
// a module, local or fetched, and that is not in a module the scan fetched.
type scopedRoots struct {
	byPath map[string]*model.FileMetadata
	byDir  map[string][]*model.FileMetadata
	dirs   map[string]bool
	// Finding the roots and decoding them read the same files and directories
	// in turn, which fsys reads once.
	fsys    vfs.FS
	modules tfeval.RemoteResolver
	// vars are the scan's own variable inputs, nil without a platform hook
	// that evaluates the roots (TerraformRoots).
	vars map[string]cty.Value
	// files are the files of the scan, whose root modules router routes the
	// findings in modules of (TerraformRoots); router is nil without a
	// platform hook that routes them.
	files  model.FileMetadatas
	router ModuleCallRouter
	once   sync.Once
	roots  []string
	// called holds the directories a local module call names, which are no
	// roots, and reached those a unit decoded an instance of: a called
	// directory no unit reached, as one only a count of 0 calls, is
	// evaluated on its own once the roots are, as the legacy evaluation does.
	called map[string]bool
	// calls holds the directories each directory's module calls name.
	calls     map[string][]string
	reachedMu sync.Mutex
	reached   map[string]bool
	// byDeclares holds the roots by what they declare (rootDeclarations,
	// declaresKey), for the plans to find theirs, and declaredAt each root and
	// its key by its slash path.
	byDeclares map[string][]string
	declaredAt map[string]declaredRoot
	// sources are the contents of the files, by file, when they are not
	// read from the files themselves (sourceOf).
	sources map[*model.FileMetadata]string
}

// sourceOf is the content of f: its entry in sources, or its own when sources
// is nil.
func sourceOf(sources map[*model.FileMetadata]string, f *model.FileMetadata) string {
	if sources != nil {
		return sources[f]
	}
	return f.OriginalData
}

// declaredRoot is a root module directory and the declaresKey of what it
// declares.
type declaredRoot struct{ dir, key string }

// newScopedRoots returns the configuration files of files, whose contents are
// sources, or their own when it is nil; their roots are found when first
// asked for.
func (c *Inspector) newScopedRoots(files model.FileMetadatas, sources map[*model.FileMetadata]string) *scopedRoots {
	byPath := map[string]*model.FileMetadata{}
	r := &scopedRoots{
		byPath: byPath, byDir: map[string][]*model.FileMetadata{}, dirs: map[string]bool{}, files: files, sources: sources,
		fsys: &scannedFileFS{Wrapper: vfs.Wrapper{FS: vfs.NewMemo(c.fsys)}, byPath: byPath, sources: sources},
	}
	for _, file := range files {
		if file.Kind != model.KindTerraform || !tfpath.IsConfig(file.FilePath) {
			continue
		}
		path, err := c.fsys.Abs(file.FilePath)
		if err != nil {
			path = filepath.Clean(file.FilePath)
		}
		dir := filepath.Dir(path)
		r.byPath[path] = file
		r.byDir[dir] = append(r.byDir[dir], file)
		r.dirs[dir] = true
	}
	return r
}

// find returns the root modules of r, sorted, found the first time with the
// workers of c: each directory is parsed for its module calls, as many at a
// time as the inspector has workers. It sets the router of r then.
func (r *scopedRoots) find(ctx context.Context, c *Inspector) []string {
	r.once.Do(func() {
		if tf, ok := c.platformHook.(TerraformRoots); ok {
			r.modules, r.vars = tf.RemoteResolver(c.repoPath), tf.TerraformRootVars()
			r.router = tf.ModuleCallRouter(r.files, c.repoPath)
		}
		dirList := slices.Collect(maps.Keys(r.dirs))
		calls := make([][]string, len(dirList))
		_ = utils.ForEach(ctx, dirList, utils.PoolOptions{Workers: c.numWorkers, CPUBound: true},
			func(_ context.Context, dir string, i int) error {
				if !dirHasModuleCall(r.byDir[dir], r.sources) {
					return nil
				}
				calls[i] = tfeval.CalledModuleDirs(dir, r.modules, r.fsys)
				return nil
			})
		called := map[string]bool{}
		r.called = called
		r.calls = make(map[string][]string, len(calls))
		for i, ds := range calls {
			for _, d := range ds {
				r.calls[dirList[i]] = append(r.calls[dirList[i]], filepath.Clean(d))
				called[filepath.Clean(d)] = true
			}
		}
		// A module the scan fetched is no root, as for the legacy evaluation: its
		// instances are those of the calls reaching it.
		for dir := range r.dirs {
			if !called[dir] && !c.isExternalModulePath(dir) {
				r.roots = append(r.roots, dir)
			}
		}
		sort.Strings(r.roots)
	})
	return r.roots
}

// reachOf returns the module directories each of roots reaches through the
// module calls of r's directories, itself excluded.
func (r *scopedRoots) reachOf(roots []string) map[string][]string {
	out := make(map[string][]string, len(roots))
	for _, root := range roots {
		seen := map[string]bool{root: true}
		stack := slices.Clone(r.calls[root])
		var dirs []string
		for len(stack) > 0 {
			dir := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[dir] {
				continue
			}
			seen[dir] = true
			dirs = append(dirs, dir)
			stack = append(stack, r.calls[dir]...)
		}
		out[root] = dirs
	}
	return out
}

// reach records the directories of the instances of u.
func (r *scopedRoots) reach(u *unit.Unit) {
	r.reachedMu.Lock()
	defer r.reachedMu.Unlock()
	if r.reached == nil {
		r.reached = map[string]bool{}
	}
	for _, inst := range u.Instances {
		if f := inst.Origin.Range.Filename; f != "" {
			r.reached[filepath.Dir(vfs.AbsOrClean(r.fsys, f))] = true
		}
	}
}

// unreached returns the directories of r a module call names that no unit
// reached, sorted, but for those in a module the scan fetched.
func (r *scopedRoots) unreached(c *Inspector) []string {
	var out []string
	for dir := range r.dirs {
		if r.called[dir] && !r.reached[dir] && !c.isExternalModulePath(dir) {
			out = append(out, dir)
		}
	}
	sort.Strings(out)
	return out
}

// inspectConfigUnits evaluates the results rules on each Terraform root module
// of roots, with as many units at a time as the inspector has workers, and
// lists its resources in the inventory. It returns the findings, in the order
// of the roots, and the number of roots, or of directories of configuration
// when no results rule loaded: then no root is decoded, since no rule would
// run on its unit and every row its inventory would list is one the legacy
// evaluation lists. Without a results rule in the rules it inspects nothing.
func (c *Inspector) inspectConfigUnits(
	ctx context.Context, scanID string, roots *scopedRoots,
) (vulns []model.Vulnerability, n int) {
	if len(c.scopedQueries) == 0 {
		return nil, 0
	}
	if len(c.scopedRules) == 0 {
		return nil, len(roots.dirs)
	}
	dirsOfRoots := roots.find(ctx, c)
	// With a root for each worker, the roots keep the workers busy, so a unit
	// evaluates its batches one after the other (scopedUnit.serial).
	serial := len(dirsOfRoots) >= c.numWorkers
	// The roots of a scan read the provider constraints of the modules they
	// share once (facts.WithModules),
	ctx = facts.WithModules(ctx)
	// parse the modules they share once (config.WithParseReach), and resolve the
	// directories they share once (pathutil.WithResolvedPathCache), as a scan
	// does, when the caller did not, as PrepareRule's.
	ctx = config.WithParseReach(ctx, roots.fsys, roots.reachOf(dirsOfRoots))
	ctx = pathutil.WithResolvedPathCache(ctx)
	inspect := func(dirs []string) {
		found := make([][]model.Vulnerability, len(dirs))
		failures := make([][]error, len(dirs))
		_ = utils.ForEach(ctx, dirs, utils.PoolOptions{Workers: c.numWorkers},
			func(ctx context.Context, root string, i int) error {
				failures[i] = make([]error, len(c.scopedRules))
				found[i] = c.inspectConfigUnit(ctx, scanID, roots, root, failures[i], serial)
				return nil
			})
		for i, vs := range found {
			vulns = append(vulns, vs...)
			c.recordRuleFailures(failures[i])
		}
	}
	inspect(dirsOfRoots)
	rest := roots.unreached(c)
	inspect(rest)
	return vulns, len(dirsOfRoots) + len(rest)
}

// inspectScopedConfigs adds the findings of the configuration units to vulns,
// those of the plans, and records that results rules ran, for
// TrackScopedRules. It runs after the platform hook, so that the legacy evaluation has listed
// the resources of the configurations, which their units do not list again.
func (c *Inspector) inspectScopedConfigs(
	ctx context.Context, scanID string, roots *scopedRoots, vulns []model.Vulnerability, plans int,
) []model.Vulnerability {
	configVulns, n := c.inspectConfigUnits(ctx, scanID, roots)
	if plans+n > 0 {
		c.failedQueriesMu.Lock()
		c.scopedRan = true
		c.failedQueriesMu.Unlock()
	}
	return append(vulns, configVulns...)
}

// inspectConfigUnit decodes the root module root of roots, read through its
// fsys with its fetched modules and variables (config.Decode), evaluates every
// results rule on its payload and returns the findings on the lines that write
// the paths they are on (config.Locate). With the router of roots, a finding
// on an instance a module call declares is routed as a legacy rule's finding
// in that module is: reported at the root call reaching it, and dropped when
// no repository file makes that call; without it, it is reported in the file
// that writes it.
// A panic drops the unit's findings and fails the unit. The failure of each
// results rule on the unit is in failures, by the rule's index, and serial is
// scopedUnit.serial.
func (c *Inspector) inspectConfigUnit(
	ctx context.Context, scanID string, roots *scopedRoots, root string, failures []error, serial bool,
) (vulns []model.Vulnerability) {
	byPath := roots.byPath
	defer c.recoverUnit(ctx, "the root module", root, &vulns)
	var u *unit.Unit
	var calls map[*unit.Instance]*tfeval.ResolvedResource
	// The rules of the unit draw on the CPU budget themselves, so only the
	// decode holds a slot.
	err := utils.CPUBound(ctx, func() (err error) {
		u, calls, err = decodeConfig(ctx, roots.fsys, root, roots.vars, roots.modules, c.scopedFacts)
		return err
	})
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Err(err).Msgf("could not decode the root module %s", root)
		c.recordUnitFailure(root, err)
		u = wholeGap()
	}
	// The fixes of the unit parse each of its files once.
	files := config.NewFiles(func(name string) ([]byte, bool) {
		if file := byPath[name]; file != nil {
			return []byte(sourceOf(roots.sources, file)), true
		}
		return nil, false
	})
	su := &scopedUnit{
		name: root, u: u, root: root, source: model.TerraformSourceHCL, serial: serial, failures: failures,
		calls: calls, router: roots.router,
		locate: func(targets []plan.Target) ([]place, error) {
			places := make([]place, len(targets))
			for i, t := range targets {
				places[i] = configPlace(byPath, config.Locate(t.Instance, t.Path))
			}
			return places, nil
		},
		fix: func(f *scopedFinding, file *model.FileMetadata) (*model.SarifFix, error) {
			edit, err := config.Fix(u, f.inst, f.path, f.fix, files)
			if err != nil {
				return nil, err
			}
			// A SARIF fix edits the file of its finding: an edit of another
			// file, as of a value an override file writes, has no fix.
			if byPath[edit.Range.Filename] != file {
				return nil, fmt.Errorf("the fix edits %s, not the file of the finding %s", edit.Range.Filename, file.FilePath)
			}
			return &model.SarifFix{
				Description: model.FixMessage{Text: "Apply the fix of " + f.rule.query.Query},
				ArtifactChanges: []model.ArtifactChange{{Replacements: []model.FixReplacement{{
					DeletedRegion: model.SarifRegion{
						StartLine: edit.Range.Start.Line, StartColumn: edit.Range.Start.Column,
						EndLine: edit.Range.End.Line, EndColumn: edit.Range.End.Column,
					},
					InsertedContent: model.FixContent{Text: edit.Text},
				}}}},
			}, nil
		},
	}
	roots.reach(u)
	c.inventoryUnit(ctx, su)
	return c.evaluateUnit(ctx, scanID, su)
}

// configPlace is the place of r, a range of the configuration, in the file of
// byPath at its path, or in a file the scan does not have, such as one of a
// module outside the scanned paths.
func configPlace(byPath map[string]*model.FileMetadata, r hcl.Range) place {
	file := byPath[r.Filename]
	if file == nil {
		file = &model.FileMetadata{FilePath: r.Filename, Kind: model.KindTerraform}
	}
	return place{file: file, line: r.Start.Line}
}

// recordingSink is the inventory of a scan that inspects scoped units. It
// records each Terraform row it is given in the inspector's inventoried, under
// its root module and address, so a scoped unit does not list again a
// resource the legacy evaluation listed: it lists an address once per root, in
// the first file that declares it.
type recordingSink struct {
	InventorySink
	c *Inspector
}

func (s recordingSink) AddResource(r *inventory.Resource) {
	if r.Platform == platforms.Terraform {
		root := r.RootModule
		if root == "" {
			root = filepath.Dir(r.File)
		}
		s.c.inventoried.Store(s.c.inventoryKey(root, r.ResourcePath), true)
	}
	s.InventorySink.AddResource(r)
}

// inventoryKey is the key of the resource at addr of scope, a root module
// directory or a plan file, in inventoried. Main's rows and the scan's files
// may name scope by a relative path, the units by an absolute one.
func (c *Inspector) inventoryKey(scope, addr string) string {
	if abs, err := c.fsys.Abs(scope); err == nil {
		scope = abs
	}
	return filepath.Clean(scope) + "|" + addr
}

// scannedFileFS serves ReadFile for already-loaded scanned Terraform files from
// memory, avoiding a second disk read and duplicate caching in vfs.Memo.
type scannedFileFS struct {
	vfs.Wrapper
	byPath  map[string]*model.FileMetadata
	sources map[*model.FileMetadata]string
}

func (s *scannedFileFS) ReadFile(name string) ([]byte, error) {
	path, err := s.Abs(name)
	if err != nil {
		path = filepath.Clean(name)
	}
	if f := s.byPath[path]; f != nil {
		if src := sourceOf(s.sources, f); src != "" {
			return []byte(src), nil
		}
	}
	return s.FS.ReadFile(name)
}

// dirHasModuleCall reports whether a file of a directory may call a module. It
// fails closed: any mention of "module", wherever HCL places the block, a JSON
// configuration, or a file whose content is not loaded counts as a call.
func dirHasModuleCall(files []*model.FileMetadata, sources map[*model.FileMetadata]string) bool {
	if len(files) == 0 {
		return true
	}
	for _, f := range files {
		if src := sourceOf(sources, f); tfpath.IsJSONConfig(f.FilePath) || src == "" || strings.Contains(src, "module") {
			return true
		}
	}
	return false
}
