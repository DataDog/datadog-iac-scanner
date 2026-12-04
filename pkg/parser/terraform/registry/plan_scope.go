/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/rs/zerolog/log"
)

// How a PlanScope resolved the Terraform root of its plan.
const (
	// ScopeStrategyContent: one directory matched the plan's root module best by content.
	ScopeStrategyContent = "content"
	// ScopeStrategyContentProximity: several directories matched equally well by content and
	// the one closest to the plan file was taken.
	ScopeStrategyContentProximity = "content_proximity"
	// ScopeStrategyAmbiguous: several directories matched equally well by content and are as
	// close to the plan file: no root is taken.
	ScopeStrategyAmbiguous = "ambiguous"
	// ScopeStrategyProximity: no directory matched by content.
	ScopeStrategyProximity = "proximity"
)

// ConfigModule is what a Terraform module of a plan declares, with addresses relative to the
// module: resources ("<type>.<name>", "data.<type>.<name>"), input variables and module calls.
type ConfigModule struct {
	Resources   []string
	Variables   []string
	ModuleCalls map[string]ConfigModuleCall
	// VariableDefaults holds the defaults the plan's configuration gives variables a constant
	// scalar, by name, as JSONLiteral writes them.
	VariableDefaults map[string]string
	// Literals holds, by resource address, the arguments the plan's configuration sets to a
	// constant scalar, as JSONLiteral writes them.
	Literals map[string]map[string]string
}

// ConfigModuleCall is a module call of a ConfigModule.
type ConfigModuleCall struct {
	// Source is the call's source as written, e.g. "./modules/vpc" or a registry address.
	Source string
	// Version is the call's version constraint as written, "" when it has none.
	Version string
	// Literals holds the call's arguments the plan's configuration sets to a constant scalar, as
	// JSONLiteral writes them.
	Literals map[string]string
	// Module is what the called module declares; nil when the plan does not say.
	Module *ConfigModule
}

// RemoteModuleResolver returns the directory a non-local module call, made from callerDir with
// source, version and call name as written, was downloaded to by the scan.
type RemoteModuleResolver func(callerDir, source, version, name string) (string, bool)

// PlanScope maps the addresses of one plan to the HCL blocks that declare them, knowing which
// directory each module of the plan, the root included, was read from.
type PlanScope struct {
	registry *AddressRegistry
	planPath string
	// index is the registry's directory index the scope was resolved against.
	index *dirIndex
	// dirs maps a normalized module path ("" for the root, "module.a.module.b") to its directory.
	dirs map[string]string
	// Strategy is how the root was resolved, one of the ScopeStrategy constants.
	Strategy string
	memo     sync.Map
}

// dirIndex groups the registered locations by the directory of their file.
type dirIndex struct {
	// byDir maps a directory to the addresses registered in it.
	byDir map[string]map[string][]Location
	// byAddress maps an address to the directories registering it.
	byAddress map[string][]string
	// shadowed holds the .tf files OpenTofu files of the same name shadow, which are not read.
	shadowed map[string]struct{}
}

// SetRemoteModules tells the registry where the scan downloaded non-local modules, so plan
// module calls with such sources resolve to them. Directories under packageRoots are the only
// ones a non-local call can be matched to by content when resolve does not know the call.
func (r *AddressRegistry) SetRemoteModules(resolve RemoteModuleResolver, packageRoots []string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.remoteResolver = resolve
	r.remoteRoots = nil
	for _, root := range packageRoots {
		r.remoteRoots = append(r.remoteRoots, path.Clean(slashPath(root)))
	}
	r.planScopes = nil
}

// ScopeForPlan resolves which directory each module of a plan was read from, once per plan file.
// root builds what the plan's root module declares; it is only called the first time.
//
// A directory holds a Terraform module, so the root module is the directory whose registered
// blocks best match what the plan's root module declares: the most declared addresses found
// (at least one resource or module call), then the most constant arguments and module call
// sources and versions agreeing, then the directory closest to the plan file, then the fewest
// registered addresses the plan does not declare. When that leaves several directories, no
// root is taken. A module called with a local source is the directory that source points to, one
// called with another source the directory the scan downloaded it to, else the best match by
// content among the downloaded modules. This does not depend on where the plan file sits, so
// plans kept apart from their root (a shared plans directory, or a plan received without its
// checkout layout) still resolve.
func (r *AddressRegistry) ScopeForPlan(planPath string, root func() *ConfigModule) *PlanScope {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if scope, ok := r.planScopes[planPath]; ok {
		return scope
	}
	if r.dirs == nil {
		r.dirs = r.buildDirIndex()
	}
	scope := &PlanScope{
		registry: r, planPath: planPath, index: r.dirs, dirs: make(map[string]string), Strategy: ScopeStrategyProximity,
	}
	var tied []string
	if module := root(); module != nil {
		var dir string
		dir, tied = r.bestDirectory(module, path.Dir(slashPath(planPath)), nil)
		switch {
		case dir != "" && len(tied) == 0:
			scope.Strategy = ScopeStrategyContent
			r.resolveModuleDirs(scope, "", dir, module)
		case dir != "":
			scope.Strategy = ScopeStrategyContentProximity
			r.resolveModuleDirs(scope, "", dir, module)
		case len(tied) > 0:
			scope.Strategy = ScopeStrategyAmbiguous
		}
	}
	if r.planScopes == nil {
		r.planScopes = make(map[string]*PlanScope)
	}
	r.planScopes[planPath] = scope
	log.Info().
		Str("tfplanFile", planPath).
		Str("strategy", scope.Strategy).
		Str("rootDir", scope.RootDir()).
		Strs("tiedRootDirs", tied).
		Int("moduleDirs", len(scope.dirs)).
		Msg("TFPlan: resolved plan root")
	return scope
}

// RootDir returns the directory the plan's root module was resolved to, "" when unresolved.
func (s *PlanScope) RootDir() string {
	return s.dirs[""]
}

// ModuleDir returns the directory the module at modulePath (e.g. "module.vpc") was read from.
func (s *PlanScope) ModuleDir(modulePath string) (string, bool) {
	dir, ok := s.dirs[tfaddress.Config(modulePath)]
	return dir, ok
}

// Downloaded reports whether filePath is in a module the scan downloaded (see SetRemoteModules),
// outside the scanned code.
func (s *PlanScope) Downloaded(filePath string) bool {
	s.registry.mutex.RLock()
	defer s.registry.mutex.RUnlock()
	return len(s.registry.remoteRoots) > 0 && underAny(path.Dir(slashPath(filePath)), s.registry.remoteRoots)
}

// Memo returns the value built for key once per plan scope.
func (s *PlanScope) Memo(key string, build func() any) any {
	if v, ok := s.memo.Load(key); ok {
		return v
	}
	v, _ := s.memo.LoadOrStore(key, build())
	return v
}

// Lookup returns the HCL block declaring a plan address: a resource or data source
// ("module.vpc.aws_s3_bucket.logs[0]"), a module call ("module.vpc.module.subnets") or an input
// variable ("module.vpc.var.cidr"). The block is looked up in the directory of the module that
// declares it. When no directory matched the plan by content, the block is looked up across the
// whole registry, closest to the plan file, and not found when several are as close.
func (s *PlanScope) Lookup(address string) (Location, bool) {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	if dir, ok := s.dirs[modulePath]; ok {
		if locations := s.index.byDir[dir][local]; len(locations) > 0 {
			return chooseBestLocation(locations, s.planPath), true
		}
		return Location{}, false
	}
	if s.Strategy != ScopeStrategyProximity {
		// The root is known, or tied between directories that may each declare a part of the
		// plan: an address of a module it does not resolve is not guessed.
		return Location{}, false
	}
	return s.registry.lookupClosest(address, s.planPath, s.index.shadowed)
}

// Declarations returns every block declaring address in the directory of the module that
// declares it (a primary file's block and the override files' blocks merged into it, say), nil
// when that module's directory is unknown.
func (s *PlanScope) Declarations(address string) []Location {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	dir, ok := s.dirs[modulePath]
	if !ok {
		return nil
	}
	return slices.Clone(s.index.byDir[dir][local])
}

// lookupClosest is LookupWithScope without its tie-break: a location is only returned when no
// other one is as close to scopeFilePath.
func (r *AddressRegistry) lookupClosest(address, scopeFilePath string, shadowed map[string]struct{}) (Location, bool) {
	r.mutex.RLock()
	defer r.mutex.RUnlock()
	var locations []Location
	for _, location := range r.mappings[tfaddress.Config(address)] {
		if _, hidden := shadowed[location.FilePath]; !hidden {
			locations = append(locations, location)
		}
	}
	if len(locations) == 0 {
		return Location{}, false
	}
	best := chooseBestLocation(locations, scopeFilePath)
	bestScore := commonPathLength(best.FilePath, scopeFilePath)
	for _, location := range locations {
		if !location.samePlace(&best) && commonPathLength(location.FilePath, scopeFilePath) == bestScore {
			return Location{}, false
		}
	}
	return best, true
}

// SplitModulePath splits a normalized address into the path of the module declaring it and the
// address relative to that module: "module.a.module.b.aws_s3_bucket.x" gives
// ("module.a.module.b", "aws_s3_bucket.x"), and the module call "module.a.module.b" gives
// ("module.a", "module.b").
func SplitModulePath(address string) (modulePath, local string) {
	parts := strings.Split(address, ".")
	end := 0
	for end+2 < len(parts) && parts[end] == moduleKeyword {
		end += 2
	}
	return strings.Join(parts[:end], "."), strings.Join(parts[end:], ".")
}

// resolveModuleDirs records dir for modulePath and resolves the directories of its module calls.
func (r *AddressRegistry) resolveModuleDirs(scope *PlanScope, modulePath, dir string, module *ConfigModule) {
	scope.dirs[modulePath] = dir
	names := make([]string, 0, len(module.ModuleCalls))
	for name := range module.ModuleCalls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		call := module.ModuleCalls[name]
		childPath := tfaddress.Instance(modulePath, tfaddress.Block{Kind: tfaddress.KindModule, Name: name}, "")
		childDir := r.moduleCallDir(scope.index, dir, name, &call)
		if childDir == "" || call.Module == nil {
			continue
		}
		r.resolveModuleDirs(scope, childPath, childDir, call.Module)
	}
}

// moduleCallDir returns the directory a module call made from dir was read from, "" when unknown.
func (r *AddressRegistry) moduleCallDir(index *dirIndex, dir, name string, call *ConfigModuleCall) string {
	if isLocalSource(call.Source) {
		if candidate := path.Join(dir, call.Source); index.byDir[candidate] != nil {
			return candidate
		}
		return ""
	}
	if source, ok := absoluteLocalSource(call.Source); ok {
		return index.absoluteSourceDir(source)
	}
	if r.remoteResolver != nil {
		if downloaded, ok := r.remoteResolver(dir, call.Source, call.Version, name); ok {
			if candidate := path.Clean(slashPath(downloaded)); index.byDir[candidate] != nil {
				return candidate
			}
		}
	}
	if call.Module == nil || len(r.remoteRoots) == 0 {
		return ""
	}
	// Only a downloaded module can hold a non-local source's code.
	childDir, tied := r.bestDirectory(call.Module, dir, r.remoteRoots)
	if len(tied) > 0 {
		return ""
	}
	return childDir
}

// dirCandidate is a directory scored against what a module declares.
type dirCandidate struct {
	dir string
	// blocks counts the declared resources and module calls registered in dir, matched all the
	// declared addresses registered in it, variables included.
	blocks, matched int
	// literals counts the module's constant resource arguments dir's blocks agree with, calls
	// the module call sources and versions dir's module blocks agree with.
	literals, calls int
	proximity       int
	// foreign counts the addresses registered in dir that the module does not declare.
	foreign int
}

// sameContent reports whether c and o match the module's addresses, constants and module calls
// equally well.
func (c *dirCandidate) sameContent(o *dirCandidate) bool {
	return c.matched == o.matched && c.literals == o.literals && c.calls == o.calls
}

// before ranks directories as bestDirectory picks among them.
func (c *dirCandidate) before(o *dirCandidate) bool {
	switch {
	case c.matched != o.matched:
		return c.matched > o.matched
	case c.literals != o.literals:
		return c.literals > o.literals
	case c.calls != o.calls:
		return c.calls > o.calls
	case c.proximity != o.proximity:
		return c.proximity > o.proximity
	case c.foreign != o.foreign:
		return c.foreign < o.foreign
	}
	return c.dir < o.dir
}

// bestDirectory returns the directory whose registered blocks best match module (see
// ScopeForPlan), "" when no directory registers any of its resources or module calls.
// Directories rank by the declared addresses they register, then the constant arguments and the
// module call sources and versions they agree with, then their closeness to near, and last by
// the fewest addresses the module does not declare: a root can hold blocks a plan leaves out, such
// as another cloud's files. When closeness decided between directories of the same content, the
// others are returned in tied; when nothing tells the best apart, "" is returned with all of them.
// A non-empty within restricts the candidates to the directories under those roots.
func (r *AddressRegistry) bestDirectory(module *ConfigModule, near string, within []string) (dir string, tied []string) {
	var ranked []*dirCandidate
	for _, c := range r.dirCandidates(module, within) {
		if c.blocks == 0 {
			continue
		}
		registered := r.dirs.byDir[c.dir]
		c.foreign = len(registered) - c.matched
		c.literals = literalsAgreeing(module, registered)
		c.calls = callsAgreeing(module, registered)
		c.proximity = commonPathLength(c.dir+"/_", near+"/_")
		ranked = append(ranked, c)
	}
	if len(ranked) == 0 {
		return "", nil
	}
	sort.Slice(ranked, func(i, j int) bool { return ranked[i].before(ranked[j]) })
	best := ranked[0]
	if len(ranked) > 1 && best.sameContent(ranked[1]) && best.proximity == ranked[1].proximity &&
		best.foreign == ranked[1].foreign {
		for _, c := range ranked {
			if c.sameContent(best) && c.proximity == best.proximity && c.foreign == best.foreign {
				tied = append(tied, c.dir)
			}
		}
		return "", tied
	}
	for _, c := range ranked[1:] {
		if c.sameContent(best) && c.proximity != best.proximity {
			tied = append(tied, c.dir)
		}
	}
	return best.dir, tied
}

// literalsAgreeing counts the constant resource arguments and variable defaults of module that
// the blocks registered in a directory agree with, which tells copies of one root apart. An
// address registered more than once in the directory counts its best agreeing block, whatever
// order files were read in.
func literalsAgreeing(module *ConfigModule, registered map[string][]Location) int {
	agreeing := 0
	for address, literals := range module.Literals {
		best := 0
		for _, written := range effectiveLiterals(registered[address]) {
			best = max(best, agreeingLiterals(literals, written))
		}
		agreeing += best
	}
	for name, def := range module.VariableDefaults {
		for _, written := range effectiveLiterals(registered[tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindVariable, Name: name})]) {
			if written["default"] == def {
				agreeing++
				break
			}
		}
	}
	return agreeing
}

// callsAgreeing counts the module call sources, versions and constant arguments of module that
// the module blocks registered in a directory agree with, which tells apart roots calling the same
// modules at other versions or with other inputs. A call name declared more than once in the
// directory, such as in one file per cloud, counts its best agreeing block.
func callsAgreeing(module *ConfigModule, registered map[string][]Location) int {
	agreeing := 0
	for name, call := range module.ModuleCalls {
		best := 0
		for _, written := range effectiveLiterals(registered[tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindModule, Name: name})]) {
			score := agreeingLiterals(call.Literals, written)
			if call.Source != "" && written["source"] == "s:"+call.Source {
				score++
			}
			if call.Version != "" && written["version"] == "s:"+call.Version {
				score++
			}
			best = max(best, score)
		}
		agreeing += best
	}
	return agreeing
}

// effectiveLiterals returns the literals of the blocks declaring one address in a directory as
// Terraform merges them: each primary block's, with the override files' blocks (override.tf,
// *_override.tf) applied over it in lexical order, the last setting an argument winning. One map
// per primary block, as a duplicate declaration is scored on its best block; the overrides alone
// when no primary block is registered.
func effectiveLiterals(locations []Location) []map[string]string {
	var primaries []map[string]string
	var overrides []Location
	for _, location := range locations {
		if tfpath.IsOverrideFile(location.FilePath) {
			overrides = append(overrides, location)
		} else {
			primaries = append(primaries, location.Literals)
		}
	}
	if len(overrides) == 0 {
		return primaries
	}
	sort.SliceStable(overrides, func(i, j int) bool { return locationLess(overrides[i], overrides[j]) })
	if len(primaries) == 0 {
		primaries = []map[string]string{nil}
	}
	out := make([]map[string]string, len(primaries))
	for i, primary := range primaries {
		merged := make(map[string]string, len(primary))
		for name, literal := range primary {
			merged[name] = literal
		}
		for _, override := range overrides {
			for name, literal := range override.Literals {
				merged[name] = literal
			}
		}
		out[i] = merged
	}
	return out
}

// agreeingLiterals counts the literals of want that written has too.
func agreeingLiterals(want, written map[string]string) int {
	agreeing := 0
	for name, literal := range want {
		if written[name] == literal {
			agreeing++
		}
	}
	return agreeing
}

// signature returns the set of addresses module declares, relative to the module, and the subset
// of them naming blocks (resources and module calls) rather than variables.
func (m *ConfigModule) signature() (declared, blocks map[string]struct{}) {
	declared = make(map[string]struct{}, len(m.Resources)+len(m.Variables)+len(m.ModuleCalls))
	blocks = make(map[string]struct{}, len(m.Resources)+len(m.ModuleCalls))
	for _, address := range m.Resources {
		declared[tfaddress.Config(address)] = struct{}{}
		blocks[tfaddress.Config(address)] = struct{}{}
	}
	for name := range m.ModuleCalls {
		call := tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindModule, Name: name})
		declared[call] = struct{}{}
		blocks[call] = struct{}{}
	}
	for _, name := range m.Variables {
		declared[tfaddress.Addr(tfaddress.Block{Kind: tfaddress.KindVariable, Name: name})] = struct{}{}
	}
	return declared, blocks
}

// buildDirIndex groups the registered locations by directory. Callers hold r.mutex.
func (r *AddressRegistry) buildDirIndex() *dirIndex {
	index := &dirIndex{byDir: make(map[string]map[string][]Location), byAddress: make(map[string][]string)}
	// A .tf file an OpenTofu file of the same name shadows (main.tofu over main.tf) is not read by
	// the evaluation: its blocks neither score a directory nor locate a finding.
	var files []string
	for _, locations := range r.mappings {
		for i := range locations {
			files = append(files, locations[i].FilePath)
		}
	}
	shadowed := tfpath.ShadowedByTofu(files)
	index.shadowed = shadowed
	for address, locations := range r.mappings {
		for _, location := range locations {
			if _, hidden := shadowed[location.FilePath]; hidden {
				continue
			}
			dir := path.Dir(slashPath(location.FilePath))
			if index.byDir[dir] == nil {
				index.byDir[dir] = make(map[string][]Location)
			}
			if len(index.byDir[dir][address]) == 0 {
				index.byAddress[address] = append(index.byAddress[address], dir)
			}
			index.byDir[dir][address] = append(index.byDir[dir][address], location)
		}
	}
	return index
}

// underAny reports whether dir is one of roots or under one of them; true when roots is empty.
func underAny(dir string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	for _, root := range roots {
		if dir == root || strings.HasPrefix(dir, root+"/") {
			return true
		}
	}
	return false
}

// isLocalSource reports whether a module source is a local path, as Terraform reads it.
func isLocalSource(source string) bool {
	return strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../")
}

// absoluteLocalSource returns, slash-separated and cleaned, the path of a module source the HCL
// scan reads as a local directory although it does not start with ./ or ../: an absolute path,
// file:// URL included.
func absoluteLocalSource(source string) (string, bool) {
	source = slashPath(strings.TrimPrefix(strings.TrimSpace(source), "file://"))
	// A Windows absolute path starts with its drive (C:/).
	drive := len(source) >= 3 && source[1] == ':' && source[2] == '/'
	if !path.IsAbs(source) && !drive {
		return "", false
	}
	return path.Clean(source), true
}

// absoluteSourceDir returns the scanned directory an absolute module source names: the directory
// itself, or, for a path from another checkout of the repository (a build container mounting it
// elsewhere, say), the only scanned directory ending with the source's longest tail of at least two
// segments, as the HCL scan resolves it. "" when none or several do.
func (index *dirIndex) absoluteSourceDir(source string) string {
	if index.byDir[source] != nil {
		return source
	}
	segments := strings.Split(strings.TrimPrefix(source, "/"), "/")
	for n := len(segments) - 1; n >= 2; n-- {
		tail := "/" + strings.Join(segments[len(segments)-n:], "/")
		match := ""
		for dir := range index.byDir {
			if !strings.HasSuffix(dir, tail) {
				continue
			}
			if match != "" {
				return ""
			}
			match = dir
		}
		if match != "" {
			return match
		}
	}
	return ""
}

func slashPath(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

// dirCandidates scores every directory, under within when set, registering an address module
// declares.
func (r *AddressRegistry) dirCandidates(module *ConfigModule, within []string) map[string]*dirCandidate {
	declared, blocks := module.signature()
	candidates := make(map[string]*dirCandidate)
	for address := range declared {
		for _, d := range r.dirs.byAddress[address] {
			if !underAny(d, within) {
				continue
			}
			c := candidates[d]
			if c == nil {
				c = &dirCandidate{dir: d}
				candidates[d] = c
			}
			c.matched++
			if _, ok := blocks[address]; ok {
				c.blocks++
			}
		}
	}
	return candidates
}
