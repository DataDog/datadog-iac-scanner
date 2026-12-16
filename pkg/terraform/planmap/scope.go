/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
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
	// scalar, by name, as registry.JSONLiteral writes them.
	VariableDefaults map[string]string
	// Literals holds, by resource address, the arguments the plan's configuration sets to a
	// constant scalar, as registry.JSONLiteral writes them.
	Literals map[string]map[string]string
}

// ConfigModuleCall is a module call of a ConfigModule.
type ConfigModuleCall struct {
	// Source is the call's source as written, e.g. "./modules/vpc" or a registry address.
	Source string
	// Version is the call's version constraint as written, "" when it has none.
	Version string
	// Literals holds the call's arguments the plan's configuration sets to a constant scalar, as
	// registry.JSONLiteral writes them.
	Literals map[string]string
	// Module is what the called module declares; nil when the plan does not say.
	Module *ConfigModule
}

// RemoteModuleResolver returns the directory a non-local module call, made from callerDir with
// source, version and call name as written, was downloaded to by the scan.
type RemoteModuleResolver func(callerDir, source, version, name string) (string, bool)

// ConfigSelector returns the configuration files the evaluation reads in dir, a slash-separated
// directory, as paths joined to it; ok is false when it cannot tell. A file it leaves out, such as
// a .tf file an OpenTofu file of the same name shadows, is not read: its blocks neither score a
// directory nor locate a finding.
type ConfigSelector func(dir string) (files []string, ok bool)

// PlanScope maps the addresses of one plan to the HCL blocks that declare them, knowing which
// directory each module of the plan, the root included, was read from.
type PlanScope struct {
	mapper   *Mapper
	planPath string
	// index is the directory index the scope was resolved against.
	index *dirIndex
	// dirs maps a normalized module path ("" for the root, "module.a.module.b") to its directory.
	dirs map[string]string
	// modules maps a module path of dirs to what the plan says the module declares.
	modules map[string]*ConfigModule
	// Strategy is how the root was resolved, one of the ScopeStrategy constants.
	Strategy string
	memo     sync.Map
}

// dirIndex groups the registered locations by the directory of their file.
type dirIndex struct {
	// mappings are the registered locations by address, the index was built from.
	mappings map[string][]registry.Location
	// byDir maps a directory to the addresses registered in it.
	byDir map[string]map[string][]registry.Location
	// byAddress maps an address to the directories registering it.
	byAddress map[string][]string
	// shadowed holds the registered files the evaluation does not read (see ConfigSelector).
	shadowed map[string]struct{}
	// downloaded holds the directories of modules the scan downloaded, outside the scanned code.
	downloaded map[string]bool
}

// ScopeForPlan resolves which directory each module of a plan was read from, once per plan file.
// root builds what the plan's root module declares; it is only called the first time.
//
// A directory holds a Terraform module, so the root module is the directory of the scanned code
// (a downloaded module is never a root) whose registered blocks best match what the plan's root
// module declares: the most declared addresses found
// (at least one resource or module call), then the most constant arguments and module call
// sources and versions agreeing, then the directory closest to the plan file, then the fewest
// registered addresses the plan does not declare. When that leaves several directories, no
// root is taken. A module called with a local source is the directory that source points to, one
// called with another source the directory the scan downloaded it to, else the best match by
// content among the downloaded modules. This does not depend on where the plan file sits, so
// plans kept apart from their root (a shared plans directory, or a plan received without its
// checkout layout) still resolve.
func (m *Mapper) ScopeForPlan(planPath string, root func() *ConfigModule) *PlanScope {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if version := m.registry.Version(); m.index == nil || version != m.version {
		// Built once the scan has parsed its files, and again only when blocks were registered
		// since.
		mappings, version := m.registry.Snapshot()
		m.index, m.version, m.scopes = m.buildDirIndex(mappings), version, nil
	}
	if scope, ok := m.scopes[planPath]; ok {
		return scope
	}
	scope := &PlanScope{
		mapper: m, planPath: planPath, index: m.index, dirs: make(map[string]string), modules: make(map[string]*ConfigModule),
		Strategy: ScopeStrategyProximity,
	}
	var tied []string
	if module := root(); module != nil {
		var dir string
		dir, tied = m.index.bestDirectory(module, path.Dir(slashPath(planPath)), false)
		switch {
		case dir != "" && len(tied) == 0:
			scope.Strategy = ScopeStrategyContent
			m.resolveModuleDirs(scope, "", dir, module)
		case dir != "":
			scope.Strategy = ScopeStrategyContentProximity
			m.resolveModuleDirs(scope, "", dir, module)
		case len(tied) > 0:
			scope.Strategy = ScopeStrategyAmbiguous
		}
	}
	if m.scopes == nil {
		m.scopes = make(map[string]*PlanScope)
	}
	m.scopes[planPath] = scope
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

// Downloaded reports whether filePath is in a module the scan downloaded, outside the scanned
// code.
func (s *PlanScope) Downloaded(filePath string) bool {
	return s.mapper.external(filePath)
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
func (s *PlanScope) Lookup(address string) (registry.Location, bool) {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	if dir, ok := s.dirs[modulePath]; ok {
		if locations := s.index.byDir[dir][local]; len(locations) > 0 {
			return chooseBestLocation(locations, s.planPath), true
		}
		return registry.Location{}, false
	}
	if s.Strategy != ScopeStrategyProximity {
		// The root is known, or tied between directories that may each declare a part of the
		// plan: an address of a module it does not resolve is not guessed.
		return registry.Location{}, false
	}
	return s.index.lookupClosest(address, s.planPath)
}

// Declarations returns every block declaring address in the directory of the module that
// declares it (a primary file's block and the override files' blocks merged into it, say), nil
// when that module's directory is unknown.
func (s *PlanScope) Declarations(address string) []registry.Location {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	dir, ok := s.dirs[modulePath]
	if !ok {
		return nil
	}
	return slices.Clone(s.index.byDir[dir][local])
}

// planLiterals returns the constant scalars the plan's configuration gives the block declaring
// address, as the registry writes a block's literals: a resource's or data source's constant
// arguments, a module call's with its source and version, a variable's default. Nil when the
// plan's configuration records none, or does not hold the module declaring address.
func (s *PlanScope) planLiterals(address string) map[string]string {
	modulePath, local := SplitModulePath(tfaddress.Config(address))
	module := s.modules[modulePath]
	if module == nil {
		return nil
	}
	kind, name, _ := strings.Cut(local, ".")
	switch kind {
	case tfaddress.KindModule:
		call, ok := module.ModuleCalls[name]
		if !ok {
			return nil
		}
		literals := maps.Clone(call.Literals)
		if literals == nil {
			literals = make(map[string]string, 2)
		}
		if call.Source != "" {
			literals["source"] = "s:" + call.Source
		}
		if call.Version != "" {
			literals["version"] = "s:" + call.Version
		}
		return literals
	case "var":
		if def, ok := module.VariableDefaults[name]; ok {
			return map[string]string{"default": def}
		}
		return nil
	default:
		return module.Literals[local]
	}
}

// lookupClosest returns the location of address closest to scopeFilePath, without a tie-break: a
// location is only returned when no other one is as close.
func (index *dirIndex) lookupClosest(address, scopeFilePath string) (registry.Location, bool) {
	var locations []registry.Location
	for _, location := range index.mappings[tfaddress.Config(address)] {
		if _, hidden := index.shadowed[location.FilePath]; !hidden {
			locations = append(locations, location)
		}
	}
	if len(locations) == 0 {
		return registry.Location{}, false
	}
	best := chooseBestLocation(locations, scopeFilePath)
	bestScore := commonPathLength(best.FilePath, scopeFilePath)
	for _, location := range locations {
		if !samePlace(&location, &best) && commonPathLength(location.FilePath, scopeFilePath) == bestScore {
			return registry.Location{}, false
		}
	}
	return best, true
}

// samePlace reports whether l and o locate the same block.
func samePlace(l, o *registry.Location) bool {
	return l.FilePath == o.FilePath && l.Line == o.Line && l.Column == o.Column
}

// chooseBestLocation selects the best location from multiple candidates based on scope.
// Prefers locations in the same directory as scopeFilePath, then closest common ancestor.
//
// scopeFilePath is frequently the tfplan JSON file's own path, not an HCL file - it has no
// necessary relationship to any candidate's Terraform root (e.g. a plan under a shared plans/
// directory is equidistant from sibling roots env/a and env/b). When that leaves two or more
// candidates tied for the top score, path-based scoring has no further signal to offer, so ties
// are broken deterministically (lexicographically smallest FilePath, then Line) rather than by
// insertion order, which depends on goroutine scheduling during concurrent parsing and would
// otherwise make the choice vary between runs on identical input.
func chooseBestLocation(locations []registry.Location, scopeFilePath string) registry.Location {
	if len(locations) == 0 {
		return registry.Location{}
	}
	if len(locations) == 1 {
		return locations[0]
	}

	// Strategy: Choose the location with the longest common path prefix with scope.
	// This prefers files in the same directory over files in different directories.

	bestLocation := locations[0]
	bestScore := commonPathLength(bestLocation.FilePath, scopeFilePath)

	for _, loc := range locations[1:] {
		score := commonPathLength(loc.FilePath, scopeFilePath)
		if score > bestScore || (score == bestScore && registry.LocationLess(loc, bestLocation)) {
			bestScore = score
			bestLocation = loc
		}
	}

	return bestLocation
}

// commonPathLength scores how well path1's directory matches path2's (the scope file), comparing
// whole path segments rather than raw characters. This keeps a file's own directory ranked above
// a sibling directory whose name happens to share a character prefix with the scope file's name
// (e.g. scope "/project/plan.tfplan.json" must not outscore "/project/main.tf" against
// "/project/plan/resource.tf" just because "plan" is a literal substring of the scope).
// An exact directory match always outranks a partial prefix match, even a deep one: matching all
// of a shorter path's components against a longer path's leading components (a parent/child
// directory relationship) is still a worse match than the two directories being identical.
// Only the directory is compared; the filename itself doesn't participate in disambiguation.
func commonPathLength(path1, path2 string) int {
	dir1 := cleanDir(path1)
	dir2 := cleanDir(path2)

	if dir1 == dir2 {
		// +1 so an exact match at depth N always beats a prefix match of depth N,
		// which can score at most N (see the loop below).
		return len(strings.Split(dir1, "/")) + 1
	}

	parts1 := strings.Split(dir1, "/")
	parts2 := strings.Split(dir2, "/")
	minLen := min(len(parts2), len(parts1))

	common := 0
	for i := 0; i < minLen; i++ {
		if parts1[i] != parts2[i] {
			break
		}
		common++
	}

	return common
}

// Proximity is how close the directory dir is to near, another directory, both
// slash paths: the root of a plan is the directory closest to the plan file of
// those that match it equally (bestDirectory).
func Proximity(dir, near string) int {
	return commonPathLength(dir+"/_", near+"/_")
}

// cleanDir returns the directory portion of filePath, with backslashes normalized to forward
// slashes and no trailing slash.
func cleanDir(filePath string) string {
	filePath = strings.ReplaceAll(filePath, "\\", "/")
	dir := filePath[:strings.LastIndex(filePath, "/")+1]
	return strings.TrimSuffix(dir, "/")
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

// resolveModuleDirs records dir and module for modulePath and resolves the directories of its
// module calls.
func (m *Mapper) resolveModuleDirs(scope *PlanScope, modulePath, dir string, module *ConfigModule) {
	scope.dirs[modulePath] = dir
	scope.modules[modulePath] = module
	names := make([]string, 0, len(module.ModuleCalls))
	for name := range module.ModuleCalls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		call := module.ModuleCalls[name]
		childPath := tfaddress.Instance(modulePath, tfaddress.Block{Kind: tfaddress.KindModule, Name: name}, "")
		childDir := m.moduleCallDir(scope.index, dir, name, &call)
		if childDir == "" || call.Module == nil {
			continue
		}
		m.resolveModuleDirs(scope, childPath, childDir, call.Module)
	}
}

// moduleCallDir returns the directory a module call made from dir was read from, "" when unknown.
func (m *Mapper) moduleCallDir(index *dirIndex, dir, name string, call *ConfigModuleCall) string {
	if isLocalSource(call.Source) {
		if candidate := path.Join(dir, call.Source); index.byDir[candidate] != nil {
			return candidate
		}
		return ""
	}
	if source, ok := absoluteLocalSource(call.Source); ok {
		return index.absoluteSourceDir(source)
	}
	if m.remoteModule != nil {
		if downloaded, ok := m.remoteModule(dir, call.Source, call.Version, name); ok {
			if candidate := path.Clean(slashPath(downloaded)); index.byDir[candidate] != nil {
				return candidate
			}
		}
	}
	if call.Module == nil || len(index.downloaded) == 0 {
		return ""
	}
	// Only a downloaded module can hold a non-local source's code.
	childDir, tied := index.bestDirectory(call.Module, dir, true)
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
// downloaded restricts the candidates to the modules the scan downloaded, else to the scanned code.
func (index *dirIndex) bestDirectory(module *ConfigModule, near string, downloaded bool) (dir string, tied []string) {
	var ranked []*dirCandidate
	for _, c := range index.dirCandidates(module, downloaded) {
		if c.blocks == 0 {
			continue
		}
		registered := index.byDir[c.dir]
		c.foreign = len(registered) - c.matched
		c.literals = literalsAgreeing(module, registered)
		c.calls = callsAgreeing(module, registered)
		c.proximity = Proximity(c.dir, near)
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
func literalsAgreeing(module *ConfigModule, registered map[string][]registry.Location) int {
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
func callsAgreeing(module *ConfigModule, registered map[string][]registry.Location) int {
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
func effectiveLiterals(locations []registry.Location) []map[string]string {
	ordered := tfpath.OrderOverrideLast(locations, func(l registry.Location) string { return l.FilePath })
	firstOverride := slices.IndexFunc(ordered, func(l registry.Location) bool { return tfpath.IsOverrideFile(l.FilePath) })
	if firstOverride < 0 {
		firstOverride = len(ordered)
	}
	primaries := make([]map[string]string, 0, firstOverride)
	for _, location := range ordered[:firstOverride] {
		primaries = append(primaries, location.Literals)
	}
	overrides := ordered[firstOverride:]
	if len(overrides) == 0 {
		return primaries
	}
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

// buildDirIndex groups the registered locations mappings holds by directory. Callers hold
// m.mutex.
func (m *Mapper) buildDirIndex(mappings map[string][]registry.Location) *dirIndex {
	index := &dirIndex{
		mappings: mappings, byDir: make(map[string]map[string][]registry.Location), byAddress: make(map[string][]string),
		downloaded: make(map[string]bool),
	}
	shadowed := m.unreadFiles(mappings)
	index.shadowed = shadowed
	for address, locations := range mappings {
		for _, location := range locations {
			if _, hidden := shadowed[location.FilePath]; hidden {
				continue
			}
			dir := path.Dir(slashPath(location.FilePath))
			if index.byDir[dir] == nil {
				index.byDir[dir] = make(map[string][]registry.Location)
				// A directory's files are all in a downloaded module or none is.
				index.downloaded[dir] = m.external(location.FilePath)
			}
			if len(index.byDir[dir][address]) == 0 {
				index.byAddress[address] = append(index.byAddress[address], dir)
			}
			index.byDir[dir][address] = append(index.byDir[dir][address], location)
		}
	}
	for dir, downloaded := range index.downloaded {
		if !downloaded {
			delete(index.downloaded, dir)
		}
	}
	return index
}

// external reports whether filePath is in a module the scan downloaded, outside the scanned code.
func (m *Mapper) external(filePath string) bool {
	return m.isExternal != nil && m.isExternal(filePath)
}

// unreadFiles returns the registered configuration files the evaluation does not read, by
// FilePath, nil without a ConfigSelector. A directory the selector cannot tell about keeps all its
// files.
func (m *Mapper) unreadFiles(mappings map[string][]registry.Location) map[string]struct{} {
	if m.configFiles == nil {
		return nil
	}
	byDir := make(map[string]map[string]struct{})
	for _, locations := range mappings {
		for i := range locations {
			file := locations[i].FilePath
			dir := path.Dir(slashPath(file))
			if byDir[dir] == nil {
				byDir[dir] = make(map[string]struct{})
			}
			byDir[dir][file] = struct{}{}
		}
	}
	var unread map[string]struct{}
	for dir, files := range byDir {
		selected, ok := m.configFiles(dir)
		if !ok {
			continue
		}
		read := make(map[string]struct{}, len(selected))
		for _, file := range selected {
			read[slashPath(file)] = struct{}{}
		}
		for file := range files {
			if _, ok := read[slashPath(file)]; ok || !tfpath.IsConfig(file) {
				continue
			}
			if unread == nil {
				unread = make(map[string]struct{})
			}
			unread[file] = struct{}{}
		}
	}
	return unread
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

// samePath reports whether a and b name the same file, whatever separators each uses: tfeval joins
// file names with the OS separator, while registered locations may use either.
func samePath(a, b string) bool {
	return a != "" && path.Clean(slashPath(a)) == path.Clean(slashPath(b))
}

// dirCandidates scores every directory registering an address module declares, among the
// downloaded modules or the scanned code as downloaded tells.
func (index *dirIndex) dirCandidates(module *ConfigModule, downloaded bool) map[string]*dirCandidate {
	declared, blocks := module.signature()
	candidates := make(map[string]*dirCandidate)
	for address := range declared {
		for _, d := range index.byAddress[address] {
			if index.downloaded[d] != downloaded {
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
