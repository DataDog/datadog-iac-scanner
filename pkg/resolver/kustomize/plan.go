package kustomize

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

type plannedKustomization struct {
	k       *types.Kustomization
	refused bool
	// dependencies are the local graph edges when k could not be decoded for
	// rendering.
	dependencies []string
	// inputs are the entries k loads as files outside its graph edges, as
	// written; generatedKnown is false when its generator inputs could not be
	// read.
	inputs         []fileInput
	generatedKnown bool
	// edgesKnown is false when the edges could not be read at all; every root
	// whose closure includes the node is then skipped.
	edgesKnown bool
	found      bool
}

// fileInput is an entry a kustomization loads as a file: into a
// configMapGenerator or secretGenerator when generated is set, otherwise only
// as a patch, replacement or transformer configuration.
type fileInput struct {
	entry     string
	generated bool
}

func fileInputs(fragments, generated []string) []fileInput {
	inputs := make([]fileInput, 0, len(fragments)+len(generated))
	for _, entry := range fragments {
		inputs = append(inputs, fileInput{entry: entry})
	}
	for _, entry := range generated {
		inputs = append(inputs, fileInput{entry: entry, generated: true})
	}
	return inputs
}

// Affixes are the name prefix and suffix the kustomizations from a render
// root down to one directory add, outermost first. MultiChain marks a
// directory reached through several chains, where path-dependent affixes
// have no single value.
type Affixes struct {
	Prefix     string
	Suffix     string
	MultiChain bool
}

// PlannedRoot is a kustomization directory to render on its own.
type PlannedRoot struct {
	Dir string
	// Skip is the reason the root is not rendered, empty when it is.
	Skip string
	// Closure maps each kustomization directory the root reaches to the
	// affixes applied to resources loaded there.
	Closure map[string]Affixes
	// Files holds the local entries the root's kustomizations list that are not
	// kustomizations themselves: the manifests it loads directly. A root that
	// cannot be rendered leaves them to the raw scan.
	Files map[string]struct{}
	// steps counts the nodes visited and the edges examined while planning
	// the root's closure.
	steps int
}

// Plan picks the top-level roots among dirs (kustomization directories):
// those no other one references, that are not components and that are not
// Helm charts. read returns a file's bytes and canonical maps a path to its
// symlink-free form inside the repository, refusing anything outside, so a
// dependency reached through a symlink matches the directory discovered by
// its real path. Output is sorted by directory; each root's Dir keeps the
// lexicographically smallest input path that maps to its node.
//
// A kustomization whose edges cannot be read fails only the roots that reach
// it: they come back with Skip set, and every other root is planned.
//
// Fragments are the files the graph's kustomizations load only as patches,
// replacements or transformer configurations; see fragmentInputs.
//
// Planning stops when ctx ends and returns its error with no roots: a partial
// graph cannot tell which directories are top-level, so nothing is rendered
// and every file is scanned as written. Fragments survive a stop once the
// whole graph was read, and are nil when it was not.
func Plan(ctx context.Context, dirs, chartRoots []string, read func(string) ([]byte, error),
	canonical func(string) (string, bool)) (roots []PlannedRoot, fragments map[string]struct{}, err error) {
	read, canonical = stoppable(ctx, read, canonical)
	known := make(map[string]bool, len(dirs))
	display := make(map[string]string, len(dirs))
	for _, d := range dirs {
		node, ok := canonical(d)
		if !ok {
			continue
		}
		known[node] = true
		if cur, seen := display[node]; !seen || d < cur {
			display[node] = d
		}
	}
	charts := make(map[string]bool, len(chartRoots))
	for _, c := range chartRoots {
		if node, ok := canonical(c); ok {
			charts[node] = true
		}
	}
	kusts := make(map[string]plannedKustomization, len(known))
	queue := make([]string, 0, len(known))
	for d := range known {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		kusts[d] = loadKustomization(d, read)
		queue = append(queue, d)
	}
	if err := discoverDependencies(ctx, kusts, queue, read, canonical); err != nil {
		return nil, nil, err
	}
	fragments = fragmentInputs(kusts, canonical)
	if ctx.Err() != nil {
		// A canonicalization skipped after the end could hide a resource entry.
		fragments = nil
	}
	roots, err = selectRoots(ctx, known, display, charts, kusts, canonical)
	return roots, fragments, err
}

// fragmentInputs returns the files the kustomizations of the graph load only
// as patches, replacements or transformer configurations, and none of them
// as a resource, base, component or generator input. Kustomize reads such a
// file into a transformer, never into the output. It is nil when the entries
// of a kustomization could not be read, or when a directory the scan found a
// kustomization in has none the planner may read, as when it links outside
// the repository: that one might list a file as a resource. Those other roles
// match without regard to case, so on a case-insensitive filesystem two
// spellings of one file never make it a fragment; elsewhere the fold only
// keeps more.
func fragmentInputs(kusts map[string]plannedKustomization, canonical func(string) (string, bool)) map[string]struct{} {
	fragments := map[string]struct{}{}
	kept := keptFiles{}
	for dir, node := range kusts {
		if !node.edgesKnown || !node.found || !node.generatedKnown {
			return nil
		}
		for _, entry := range node.dependencies {
			if !kept.add(dir, entry, canonical) {
				return nil
			}
		}
		for _, input := range node.inputs {
			if input.generated {
				if !kept.add(dir, input.entry, canonical) {
					return nil
				}
				continue
			}
			if !isPlainLocalPath(input.entry) {
				continue
			}
			if p, ok := canonical(filepath.Join(dir, filepath.FromSlash(input.entry))); ok && !IsKustomizationFile(filepath.Base(p)) {
				fragments[p] = struct{}{}
			}
		}
	}
	for p := range fragments {
		if kept.has(p) {
			delete(fragments, p)
		}
	}
	return fragments
}

// keptFiles holds the canonical paths, case-folded, that kustomizations list
// in a role that keeps a file out of the fragments.
type keptFiles map[string]struct{}

// add records entry, listed by the kustomization in dir, and reports false
// when the file it names cannot be known. Kustomize's file loader fetches an
// HTTP URL, reads an absolute path as is and joins anything else to dir
// before it tries the entry as a remote, so a remote-looking entry such as
// github.com/org/repo/deploy.yaml still loads a local file of that path. An
// HTTP URL is remote. A plain entry is resolved as a graph edge is; any other
// is resolved when it stays below dir, and is unknown when it leaves dir, is
// absolute or starts with file: after any git:: prefix, as a repository spec
// that clones a local repository does. None is read.
func (k keptFiles) add(dir, entry string, canonical func(string) (string, bool)) bool {
	if strings.HasPrefix(strings.TrimPrefix(strings.ToLower(entry), "git::"), "file:") {
		return false
	}
	if isRemoteFile(entry) {
		return true
	}
	p := filepath.FromSlash(entry)
	if strings.HasPrefix(entry, "/") || filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		return false
	}
	p = filepath.Join(dir, p)
	if !isPlainLocalPath(entry) && !below(dir, p) {
		return false
	}
	if c, ok := canonical(p); ok {
		k[strings.ToLower(c)] = struct{}{}
	}
	return true
}

// isRemoteFile reports whether Kustomize's file loader fetches entry over
// HTTP instead of reading a local file (IsRemoteFile in its loader).
func isRemoteFile(entry string) bool {
	u, err := url.Parse(entry)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}

// below reports whether the cleaned path p is dir or lies inside it.
func below(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (k keptFiles) has(p string) bool {
	_, ok := k[strings.ToLower(p)]
	return ok
}

// stoppable makes read and canonical do no filesystem work once ctx has ended.
// The loops over a kustomization's entries call them once per path, so this
// bounds the work after the end to the call in flight, whatever the width of
// the graph. What they return after the end is discarded with the plan.
func stoppable(ctx context.Context, read func(string) ([]byte, error),
	canonical func(string) (string, bool)) (stopRead func(string) ([]byte, error), stopCanonical func(string) (string, bool)) {
	stopRead = func(p string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return read(p)
	}
	stopCanonical = func(p string) (string, bool) {
		if ctx.Err() != nil {
			return "", false
		}
		return canonical(p)
	}
	return stopRead, stopCanonical
}

// discoverDependencies follows confined local graph edges through directories
// omitted from the scan walk. Only directories with a recognized
// kustomization file enter the graph; ordinary resource files are ignored.
func discoverDependencies(ctx context.Context, graph map[string]plannedKustomization, queue []string,
	read func(string) ([]byte, error), canonical func(string) (string, bool)) error {
	for next := 0; next < len(queue); next++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := queue[next]
		for _, child := range canonicalChildren(dir, graph[dir], canonical) {
			if _, seen := graph[child]; seen {
				continue
			}
			node := loadKustomization(child, read)
			if !node.found {
				continue
			}
			graph[child] = node
			queue = append(queue, child)
		}
	}
	return nil
}

// selectRoots keeps the kustomization directories nothing references, that
// are not components and that are not Helm charts, and plans each one.
func selectRoots(ctx context.Context, known map[string]bool, display map[string]string, charts map[string]bool,
	kusts map[string]plannedKustomization, canonical func(string) (string, bool)) ([]PlannedRoot, error) {
	referenced := referencedNodes(known, kusts, canonical)
	var out []PlannedRoot
	for node := range known {
		kustomization := kusts[node]
		if referenced[node] || charts[node] || isComponent(kustomization) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, planRoot(node, display[node], kusts, canonical))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	if err := ctx.Err(); err != nil {
		// The context ended while the last root was planned: its closure may be
		// cut short, and a skipped root is never rendered to report a timeout.
		return nil, err
	}
	return out, nil
}

func referencedNodes(known map[string]bool, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool)) map[string]bool {
	referenced := map[string]bool{}
	for dir, node := range kusts {
		for _, child := range canonicalChildren(dir, node, canonical) {
			if known[child] && child != dir {
				referenced[child] = true
			}
		}
	}
	return referenced
}

func isComponent(node plannedKustomization) bool {
	return node.k != nil && node.k.Kind == types.ComponentKind
}

func planRoot(dir, display string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool)) PlannedRoot {
	root := PlannedRoot{Dir: display, Closure: map[string]Affixes{}, Files: map[string]struct{}{}}
	if !planClosure(dir, kusts, canonical, root.Closure, root.Files, &root.steps) {
		root.Skip = ReasonPlanSkip
	}
	return root
}

// loadKustomization reads the kustomization files of dir. A file that cannot
// be read, or whose edges cannot be decoded, leaves the node with unknown
// edges; it never fails the plan.
func loadKustomization(dir string, read func(string) ([]byte, error)) plannedKustomization {
	unknown := plannedKustomization{refused: true, found: true}
	var files []plannedKustomization
	for _, n := range KustomizationFileNames {
		content, err := read(filepath.Join(dir, n))
		if err != nil {
			var readFailure *planReadError
			if errors.As(err, &readFailure) ||
				(!errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR)) {
				return unknown
			}
			continue
		}
		k, refused := decodeKustomizationForPlan(content)
		if k != nil {
			files = append(files, plannedKustomization{
				k: k, refused: refused, dependencies: kustomizationDependencies(k),
				inputs: fileInputs(kustomizationFragments(k), kustomizationGeneratorInputs(k)), generatedKnown: true,
				edgesKnown: true, found: true,
			})
			continue
		}
		dependencies, ok := decodePlanDependencies(content)
		if !ok {
			return unknown
		}
		generated, generatedKnown := decodePlanGeneratorInputs(content)
		files = append(files, plannedKustomization{
			refused: true, dependencies: dependencies, inputs: fileInputs(decodePlanFragments(content), generated),
			generatedKnown: generatedKnown, edgesKnown: true, found: true,
		})
	}
	switch len(files) {
	case 0:
		return plannedKustomization{refused: true, edgesKnown: true}
	case 1:
		return files[0]
	}
	combined := plannedKustomization{refused: true, generatedKnown: true, edgesKnown: true, found: true}
	for _, file := range files {
		combined.dependencies = append(combined.dependencies, file.dependencies...)
		combined.inputs = append(combined.inputs, file.inputs...)
		combined.generatedKnown = combined.generatedKnown && file.generatedKnown
	}
	return combined
}

func kustomizationDependencies(k *types.Kustomization) []string {
	paths := append([]string(nil), k.Resources...)
	paths = append(paths, k.Bases...) //nolint:staticcheck // legacy kustomizations still declare bases
	paths = append(paths, k.Components...)
	return paths
}

// kustomizationFragments lists the files k loads only into transformers: the
// paths of patches, patchesJson6902 and replacements, the patchesStrategicMerge
// entries that are not patch content, and configurations.
func kustomizationFragments(k *types.Kustomization) []string {
	paths := append([]string(nil), k.Configurations...)
	for _, p := range k.Patches {
		paths = append(paths, p.Path)
	}
	for _, p := range k.PatchesJson6902 { //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		paths = append(paths, p.Path)
	}
	for _, r := range k.Replacements {
		paths = append(paths, r.Path)
	}
	for _, p := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy kustomizations still declare patchesStrategicMerge
		if !IsInlinePatch(string(p)) {
			paths = append(paths, string(p))
		}
	}
	return paths
}

// kustomizationGeneratorInputs lists the files k hands to a configMapGenerator
// or secretGenerator, an entry being "path" or "key=path" as in Kustomize's
// ParseFileSource.
func kustomizationGeneratorInputs(k *types.Kustomization) []string {
	var paths []string
	for _, kind := range [...]string{configMapGeneratorID, secretGeneratorID} {
		args := generatorArgs(k, kind)
		for i := range args {
			for _, source := range args[i].FileSources {
				if _, file, found := strings.Cut(source, "="); found {
					source = file
				}
				paths = append(paths, source)
			}
		}
	}
	return paths
}

// decodePlanGeneratorInputs reads the generator inputs of a kustomization
// Kustomize refuses to decode, keys matched as decodePlanDependencies matches
// them. It reports false when they cannot be read: such a kustomization might
// embed any file.
func decodePlanGeneratorInputs(content []byte) ([]string, bool) {
	raw, err := yaml.YAMLToJSON(content)
	if err != nil {
		return nil, false
	}
	type generator struct {
		Files []string `json:"files"`
	}
	var g struct {
		ConfigMapGenerator []generator `json:"configMapGenerator"`
		SecretGenerator    []generator `json:"secretGenerator"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, false
	}
	var k types.Kustomization
	for _, c := range g.ConfigMapGenerator {
		k.ConfigMapGenerator = append(k.ConfigMapGenerator, types.ConfigMapArgs{
			GeneratorArgs: types.GeneratorArgs{KvPairSources: types.KvPairSources{FileSources: c.Files}}})
	}
	for _, s := range g.SecretGenerator {
		k.SecretGenerator = append(k.SecretGenerator, types.SecretArgs{
			GeneratorArgs: types.GeneratorArgs{KvPairSources: types.KvPairSources{FileSources: s.Files}}})
	}
	return kustomizationGeneratorInputs(&k), true
}

// decodePlanFragments reads the fragment entries of a kustomization Kustomize
// refuses to decode, keys matched as decodePlanDependencies matches them. It
// decodes on its own so a malformed patch list never hides the graph edges;
// such a list yields no fragment and its files stay in the raw scan.
func decodePlanFragments(content []byte) []string {
	raw, err := yaml.YAMLToJSON(content)
	if err != nil {
		return nil
	}
	type pathEntry struct {
		Path string `json:"path"`
	}
	var f struct {
		Patches               []pathEntry `json:"patches"`
		PatchesJSON6902       []pathEntry `json:"patchesJson6902"`
		Replacements          []pathEntry `json:"replacements"`
		PatchesStrategicMerge []string    `json:"patchesStrategicMerge"`
		Configurations        []string    `json:"configurations"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil
	}
	k := types.Kustomization{Configurations: f.Configurations}
	for _, p := range f.Patches {
		k.Patches = append(k.Patches, types.Patch{Path: p.Path})
	}
	for _, p := range f.PatchesJSON6902 {
		k.PatchesJson6902 = append(k.PatchesJson6902, types.Patch{Path: p.Path}) //nolint:staticcheck // legacy field
	}
	for _, r := range f.Replacements {
		k.Replacements = append(k.Replacements, types.ReplacementField{Path: r.Path})
	}
	for _, p := range f.PatchesStrategicMerge {
		k.PatchesStrategicMerge = append(k.PatchesStrategicMerge, types.PatchStrategicMerge(p)) //nolint:staticcheck // legacy field
	}
	return kustomizationFragments(&k)
}

// decodePlanDependencies reads the local graph edges of a kustomization that
// Kustomize refuses to decode, as Kustomize reads keys: YAML to JSON, then
// encoding/json, so keys match without regard to case and the last of
// duplicate keys wins. Unlike Kustomize it ignores unknown fields, so a
// rejected parent still keeps its valid local children out of standalone
// rendering. Rendering itself remains strict.
func decodePlanDependencies(content []byte) ([]string, bool) {
	raw, err := yaml.YAMLToJSON(content)
	if err != nil {
		return nil, false
	}
	var dependencies struct {
		Resources  []string `json:"resources"`
		Bases      []string `json:"bases"`
		Components []string `json:"components"`
	}
	if err := json.Unmarshal(raw, &dependencies); err != nil {
		return nil, false
	}
	paths := append([]string(nil), dependencies.Resources...)
	paths = append(paths, dependencies.Bases...)
	paths = append(paths, dependencies.Components...)
	return paths, true
}

// canonicalChildren lists the entries a kustomization references, as paths
// canonicalized inside the repository: entries that escape it are dropped.
func canonicalChildren(dir string, node plannedKustomization, canonical func(string) (string, bool)) []string {
	entries := node.dependencies
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !isPlainLocalPath(entry) {
			continue
		}
		if node, ok := canonical(filepath.Join(dir, filepath.FromSlash(entry))); ok {
			out = append(out, node)
		}
	}
	return out
}

// planClosure records the directories dir reaches with their affixes,
// visiting each directory once so a converging graph costs nodes plus edges,
// not once per path. It reports false on a refused kustomization, one with
// unknown edges, or a cycle.
// A directory reached through several chains, or below one, is marked
// MultiChain with empty affixes: the affixes are path-dependent and unknown,
// so attribution must fail closed instead of using one arbitrary chain.
func planClosure(dir string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool), closure map[string]Affixes, files map[string]struct{}, steps *int) bool {
	planner := closurePlanner{
		kusts: kusts, canonical: canonical,
		closure: closure, files: files, steps: steps,
		state: make(map[string]uint8), edges: make(map[string][]string),
	}
	if !planner.walk(dir, Affixes{}) {
		return false
	}
	planner.markMultiChain(dir)
	return true
}

type closurePlanner struct {
	kusts     map[string]plannedKustomization
	canonical func(string) (string, bool)
	closure   map[string]Affixes
	files     map[string]struct{}
	steps     *int
	state     map[string]uint8 // 1 visiting, 2 done
	postorder []string
	edges     map[string][]string
}

func (p *closurePlanner) walk(dir string, outer Affixes) bool {
	switch p.state[dir] {
	case 1:
		return false
	case 2:
		return true
	}
	*p.steps++
	node := p.kusts[dir]
	p.state[dir] = 1
	affixes := outer
	if node.k != nil {
		affixes = Affixes{Prefix: outer.Prefix + node.k.NamePrefix, Suffix: node.k.NameSuffix + outer.Suffix}
		p.closure[dir] = affixes
	}
	kids := canonicalChildren(dir, node, p.canonical)
	*p.steps += len(kids)
	valid := !node.refused && node.k != nil && node.edgesKnown
	for _, child := range kids {
		if _, reachable := p.kusts[child]; !reachable {
			p.files[child] = struct{}{}
			continue
		}
		p.edges[dir] = append(p.edges[dir], child)
		if !p.walk(child, affixes) {
			valid = false
		}
	}
	p.state[dir] = 2
	p.postorder = append(p.postorder, dir)
	return valid
}

func (p *closurePlanner) markMultiChain(root string) {
	// Count the paths from the root to every directory over the recorded
	// edges, in reverse post-order (root first), capped at 2: two or more
	// paths mean the directory is multi-chain, and so is everything below it.
	paths := make(map[string]uint8, len(p.postorder))
	paths[root] = 1
	for i := len(p.postorder) - 1; i >= 0; i-- {
		d := p.postorder[i]
		for _, child := range p.edges[d] {
			if paths[d] > 0 {
				if paths[d]+paths[child] >= 2 {
					paths[child] = 2
				} else {
					paths[child] += paths[d]
				}
			}
		}
	}
	for dir, n := range paths {
		if n >= 2 {
			a := p.closure[dir]
			a.Prefix, a.Suffix, a.MultiChain = "", "", true
			p.closure[dir] = a
		}
	}
}
