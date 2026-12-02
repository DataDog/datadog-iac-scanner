package kustomize

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

type plannedKustomization struct {
	k       *types.Kustomization
	refused bool
	// dependencies are the local graph edges when k could not be decoded for
	// rendering.
	dependencies []string
	// edgesKnown is false when the edges could not be read at all; every root
	// whose closure includes the node is then skipped.
	edgesKnown bool
	found      bool
	// unparsable is set for a kustomization that is not even YAML: its edges
	// are unknown to the planner, but Kustomize can load nothing through it.
	unparsable bool
	// inputs are the strings the kustomization holds anywhere (paths of
	// resources, patches, replacements, generator files, plugins, ...): any
	// of them may name a file the build consumes.
	inputs []string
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
	// Deployed is set for a directory planned as an Argo CD Application or a
	// Flux Kustomization deploys it, with its kustomization amended.
	Deployed *Deployment
	// Fallback marks a deployment of a directory that is a root of the scan:
	// it is rendered only when that root renders nothing, the directory being
	// scanned as that root alone otherwise.
	Fallback bool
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

// Deployed finds what the in-repo Argo CD and Flux objects build. Find reads
// the repository through the files it is given, Files made to stop with the
// plan, and takes a test for the declaration files that are read as they are.
type Deployed struct {
	Find  func(files RepoFiles, plain func(string) bool) []Deployment
	Files RepoFiles
}

// Plan picks the top-level roots among dirs (kustomization directories):
// those no other one references, that are not components and that are not
// Helm charts. deployed, when set, returns what an in-repo Argo CD or Flux
// object builds, given a test for the declaration files that are read as they
// are; a directory another kustomization references, or a root that cannot be
// planned as it is on disk, is planned as it is deployed, with the kustomization
// the tool builds. Components and Helm charts do not render on
// their own and are never planned. read returns a file's bytes and canonical
// maps a path to its symlink-free form inside the repository, refusing
// anything outside, so a dependency reached through a symlink matches the
// directory discovered by its real path.
// Output is sorted by directory; each root's Dir keeps the lexicographically
// smallest input path that maps to its node.
//
// A kustomization whose edges cannot be read fails only the roots that reach
// it: they come back with Skip set, and every other root is planned.
//
// Planning stops when ctx ends and returns its error with no roots: a partial
// graph cannot tell which directories are top-level, so nothing is rendered
// and every file is scanned as written.
func Plan(ctx context.Context, dirs, chartRoots []string, deployed *Deployed,
	read func(string) ([]byte, error), canonical func(string) (string, bool)) ([]PlannedRoot, error) {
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
			return nil, err
		}
		kusts[d] = loadKustomization(d, read)
		queue = append(queue, d)
	}
	if err := discoverDependencies(ctx, kusts, queue, read, canonical); err != nil {
		return nil, err
	}
	referenced := referencedNodes(known, kusts, canonical)
	roots, err := selectRoots(ctx, known, display, charts, kusts, canonical, referenced)
	if err != nil {
		return nil, err
	}
	if deployed == nil {
		return roots, nil
	}
	return planDiscovered(ctx, deployed, roots, known, display, charts, kusts, read, canonical)
}

// planDiscovered adds to roots the deployed roots discovery finds. Discovery
// has a share of what is left of the budget: declarations the scanned
// repository multiplies may cost it its deployed roots, never the roots planned
// already, nor the renders their time.
func planDiscovered(ctx context.Context, deployed *Deployed, roots []PlannedRoot, known map[string]bool,
	display map[string]string, charts map[string]bool, kusts map[string]plannedKustomization,
	read func(string) ([]byte, error), canonical func(string) (string, bool)) ([]PlannedRoot, error) {
	discoveryCtx, cancel := discoveryContext(ctx)
	defer cancel()
	files := stoppableFiles(discoveryCtx, deployed.Files)
	// Telling which declarations are read as they are is discovery's work too.
	discoveryRead, discoveryCanonical := stoppable(discoveryCtx, read, canonical)
	found := deployed.Find(files, plainDeclaration(kusts, discoveryRead, discoveryCanonical))
	// What a deployment adds to the graph is read within discovery's budget,
	// never the renders' cache.
	more, err := planDeployments(discoveryCtx, found, roots, known, display, charts, kusts, files, canonical)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil || discoveryCtx.Err() != nil {
		// The declarations may have been read short: keep the plain roots alone.
		return roots, nil
	}
	roots = append(roots, more...)
	// A directory's own root stays ahead of how it is deployed.
	sort.SliceStable(roots, func(i, j int) bool { return roots[i].Dir < roots[j].Dir })
	return roots, nil
}

// planDeployments plans each deployment as a root of its own with the
// kustomization it is built with. One of a directory that is a root of the
// scan is a fallback, rendered only if that root renders nothing.
func planDeployments(ctx context.Context, deployments []Deployment, roots []PlannedRoot, known map[string]bool,
	display map[string]string, charts map[string]bool, kusts map[string]plannedKustomization,
	files RepoFiles, canonical func(string) (string, bool)) ([]PlannedRoot, error) {
	scanRoots := make(map[string]bool, len(roots))
	for i := range roots {
		if n, ok := canonical(roots[i].Dir); ok {
			scanRoots[n] = true
		}
	}
	read := files.Read
	var out []PlannedRoot
	for i := range deployments {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		d := deployments[i]
		node, ok := canonical(d.Dir)
		if !ok || !known[node] || charts[node] || !deployable(&d, kusts[node]) {
			continue
		}
		restore, ok, err := amendGraph(ctx, &d, node, kusts, read, canonical)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		root := planRoot(node, display[node], kusts, canonical)
		if d.Flux && files.Artifact != nil {
			root, err = planInArtifact(ctx, &root, node, display[node], kusts, files.Artifact.Hidden(d.SourceIgnore), read, canonical)
		}
		restore()
		if err != nil {
			return nil, err
		}
		root.Deployed = &d
		// A directory that is a root of the scan is scanned as such: its
		// deployed variants are rendered only when the root renders nothing,
		// which may be known at render time alone.
		root.Fallback = scanRoots[node]
		out = append(out, root)
	}
	return out, nil
}

// deployable reports whether d can be rendered from base, the kustomization of
// its directory on disk: not a component, and, when base cannot be rendered,
// with the kustomization the tool writes, which is held to the same rules
// (Flux picks its file from the artifact).
func deployable(d *Deployment, base plannedKustomization) bool {
	unusable := base.k == nil || base.refused
	return !isComponent(base) && (!unusable || len(d.Edits.Kustomization) > 0)
}

// planInArtifact plans a Flux deployment's root again from what its artifact
// holds when the artifact changes one of the kustomizations the root reaches
// (a file it leaves out, of two names, or a whole directory): the render reads
// through the artifact, and the plan must be of the same files. Only then is
// the graph copied.
func planInArtifact(ctx context.Context, root *PlannedRoot, node, display string, kusts map[string]plannedKustomization,
	hidden func(string, bool) bool, read func(string) ([]byte, error), canonical func(string) (string, bool)) (PlannedRoot, error) {
	artifactRead := func(p string) ([]byte, error) {
		if hidden(p, false) {
			return nil, fs.ErrNotExist
		}
		return read(p)
	}
	// The kustomizations the root reaches in the graph, whether the plan of it
	// got to them or stopped at one Kustomize refuses on disk.
	var changed []string
	seen := map[string]bool{node: true}
	queue := []string{node}
	for next := 0; next < len(queue); next++ {
		if err := ctx.Err(); err != nil {
			return PlannedRoot{}, err
		}
		dir := queue[next]
		if dir != node && artifactChangesKustomization(dir, hidden, read) {
			changed = append(changed, dir)
		}
		for _, child := range canonicalChildren(dir, kusts[dir], canonical) {
			if _, inGraph := kusts[child]; inGraph && !seen[child] {
				seen[child] = true
				queue = append(queue, child)
			}
		}
	}
	if len(changed) == 0 {
		return *root, nil
	}
	graph := maps.Clone(kusts)
	for _, dir := range changed {
		if loaded := loadKustomization(dir, artifactRead); loaded.found {
			graph[dir] = loaded
		} else {
			delete(graph, dir)
		}
	}
	if err := discoverDependencies(ctx, graph, changed, artifactRead, canonical); err != nil {
		return PlannedRoot{}, err
	}
	return planRoot(node, display, graph, canonical), nil
}

// artifactChangesKustomization reports whether the artifact leaves out one of
// the kustomization files dir holds on disk.
func artifactChangesKustomization(dir string, hidden func(string, bool) bool, read func(string) ([]byte, error)) bool {
	for _, n := range KustomizationFileNames {
		p := filepath.Join(dir, n)
		if _, err := read(p); err == nil && hidden(p, false) {
			return true
		}
	}
	return false
}

// amendGraph replaces, in kusts, the kustomization of a deployment's directory
// with the one the tool builds, and discovers what it adds; restore puts the
// one on disk back. The graph is shared, not copied, so planning stays linear
// in the deployments: what discovery adds are directories on disk, the same
// for every root. It reports false when that kustomization cannot be read.
func amendGraph(ctx context.Context, d *Deployment, node string, kusts map[string]plannedKustomization,
	read func(string) ([]byte, error), canonical func(string) (string, bool)) (restore func(), ok bool, err error) {
	amended, err := d.Edits.kustomization()
	if err != nil {
		return nil, false, nil
	}
	if amended == nil {
		return func() {}, true, nil
	}
	onDisk := kusts[node]
	restore = func() { kusts[node] = onDisk }
	kusts[node] = plannedKustomization{
		k: amended, refused: validateKustomization(amended) != nil,
		dependencies: kustomizationDependencies(amended), edgesKnown: true, found: true,
	}
	if err := discoverDependencies(ctx, kusts, []string{node}, read, canonical); err != nil {
		restore()
		return nil, false, err
	}
	return restore, true, nil
}

// plainDeclaration returns a test for the files Argo CD and Flux read as they
// are: no kustomization of the repository loads the file as a resource, where
// a patch or a prefix could rewrite it, and the directory it sits in holds no
// kustomization, whose build would transform or skip it. A graph with a
// kustomization whose edges are unknown proves nothing about any file, unless
// that file is not YAML at all, which loads nothing.
func plainDeclaration(kusts map[string]plannedKustomization, read func(string) ([]byte, error),
	canonical func(string) (string, bool)) func(string) bool {
	consumed := map[string]bool{}
	known := true
	for dir, node := range kusts {
		if node.unparsable {
			// Not YAML: it loads no file, a declaration included.
			continue
		}
		if !node.edgesKnown {
			known = false
			continue
		}
		for _, child := range canonicalChildren(dir, node, canonical) {
			consumed[child] = true
		}
		for _, spelling := range nodeInputPaths(node) {
			if !isPlainLocalPath(spelling) {
				continue
			}
			if abs, ok := canonical(filepath.Join(dir, filepath.FromSlash(spelling))); ok {
				consumed[abs] = true
			}
		}
	}
	return func(path string) bool {
		abs, ok := canonical(path)
		return ok && known && !consumed[abs] && !loadKustomization(filepath.Dir(abs), read).found
	}
}

// nodeInputPaths are the strings of a kustomization that may name a file it
// reads: every string as written, and the path of a generator file entry
// written key=path. A literal is a value, whatever it holds. A kustomization
// that cannot be decoded may hold such an entry anywhere, so each of its
// strings is read both ways.
func nodeInputPaths(node plannedKustomization) []string {
	paths := append([]string(nil), node.inputs...)
	if node.k == nil {
		for _, input := range node.inputs {
			if _, keyed, ok := strings.Cut(input, "="); ok {
				paths = append(paths, keyed)
			}
		}
		return paths
	}
	var generators []types.GeneratorArgs
	for i := range node.k.ConfigMapGenerator {
		generators = append(generators, node.k.ConfigMapGenerator[i].GeneratorArgs)
	}
	for i := range node.k.SecretGenerator {
		generators = append(generators, node.k.SecretGenerator[i].GeneratorArgs)
	}
	for i := range generators {
		for _, f := range generators[i].FileSources {
			if _, keyed, ok := strings.Cut(f, "="); ok {
				paths = append(paths, keyed)
			}
		}
	}
	return paths
}

// discoveryShare is the part of the time left to the plan that discovery may
// take.
const discoveryShare = 4

// discoveryContext is ctx bounded to discovery's share of the time it has
// left; without a deadline it is ctx.
func discoveryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, time.Now().Add(time.Until(deadline)/discoveryShare))
}

// stoppableFiles makes the discovery reads stop with the plan, as stoppable
// does for the planner's.
func stoppableFiles(ctx context.Context, files RepoFiles) RepoFiles {
	read := files.Read
	exists := files.Exists
	glob := files.Glob
	return RepoFiles{
		// The artifact's walks started by discovery end with it too.
		Artifact: files.Artifact.Within(ctx),
		Glob: func(p string) ([]string, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if glob == nil {
				return nil, fs.ErrNotExist
			}
			return glob(p)
		},
		Read: func(p string) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return read(p)
		},
		Exists: func(p string) bool {
			return ctx.Err() == nil && exists != nil && exists(p)
		},
	}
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
	kusts map[string]plannedKustomization, canonical func(string) (string, bool), referenced map[string]bool) ([]PlannedRoot, error) {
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
				k: k, refused: refused, dependencies: kustomizationDependencies(k), edgesKnown: true, found: true,
				inputs: contentStrings(content),
			})
			continue
		}
		dependencies, ok := decodePlanDependencies(content)
		if !ok {
			if _, err := yaml.YAMLToJSON(content); err != nil {
				return plannedKustomization{refused: true, found: true, unparsable: true}
			}
			return unknown
		}
		files = append(files, plannedKustomization{
			refused: true, dependencies: dependencies, edgesKnown: true, found: true, inputs: contentStrings(content),
		})
	}
	switch len(files) {
	case 0:
		return plannedKustomization{refused: true, edgesKnown: true}
	case 1:
		return files[0]
	}
	combined := plannedKustomization{refused: true, edgesKnown: true, found: true}
	for _, file := range files {
		combined.dependencies = append(combined.dependencies, file.dependencies...)
		combined.inputs = append(combined.inputs, file.inputs...)
	}
	return combined
}

// contentStrings returns every string of a YAML document. A kustomization that
// cannot be decoded for rendering still says which files it names.
func contentStrings(content []byte) []string {
	raw, err := yaml.YAMLToJSON(content)
	if err != nil {
		return nil
	}
	var doc interface{}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case []interface{}:
			for _, e := range t {
				walk(e)
			}
		case map[string]interface{}:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(doc)
	return out
}

func kustomizationDependencies(k *types.Kustomization) []string {
	paths := append([]string(nil), k.Resources...)
	paths = append(paths, k.Bases...) //nolint:staticcheck // legacy kustomizations still declare bases
	paths = append(paths, k.Components...)
	return paths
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
