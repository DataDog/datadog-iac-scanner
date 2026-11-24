package kustomize

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"syscall"

	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/types"
)

var errUnknownPlanDependencies = errors.New("kustomization dependencies could not be decoded safely")

type plannedKustomization struct {
	k              *types.Kustomization
	refused        bool
	dependencies   []string
	dependenciesOK bool
	found          bool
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
func Plan(dirs, chartRoots []string, read func(string) ([]byte, error), canonical func(string) (string, bool)) []PlannedRoot {
	roots, _ := PlanContext(context.Background(), dirs, chartRoots, read, canonical)
	return roots
}

// PlanContext plans roots until ctx is canceled or its deadline expires. It
// returns no partial plan on error so callers can leave every input file in
// the raw scan.
func PlanContext(
	ctx context.Context,
	dirs, chartRoots []string,
	read func(string) ([]byte, error),
	canonical func(string) (string, bool),
) ([]PlannedRoot, error) {
	known := make(map[string]bool, len(dirs))
	display := make(map[string]string, len(dirs))
	for _, d := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
		k, err := loadKustomization(ctx, d, read)
		if err != nil {
			return nil, err
		}
		if !k.dependenciesOK {
			return nil, errUnknownPlanDependencies
		}
		kusts[d] = k
		queue = append(queue, d)
	}
	if err := discoverDependencies(ctx, kusts, queue, read, canonical); err != nil {
		return nil, err
	}
	return selectRoots(ctx, known, display, charts, kusts, canonical)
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
		children, err := canonicalChildren(ctx, dir, graph[dir], canonical)
		if err != nil {
			return err
		}
		for _, child := range children {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, seen := graph[child]; seen {
				continue
			}
			node, err := loadKustomization(ctx, child, read)
			if err != nil {
				return err
			}
			if !node.dependenciesOK {
				return errUnknownPlanDependencies
			}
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
	referenced, err := referencedNodes(ctx, known, kusts, canonical)
	if err != nil {
		return nil, err
	}
	var out []PlannedRoot
	for node := range known {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		kustomization := kusts[node]
		if referenced[node] || charts[node] || isComponent(kustomization) {
			continue
		}
		root, err := planRoot(ctx, node, display[node], kusts, canonical)
		if err != nil {
			return nil, err
		}
		out = append(out, root)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func referencedNodes(ctx context.Context, known map[string]bool, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool)) (map[string]bool, error) {
	referenced := map[string]bool{}
	for dir, node := range kusts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		children, err := canonicalChildren(ctx, dir, node, canonical)
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			if known[child] && child != dir {
				referenced[child] = true
			}
		}
	}
	return referenced, nil
}

func isComponent(node plannedKustomization) bool {
	return node.k != nil && node.k.Kind == types.ComponentKind
}

func planRoot(ctx context.Context, dir, display string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool)) (PlannedRoot, error) {
	root := PlannedRoot{Dir: display, Closure: map[string]Affixes{}}
	ok, err := planClosure(ctx, dir, kusts, canonical, root.Closure, &root.steps)
	if err != nil {
		return PlannedRoot{}, err
	}
	if !ok {
		root.Skip = ReasonPlanSkip
	}
	return root, nil
}

func loadKustomization(ctx context.Context, dir string, read func(string) ([]byte, error)) (plannedKustomization, error) {
	var files []plannedKustomization
	for _, n := range KustomizationFileNames {
		if err := ctx.Err(); err != nil {
			return plannedKustomization{}, err
		}
		content, err := read(filepath.Join(dir, n))
		if err != nil {
			var readFailure *planReadError
			if errors.As(err, &readFailure) ||
				(!errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR)) {
				return plannedKustomization{refused: true, dependenciesOK: false}, nil
			}
			continue
		}
		k, refused := decodeKustomizationForPlan(content)
		if k != nil {
			files = append(files, plannedKustomization{
				k: k, refused: refused, dependencies: kustomizationDependencies(k), dependenciesOK: true, found: true,
			})
			continue
		}
		dependencies, ok := decodePlanDependencies(content)
		if !ok {
			return plannedKustomization{refused: true, dependenciesOK: false}, nil
		}
		files = append(files, plannedKustomization{
			refused: true, dependencies: dependencies, dependenciesOK: true, found: true,
		})
	}
	if len(files) == 0 {
		return plannedKustomization{refused: true, dependenciesOK: true}, nil
	}
	if len(files) == 1 {
		return files[0], nil
	}
	combined := plannedKustomization{refused: true, dependenciesOK: true, found: true}
	for _, file := range files {
		combined.dependencies = append(combined.dependencies, file.dependencies...)
	}
	return combined, nil
}

func kustomizationDependencies(k *types.Kustomization) []string {
	paths := append([]string(nil), k.Resources...)
	paths = append(paths, k.Bases...) //nolint:staticcheck // legacy kustomizations still declare bases
	paths = append(paths, k.Components...)
	return paths
}

// decodePlanDependencies reads only safe local graph edges. Unlike the strict
// render decoder, this narrow YAML struct ignores unrelated/unknown fields so
// a rejected parent still keeps its valid local children out of standalone
// rendering. Rendering itself remains strict.
func decodePlanDependencies(content []byte) ([]string, bool) {
	var dependencies struct {
		Resources  []string `yaml:"resources"`
		Bases      []string `yaml:"bases"`
		Components []string `yaml:"components"`
	}
	if err := yaml.Unmarshal(content, &dependencies); err != nil {
		return nil, false
	}
	paths := append([]string(nil), dependencies.Resources...)
	paths = append(paths, dependencies.Bases...)
	paths = append(paths, dependencies.Components...)
	return paths, true
}

// canonicalChildren lists the entries a kustomization references, as paths
// canonicalized inside the repository: entries that escape it are dropped.
func canonicalChildren(ctx context.Context, dir string, node plannedKustomization,
	canonical func(string) (string, bool)) ([]string, error) {
	entries := node.dependencies
	if node.k != nil {
		entries = append(append([]string{}, node.k.Resources...), node.k.Bases...) //nolint:staticcheck // legacy input still uses bases
		entries = append(entries, node.k.Components...)
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !isPlainLocalPath(entry) {
			continue
		}
		if node, ok := canonical(filepath.Join(dir, filepath.FromSlash(entry))); ok {
			out = append(out, node)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// planClosure records the directories dir reaches with their affixes,
// visiting each directory once so a converging graph costs nodes plus edges,
// not once per path. It reports false on a refused kustomization or a cycle.
// A directory reached through several chains, or below one, is marked
// MultiChain with empty affixes: the affixes are path-dependent and unknown,
// so attribution must fail closed instead of using one arbitrary chain.
func planClosure(ctx context.Context, dir string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool), closure map[string]Affixes, steps *int) (bool, error) {
	planner := closurePlanner{
		ctx: ctx, kusts: kusts, canonical: canonical,
		closure: closure, steps: steps,
		state: make(map[string]uint8), edges: make(map[string][]string),
	}
	ok, err := planner.walk(dir, Affixes{})
	if err != nil || !ok {
		return ok, err
	}
	return planner.markMultiChain(dir)
}

type closurePlanner struct {
	ctx       context.Context
	kusts     map[string]plannedKustomization
	canonical func(string) (string, bool)
	closure   map[string]Affixes
	steps     *int
	state     map[string]uint8 // 1 visiting, 2 done
	postorder []string
	edges     map[string][]string
}

func (p *closurePlanner) walk(dir string, outer Affixes) (bool, error) {
	if err := p.ctx.Err(); err != nil {
		return false, err
	}
	switch p.state[dir] {
	case 1:
		return false, nil
	case 2:
		return true, nil
	}
	*p.steps++
	node := p.kusts[dir]
	p.state[dir] = 1
	affixes := outer
	if node.k != nil {
		affixes = Affixes{Prefix: outer.Prefix + node.k.NamePrefix, Suffix: node.k.NameSuffix + outer.Suffix}
		p.closure[dir] = affixes
	}
	kids, err := canonicalChildren(p.ctx, dir, node, p.canonical)
	if err != nil {
		return false, err
	}
	*p.steps += len(kids)
	valid := !node.refused && node.k != nil
	for _, child := range kids {
		if err := p.ctx.Err(); err != nil {
			return false, err
		}
		if _, reachable := p.kusts[child]; !reachable {
			continue
		}
		p.edges[dir] = append(p.edges[dir], child)
		childValid, err := p.walk(child, affixes)
		if err != nil {
			return false, err
		}
		if !childValid {
			valid = false
		}
	}
	p.state[dir] = 2
	p.postorder = append(p.postorder, dir)
	return valid, nil
}

func (p *closurePlanner) markMultiChain(root string) (bool, error) {
	// Count the paths from the root to every directory over the recorded
	// edges, in reverse post-order (root first), capped at 2: two or more
	// paths mean the directory is multi-chain, and so is everything below it.
	paths := make(map[string]uint8, len(p.postorder))
	paths[root] = 1
	for i := len(p.postorder) - 1; i >= 0; i-- {
		if err := p.ctx.Err(); err != nil {
			return false, err
		}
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
		if err := p.ctx.Err(); err != nil {
			return false, err
		}
		if n >= 2 {
			a := p.closure[dir]
			a.Prefix, a.Suffix, a.MultiChain = "", "", true
			p.closure[dir] = a
		}
	}
	return true, nil
}
