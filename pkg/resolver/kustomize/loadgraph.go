package kustomize

import (
	"context"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// loadGraph is what the kustomizations of one render load, walked once from
// its root kustomization: every file's first chain and its paths count.
type loadGraph struct {
	rootKust string
	// closure is the plan's verified affixes per kustomization directory.
	closure map[string]Affixes
	// chains are the kustomizations from the root down to the one listing a
	// file as a resource, or to the file itself when it is a kustomization
	// (a generator's), first found through the resources and components
	// each loads in order.
	chains map[string][]string
	// paths counts, up to 2, the chains from the root to a file, by
	// symlink-resolved path like the cache; a repeated entry counts twice.
	paths map[string]int
	// rootLinked makes every count 2: the root kustomization is linked from
	// another directory than the render root Kustomize resolves its entries
	// from.
	rootLinked bool
	// unproven are the kustomizations whose loads are unproven: one they load
	// is linked from another directory than the one Kustomize resolves its
	// entries from, sits in a directory they name through a symlink, is
	// served but undecoded, or cycles back. A file reached from the root past
	// one of them counts 2. Through a linked directory, Kustomize records what
	// it loads lexically under the link while the walk follows the target, so
	// a "../" past the link names another file than the one read; a linked
	// file, read and named by its own path, proves nothing wrong.
	unproven map[string]bool
	// kusts are the kustomizations the walk visited, children those each
	// loads, and past answers pastUnproven for a kustomization.
	kusts, past map[string]bool
	children    map[string][]string
	// steps counts the entries, kustomization probes and walks taken.
	steps int
	// renames is what may rename across the render, and Metadata when a
	// variable may fill a label or an annotation: see renderRenames.
	renames model.KustomizeWriters
	// configured is what a transformer configuration may write in the objects
	// of each kind: see configuredWriters.
	configured map[string]model.KustomizeWriters
	// ambiguousGenerators reports generator entries renameMode could not
	// prove unambiguous.
	ambiguousGenerators bool
	// facts are what renameMode read beyond the render's mode: see
	// renameFacts.
	facts renameFacts
	// loadedDirs are the directories each kustomization was loaded from (see
	// Result.LoadedDirs), which its transformers entries are relative to.
	loadedDirs map[string][]string
	// listed are the files and directories each kustomization's entries name,
	// and entryOf maps every kustomization and file the walk reaches past the
	// root's entries to the only root entry, as written, it is reached
	// through, or to an entryRef with several set.
	listed  map[string][]string
	entryOf map[string]entryRef
	// rootListed indexes listed[rootKust], once needed; see rootLists.
	rootListed map[string]bool
	// entrySites indexes, once needed, where each root entry is written; see
	// callSite. rootReported is the root kustomization as the render root
	// names it, which differs from rootKust when it is linked.
	entrySites   map[string]entrySite
	rootReported string
	// declared are the kustomization files the walk reached under another
	// name than their own, by canonical path: a link to a file of the
	// directory that loads it, which is the declaration a scan's scope judges.
	declared map[string]string
	// patches is what the objects of the render share while their patches
	// are recorded, once one needs it; see patchWrites.
	patches *renderPatches
}

// rootAsNamed returns the kustomization file of the render root dir that
// resolves to rootKust, under the name root lists it by, or rootKust.
func (r *Renderer) rootAsNamed(root, rootKust string) string {
	for _, n := range KustomizationFileNames {
		if p := filepath.Join(root, n); r.canonical(p) == rootKust {
			return p
		}
	}
	return rootKust
}

// entryRef is the root entry, as written, a file is reached through, unless
// it is reached through several.
type entryRef struct {
	entry   string
	several bool
}

// listEntry records that entry e of kust names p.
func (g *loadGraph) listEntry(kust, e, p string) {
	g.listed[kust] = append(g.listed[kust], p)
	g.reachedFromRoot(kust, p, e)
}

// reachedFromRoot records, when kust is the root kustomization, that node is
// reached through its entry e.
func (g *loadGraph) reachedFromRoot(kust, node, e string) {
	if kust == g.rootKust {
		g.reachedThrough(node, e)
	}
}

// reachedThrough records that node is reached through root entry e.
func (g *loadGraph) reachedThrough(node, e string) {
	g.reachedAs(node, entryRef{entry: e})
}

// reachedAs records that node is reached as ref is: through its entry, or
// through several.
func (g *loadGraph) reachedAs(node string, ref entryRef) {
	if seen, ok := g.entryOf[node]; ok && (seen.several || seen.entry != ref.entry) {
		ref.several = true
	}
	g.entryOf[node] = ref
}

// rootLists reports whether the root kustomization lists file itself, from a
// set built once per render.
func (g *loadGraph) rootLists(file string) bool {
	if g.rootListed == nil {
		g.rootListed = make(map[string]bool, len(g.listed[g.rootKust]))
		for _, p := range g.listed[g.rootKust] {
			g.rootListed[p] = true
		}
	}
	return g.rootListed[file]
}

// trusted reports whether the walk resolves the entries reaching file as
// Kustomize does: the root kustomization is not linked from another
// directory, and no unproven kustomization lies on the way. Kustomize records
// origins lexically, so past an unproven kustomization the file an origin
// names may not be the one read, nor the chain the walk found the one taken.
func (g *loadGraph) trusted(file string) bool {
	return !g.rootLinked && !g.pastUnproven(file)
}

// loadGraph walks the kustomizations rootKust loads once, depth first in
// entry order, then counts paths in topological order. Remote entries never
// match a local file, and missing ones load nothing.
func (r *Renderer) loadGraph(ctx context.Context, root, rootKust string, closure map[string]Affixes) *loadGraph {
	if closure == nil {
		closure = r.planClosure(ctx, root)
	}
	g := &loadGraph{rootKust: rootKust, closure: closure, chains: map[string][]string{rootKust: {rootKust}}, paths: map[string]int{},
		rootLinked: filepath.Dir(rootKust) != root, unproven: map[string]bool{}, children: map[string][]string{},
		kusts: map[string]bool{}, past: map[string]bool{}, listed: map[string][]string{}, entryOf: map[string]entryRef{},
		rootReported: r.rootAsNamed(root, rootKust), declared: map[string]string{}}
	if g.rootReported != rootKust {
		g.declared[rootKust] = g.rootReported
	}
	children := g.children
	const visiting, visited = 1, 2
	state := map[string]int{}
	var order []string
	var walk func(kust string)
	walk = func(kust string) {
		state[kust] = visiting
		g.kusts[kust] = true
		defer func() { state[kust] = visited; order = append(order, kust) }()
		k, ok := r.Kustomization(kust)
		if !ok {
			if _, served := r.Source(kust); served {
				g.unproven[kust] = true
			}
			return
		}
		dir := filepath.Dir(kust)
		for _, e := range entries(k) {
			g.steps++
			lexical := filepath.Join(dir, filepath.FromSlash(e))
			p := r.canonical(lexical)
			g.listEntry(kust, e, p)
			if _, ok := g.chains[p]; !ok {
				g.chains[p] = slices.Clone(g.chains[kust])
			}
			for _, name := range KustomizationFileNames {
				g.steps++
				child := r.canonical(filepath.Join(p, name))
				if _, ok := r.Kustomization(child); !ok {
					// Probed names that do not exist are no path; a served
					// file whose kustomization is unknown is unproven.
					if _, served := r.Source(child); served {
						g.unproven[kust] = true
					}
					continue
				}
				// Linked from another directory, or in a directory named
				// through a symlink: Kustomize resolves its entries from the
				// path as written, the chain walk from the target's.
				if filepath.Dir(child) != p || p != lexical {
					g.unproven[kust] = true
				}
				children[kust] = append(children[kust], child)
				g.reachedFromRoot(kust, child, e)
				g.reachedKustomization(kust, child, filepath.Join(p, name))
				switch state[child] {
				case visiting:
					g.unproven[kust] = true
				case 0:
					walk(child)
				}
			}
		}
	}
	walk(rootKust)
	g.countPaths(order, children, g.listed)
	g.markPast(order)
	g.propagateEntries(order)
	return g
}

// reachedKustomization records that kust loads the kustomization child,
// declared as named: its chain is the first one found, and its declared name
// the one it was first reached by.
func (g *loadGraph) reachedKustomization(kust, child, named string) {
	if _, ok := g.chains[child]; ok {
		return
	}
	g.chains[child] = append(slices.Clone(g.chains[kust]), child)
	if named != child {
		g.declared[child] = named
	}
}

// propagateEntries records, in topological order, the root entry every
// kustomization below the root and every file each lists is reached through.
// The root's own entries were recorded by the walk.
func (g *loadGraph) propagateEntries(order []string) {
	for i := len(order) - 1; i >= 0; i-- {
		kust := order[i]
		ref, ok := g.entryOf[kust]
		if kust == g.rootKust || !ok {
			continue
		}
		for _, c := range g.children[kust] {
			g.reachedAs(c, ref)
		}
		for _, p := range g.listed[kust] {
			g.reachedAs(p, ref)
		}
	}
}

// countPaths counts, in the topological order the reverse of order gives,
// the paths from the root to every kustomization and to every entry each
// lists.
func (g *loadGraph) countPaths(order []string, children, listed map[string][]string) {
	kusts := map[string]int{g.rootKust: 1}
	for i := len(order) - 1; i >= 0; i-- {
		kust := order[i]
		for _, c := range children[kust] {
			kusts[c] = min(kusts[c]+kusts[kust], 2)
		}
		for _, p := range listed[kust] {
			g.paths[p] = min(g.paths[p]+kusts[kust], 2)
		}
	}
	for kust, n := range kusts {
		g.paths[kust] = min(g.paths[kust]+n, 2)
	}
}

// record records in attr and returns the chain to file, nil when none loads
// it.
func (g *loadGraph) record(attr *model.KustomizeAttribution, file string) []string {
	c := g.chains[file]
	if c != nil {
		attr.Chain = c
	}
	return c
}

// count is the paths count to file: 2 when the walk to it is not trusted.
func (g *loadGraph) count(file string) int {
	if !g.trusted(file) {
		return 2
	}
	return g.paths[file]
}

// pastUnproven reports whether the root reaches an unproven kustomization
// other than file without passing file. Only a kustomization stops the walk,
// so for any other file any unproven kustomization counts.
func (g *loadGraph) pastUnproven(file string) bool {
	if len(g.unproven) == 0 {
		return false
	}
	if !g.kusts[file] {
		return true
	}
	return g.past[file]
}

// markPast answers pastUnproven for every kustomization at once. The root
// reaches an unproven kustomization u avoiding f exactly when f does not
// dominate u, so f is past none only when it dominates the lowest common
// dominator of the unproven kustomizations other than itself.
func (g *loadGraph) markPast(order []string) {
	if len(g.unproven) == 0 {
		return
	}
	d := g.dominators(order)
	var unproven []string
	for _, k := range order {
		if g.unproven[k] {
			unproven = append(unproven, k)
		}
	}
	// Lowest common dominators of the unproven kustomizations before and after
	// each, to leave one out.
	n := len(unproven)
	before, after := make([]string, n+1), make([]string, n+1)
	for i, u := range unproven {
		before[i+1] = d.common(before[i], u)
	}
	for i := n - 1; i >= 0; i-- {
		after[i] = d.common(after[i+1], unproven[i])
	}
	for k := range g.kusts {
		g.steps++
		g.past[k] = !d.dominates(k, before[n])
	}
	for i, u := range unproven {
		rest := d.common(before[i], after[i+1])
		g.past[u] = rest != "" && !d.dominates(u, rest)
	}
}

// domTree is the dominator tree of a load graph, with intervals answering
// "a dominates b" in constant time.
type domTree struct {
	g       *loadGraph
	post    map[string]int
	idom    map[string]string
	in, out map[string]int
}

// dominators computes the dominator tree in one pass in topological order
// over the acyclic graph: a cycle is unproven, and Kustomize rejects it.
// ponytail: common walks the tree, so a pathological graph costs edges times
// depth; Lengauer-Tarjan is the upgrade if that ever shows.
func (g *loadGraph) dominators(order []string) *domTree {
	d := &domTree{g: g, post: make(map[string]int, len(order)), idom: map[string]string{g.rootKust: g.rootKust},
		in: map[string]int{}, out: map[string]int{}}
	for i, k := range order {
		d.post[k] = i
	}
	for i := len(order) - 1; i >= 0; i-- {
		k := order[i]
		for _, c := range g.children[k] {
			g.steps++
			// The root and back edges dominate nothing new.
			if c != g.rootKust && d.post[c] < d.post[k] {
				d.idom[c] = d.common(d.idom[c], k)
			}
		}
	}
	tree := map[string][]string{}
	for _, k := range order {
		if k != g.rootKust {
			tree[d.idom[k]] = append(tree[d.idom[k]], k)
		}
	}
	clock := 0
	stack := []string{g.rootKust}
	for len(stack) > 0 {
		k := stack[len(stack)-1]
		if _, seen := d.in[k]; !seen {
			d.in[k], clock = clock, clock+1
			stack = append(stack, tree[k]...)
			continue
		}
		stack = stack[:len(stack)-1]
		d.out[k], clock = clock, clock+1
		g.steps++
	}
	return d
}

// common returns the lowest common dominator of a and b, either one alone
// when the other is "".
func (d *domTree) common(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	for a != b {
		for d.post[a] < d.post[b] {
			a = d.idom[a]
			d.g.steps++
		}
		for d.post[b] < d.post[a] {
			b = d.idom[b]
			d.g.steps++
		}
	}
	return a
}

func (d *domTree) dominates(a, b string) bool {
	return d.in[a] <= d.in[b] && d.out[b] <= d.out[a]
}
