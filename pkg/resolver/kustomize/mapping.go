package kustomize

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

const (
	originAnnotation = "config.kubernetes.io/origin"
	namespaceKind    = "Namespace"
	generatorCreate  = "create"
)

type sourceDoc struct {
	kind, name, namespace string
	// list is set for a collection: a kind ending in List with an items field,
	// which Kustomize replaces by the objects it holds. Without items the
	// document stays an ordinary object, as does any custom resource named
	// like a list.
	list bool
}

// holdsList reports whether docs include a collection: Kustomize flattens its
// items into separate objects, none of which a document-level match can see.
// Any object of the file may be one of them, so no document of the file is
// provably the source of a rendered object.
func holdsList(docs []sourceDoc) bool {
	return slices.ContainsFunc(docs, func(d sourceDoc) bool { return d.list })
}

// mapResources attributes every rendered resource to the file it came from:
// the source manifest, or the kustomization file of a generated object.
// Patches are not attributed: Kustomize keeps the origin of the patched
// resource, and its transformer annotations name the kustomization of every
// patch transformer that visited the object, whether it changed it or not,
// never the patch file or the fields changed. A field an overlay patch adds or
// changes is therefore attributed to the source document, where it may be
// absent.
// It fails with a timeout past a deadline or once the scan is canceled, and
// with a render error when a resource cannot be serialized: the whole root
// then falls back to the raw scan rather than losing that resource.
func (r *Renderer) mapResources(ctx context.Context, res *Result, m resmap.ResMap, rootKust string,
	closure map[string]Affixes, rootDeadline time.Time) error {
	expired := func() bool {
		return ctx.Err() != nil || time.Now().After(rootDeadline) || time.Now().After(r.deadline)
	}
	if expired() {
		return &RenderError{Reason: ReasonTimeout}
	}
	mode := r.renameMode(res.Reads)
	g := r.loadGraph(ctx, res.Root, rootKust, closure)
	// Counted once mapping is done, every walk the graph took included.
	defer func() { res.graphSteps += g.steps }()
	for _, rs := range m.Resources() {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		doc, ok := r.mapResource(res, rs, g, mode)
		if !ok {
			return &RenderError{Reason: ReasonRenderError}
		}
		res.Documents = append(res.Documents, doc)
	}
	rejectCollisions(res)
	if err := r.assignResourceIDs(res, m.Resources(), expired); err != nil {
		return err
	}
	objects := &model.KustomizeObjects{Objects: make([]model.KustomizeObject, 0, len(res.Documents))}
	for i := range res.Documents {
		attribution := res.Documents[i].Kustomize
		objects.Objects = append(objects.Objects, model.KustomizeObject{
			Kind: attribution.Kind, Namespace: attribution.RenderedNamespace,
			Name: attribution.RenderedName, ResourceID: attribution.ResourceID,
		})
	}
	for i := range res.Documents {
		res.Documents[i].Kustomize.Objects = objects
	}
	if expired() {
		return &RenderError{Reason: ReasonTimeout}
	}
	return nil
}

type mappingKey struct {
	file, generator, namespace string
	index                      int
}

// rejectCollisions turns into mapping failures the documents attributed to a
// source document or generator entry another document of the same rendered
// namespace is attributed to.
// This also rejects one source included twice into a namespace through two
// chains, since the key does not record the chain a document came through.
func rejectCollisions(res *Result) {
	groups := map[mappingKey][]int{}
	for i := range res.Documents {
		d := &res.Documents[i]
		a := d.Kustomize
		k := mappingKey{file: d.FileName, namespace: a.RenderedNamespace, index: d.SourceDocumentIndex}
		switch {
		case a.Generator != nil && a.Generator.Name != "":
			k.generator = a.Generator.Kind + "/" + a.Generator.Name
		case d.SourceDocumentIndex < 0:
			continue
		}
		groups[k] = append(groups[k], i)
	}
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		for _, i := range idx {
			d := &res.Documents[i]
			d.SourceDocumentIndex = -1
			d.Kustomize.SourceName, d.Kustomize.SourceNamespace = "", ""
			if d.Kustomize.Generator != nil {
				d.Kustomize.Generator.Name = ""
			}
			res.MappingFailures++
		}
	}
}

// renameMode is how far the render graph can rename an object.
type renameMode int

const (
	// renameAny: a kustomization may rename beyond affixes (patches,
	// replacements, transformers, ...); no rendered name is attributable.
	renameAny renameMode = iota
	// renameAffix: only namePrefix, nameSuffix and namespace rename.
	renameAffix
	// renameNone: a rendered name is its source name (a generator's plus its
	// hash).
	renameNone
)

// affixFields may rename only by the affixes along an object's chain, and
// namespace only Namespace objects.
var affixFields = map[string]bool{"NamePrefix": true, "NameSuffix": true, "Namespace": true}

// affixSkipped are the kinds the prefix and suffix transformers leave unnamed:
// an affix match would misread their names.
var affixSkipped = map[string]bool{"CustomResourceDefinition": true, "APIService": true}

// renameMode returns how far the kustomizations the render read can rename:
// every one must set only identity-safe fields for renameNone, add only affix
// fields for renameAffix (components excluded: they apply affixes to their
// parent's objects), and generator entries must be unambiguous
// (generatorEntries) for either. Reads are symlink-resolved: a kustomization
// is known by its decoded entry whatever the target file is named, and one
// named as a kustomization without an entry is unproven.
func (r *Renderer) renameMode(reads []string) renameMode {
	mode := renameNone
	var gens generatorEntries
	for _, p := range reads {
		r.cache.mu.Lock()
		_, decoded := r.cache.kusts[p]
		r.cache.mu.Unlock()
		if !decoded && !IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		k, ok := r.Kustomization(p)
		switch {
		case !ok || !gens.add(k):
			return renameAny
		case !renames(k, nil):
		case !renames(k, affixFields) && k.Kind != types.ComponentKind:
			mode = renameAffix
		default:
			return renameAny
		}
	}
	return mode
}

// generatorEntries proves generated names unambiguous across the graph: every
// entry creates (merge and replace keep the base origin under another
// kustomization's options), and no entry name repeats, in any namespace or
// level. Entries may hash differently: each is matched by its own hashing.
type generatorEntries struct {
	names map[string]bool
}

func (g *generatorEntries) add(k *types.Kustomization) bool {
	if g.names == nil {
		g.names = map[string]bool{}
	}
	var args []types.GeneratorArgs
	for i := range k.ConfigMapGenerator {
		args = append(args, k.ConfigMapGenerator[i].GeneratorArgs)
	}
	for i := range k.SecretGenerator {
		args = append(args, k.SecretGenerator[i].GeneratorArgs)
	}
	for i := range args {
		a := &args[i]
		if (a.Behavior != "" && a.Behavior != generatorCreate) || g.names[a.Name] {
			return false
		}
		g.names[a.Name] = true
	}
	return true
}

// identitySafe are the kustomization fields that cannot change an object's
// name: labels and annotations on their built-in field specs, images,
// replicas, inputs, generators with their options (the hash is matched apart),
// and metadata of the build itself. Any other field, including one added to
// the schema later, may rename: namespace renames Namespace objects.
var identitySafe = map[string]bool{
	"TypeMeta": true, "MetaData": true, "CommonLabels": true, "CommonAnnotations": true,
	"Labels": true, "Images": true, "ImageTags": true, "Replicas": true, "Resources": true, "Components": true,
	"Bases": true, "ConfigMapGenerator": true, "SecretGenerator": true, "GeneratorOptions": true,
	"SortOptions": true, "BuildMetadata": true,
}

// renames reports whether k sets a field that can rename an object: one
// outside identitySafe and also, labels with their own field specs, which can target
// metadata/name.
func renames(k *types.Kustomization, also map[string]bool) bool {
	v := reflect.ValueOf(k).Elem()
	for i := 0; i < v.NumField(); i++ {
		if n := v.Type().Field(i).Name; !v.Field(i).IsZero() && !identitySafe[n] && !also[n] {
			return true
		}
	}
	return slices.ContainsFunc(k.Labels, func(l types.Label) bool { return len(l.FieldSpecs) > 0 })
}

func (r *Renderer) mapResource(res *Result, rs *resource.Resource, g *loadGraph, mode renameMode) (model.ResolvedHelm, bool) {
	rootKust := g.rootKust
	origin, _ := rs.GetOrigin()
	ann := rs.GetAnnotations()
	delete(ann, originAnnotation)
	if err := rs.SetAnnotations(ann); err != nil {
		return model.ResolvedHelm{}, false
	}
	content, err := rs.AsYAML()
	if err != nil {
		return model.ResolvedHelm{}, false
	}
	attr := &model.KustomizeAttribution{
		RenderRoot:        res.Root,
		Kind:              rs.GetKind(),
		RenderedName:      rs.GetName(),
		RenderedNamespace: rs.GetNamespace(),
		Chain:             []string{rootKust},
	}
	doc := model.ResolvedHelm{Content: content, SourceDocumentIndex: -1, Kustomize: attr}
	if mode == renameAffix && attr.Kind == namespaceKind {
		mode = renameAny
	}

	r.attributeSource(res, origin, attr, &doc, g, mode)
	if doc.SourceDocumentIndex < 0 && attr.Generator == nil && doc.FileName != rootKust {
		res.MappingFailures++
	}
	r.attributeWriters(attr, g, g.record(attr, doc.FileName), g.count(doc.FileName) == 1)
	attr.CallSite, attr.CallSiteIgnored = r.callSite(g, doc.FileName)
	doc.OriginalData, _ = r.Source(doc.FileName)
	return doc, true
}

// attributeSource maps a rendered resource to the file a developer edits: the
// generating kustomization entry, its source document, or the root
// kustomization when the origin is unusable.
func (r *Renderer) attributeSource(res *Result, origin *resource.Origin, attr *model.KustomizeAttribution,
	doc *model.ResolvedHelm, g *loadGraph, mode renameMode) {
	rootKust := g.rootKust
	switch {
	case origin != nil && origin.ConfiguredIn != "":
		configuredPath := filepath.Clean(filepath.Join(res.Root, filepath.FromSlash(origin.ConfiguredIn)))
		doc.FileName = r.canonical(configuredPath)
		attr.SourcePaths = []string{configuredPath, doc.FileName}
		// Built-in generators record only their kind in the origin: the
		// namespace comes from the matched entry.
		entry := r.matchGenerator(attr, g, doc.FileName, origin.ConfiguredBy.Kind, mode)
		if entry == nil {
			res.MappingFailures++
			entry = &types.GeneratorArgs{}
		}
		attr.Generator = &model.KustomizeGenerator{Kind: origin.ConfiguredBy.Kind, Name: entry.Name}
		attr.SourceName, attr.SourceNamespace = entry.Name, entry.Namespace
	case origin != nil && origin.Path != "" && origin.Repo == "":
		originPath := filepath.Clean(filepath.Join(res.Root, filepath.FromSlash(origin.Path)))
		doc.FileName = r.canonical(originPath)
		attr.SourcePaths = []string{originPath, doc.FileName}
		idx, src := r.matchDocument(attr, g, doc.FileName, mode)
		doc.SourceDocumentIndex = idx
		if idx >= 0 {
			attr.SourceName, attr.SourceNamespace = src.name, src.namespace
		}
	default:
		res.MappingFailures++
		doc.FileName = rootKust
		attr.SourcePaths = []string{rootKust}
	}
}

// attributeWriters records which fields the kustomizations above attr's source
// may have written. A generated object has no source file to write.
func (r *Renderer) attributeWriters(attr *model.KustomizeAttribution, g *loadGraph, chain []string, proven bool) {
	if attr.Generator == nil {
		attr.Writers = r.fieldWriters(g, chain, proven)
	}
}

// fieldWriters summarizes which fields the kustomizations of chain, the ones
// above a source, may write. An unproven chain, or a source loaded through
// several, may be written by anything. Names and namespaces are also written
// from outside the chain: a generator's hash or a rename in a sibling base
// rewrites the references to it from every object the render root loads.
func (r *Renderer) fieldWriters(g *loadGraph, chain []string, proven bool) model.KustomizeWriters {
	if chain == nil || !proven {
		return model.KustomizeWriters{Any: true}
	}
	var w model.KustomizeWriters
	for _, p := range chain {
		k, ok := r.Kustomization(p)
		if !ok {
			return model.KustomizeWriters{Any: true}
		}
		kw := kustomizationWriters(k)
		w.Any = w.Any || kw.Any
		w.Images = w.Images || kw.Images
		w.Replicas = w.Replicas || kw.Replicas
		w.Metadata = w.Metadata || kw.Metadata
	}
	renames := r.renderRenames(g)
	w.Any = w.Any || renames.Any
	w.Names, w.Namespaces = renames.Names, renames.Namespaces
	return w
}

// renderRenames returns what the kustomizations of the whole render may rename,
// computed once per render: Names and Namespaces from any of them, and Any when
// one cannot be read.
func (r *Renderer) renderRenames(g *loadGraph) model.KustomizeWriters {
	if g.renamesKnown {
		return g.renames
	}
	g.renamesKnown = true
	for p := range g.kusts {
		k, ok := r.Kustomization(p)
		if !ok {
			g.renames = model.KustomizeWriters{Any: true}
			return g.renames
		}
		kw := kustomizationWriters(k)
		g.renames.Names = g.renames.Names || kw.Names
		g.renames.Namespaces = g.renames.Namespaces || kw.Namespaces
	}
	return g.renames
}

// kustomizationWriters reports which fields k may write in the objects below
// it. The fields that load or generate objects, order the build or only
// configure patches write none; the field transformers write what their name
// suggests. Any other field that is set may write any field, including one
// added to the schema later, so a transformer this does not know of fails
// toward the object's start.
func kustomizationWriters(k *types.Kustomization) model.KustomizeWriters {
	w := model.KustomizeWriters{
		Images:     len(k.Images) > 0 || len(k.ImageTags) > 0, //nolint:staticcheck // legacy imageTags
		Replicas:   len(k.Replicas) > 0,
		Names:      k.NamePrefix != "" || k.NameSuffix != "" || len(k.ConfigMapGenerator) > 0 || len(k.SecretGenerator) > 0,
		Namespaces: k.Namespace != "",
		Metadata: len(k.Labels) > 0 || len(k.CommonAnnotations) > 0 || len(k.BuildMetadata) > 0 ||
			len(k.CommonLabels) > 0, //nolint:staticcheck // legacy commonLabels
	}
	// A label with field specs of its own can write any field.
	w.Any = slices.ContainsFunc(k.Labels, func(l types.Label) bool { return len(l.FieldSpecs) > 0 })
	rest := *k
	rest.TypeMeta, rest.MetaData = types.TypeMeta{}, nil
	rest.Resources, rest.Bases = nil, nil //nolint:staticcheck // legacy bases
	rest.GeneratorOptions, rest.SortOptions, rest.OpenAPI = nil, nil, nil
	rest.HelmGlobals, rest.HelmCharts, rest.HelmChartInflationGenerator = nil, nil, nil //nolint:staticcheck // legacy chart inflation
	rest.Images, rest.ImageTags, rest.Replicas = nil, nil, nil                          //nolint:staticcheck // legacy imageTags
	rest.NamePrefix, rest.NameSuffix, rest.Namespace = "", "", ""
	rest.ConfigMapGenerator, rest.SecretGenerator = nil, nil
	rest.Labels, rest.CommonLabels, rest.CommonAnnotations, rest.BuildMetadata = nil, nil, nil, nil //nolint:staticcheck // legacy commonLabels
	w.Any = w.Any || !reflect.ValueOf(rest).IsZero()
	return w
}

// matchGenerator returns the generator entry of genKind in file attr renders.
func (r *Renderer) matchGenerator(attr *model.KustomizeAttribution, g *loadGraph, file, genKind string,
	mode renameMode) *types.GeneratorArgs {
	prefix, suffix, ok := r.affixes(g, g.record(attr, file), mode, g.count(file))
	if !ok {
		return nil
	}
	return r.generatorName(file, genKind, attr.RenderedName, prefix, suffix)
}

// matchDocument returns the document of file attr renders: by exact identity
// when renaming is absent, by affixes alone when only they rename.
func (r *Renderer) matchDocument(attr *model.KustomizeAttribution, g *loadGraph, file string, mode renameMode) (int, sourceDoc) {
	docs := r.sourceDocuments(file)
	if holdsList(docs) {
		return -1, sourceDoc{}
	}
	prefix, suffix, ok := r.affixes(g, g.record(attr, file), mode, g.count(file))
	switch {
	case mode == renameNone:
		return exactDocument(docs, attr.Kind, attr.RenderedName, attr.RenderedNamespace)
	case ok && (prefix+suffix == "" || !affixSkipped[attr.Kind]):
		return affixDocument(docs, attr.Kind, attr.RenderedName, prefix, suffix)
	}
	return -1, sourceDoc{}
}

// planClosure plans root alone, for a render that was not planned with its
// siblings: the affixes then come from the same walk as in a scan. A plan that
// ends early has no closure, so the attribution fails closed to file level.
func (r *Renderer) planClosure(ctx context.Context, root string) map[string]Affixes {
	roots, err := Plan(ctx, []string{root}, nil, r.BoundedRead(), r.Canonical)
	if err != nil {
		return nil
	}
	for _, planned := range roots {
		return planned.Closure
	}
	return nil
}

// affixes returns the name prefix and suffix the kustomizations of chain add,
// outermost first, and whether they alone explain a rendered name under mode.
// With affixes, file must be reached by a single chain: two overlays sharing a
// base apply different transformations, and one chain explains neither.
func (r *Renderer) affixes(g *loadGraph, chain []string, mode renameMode, paths int) (prefix, suffix string, ok bool) {
	switch {
	case mode == renameNone:
		return "", "", true
	case mode == renameAny || chain == nil || paths != 1:
		return "", "", false
	}
	// The plan accumulated these along its walk of the same graph. A
	// directory it did not verify, or reached through several chains, has no
	// single value: the attribution fails closed.
	if a, planned := g.closure[filepath.Dir(chain[len(chain)-1])]; planned && !a.MultiChain {
		return a.Prefix, a.Suffix, true
	}
	return "", "", false
}

// entries returns what k loads: resources, components and legacy bases.
func entries(k *types.Kustomization) []string {
	return slices.Concat(k.Resources, k.Components, k.Bases) //nolint:staticcheck // legacy kustomizations still declare bases
}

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
	// entries from, is served but undecoded, or cycles back. A file reached
	// from the root past one of them counts 2.
	unproven map[string]bool
	// kusts are the kustomizations the walk visited, children those each
	// loads, and past answers pastUnproven for a kustomization.
	kusts, past map[string]bool
	children    map[string][]string
	// steps counts the entries, kustomization probes and walks taken.
	steps int
	// renames is what the kustomizations of the render may rename, once
	// renamesKnown; see renderRenames.
	renames      model.KustomizeWriters
	renamesKnown bool
	// listed are the files and directories each kustomization's entries name,
	// and entryOf maps every kustomization and file the walk reaches past the
	// root's entries to the only root entry, as written, it is reached
	// through, or severalEntries.
	listed  map[string][]string
	entryOf map[string]entryRef
	// entrySites indexes, once needed, where each root entry is written; see
	// callSite. rootReported is the root kustomization as the render root
	// names it, which differs from rootKust when it is linked.
	entrySites   map[string]entrySite
	rootReported string
	// linked is set when an entry names a kustomization directory through a
	// symlink. Kustomize records the origins of what it loads lexically under
	// the link while the walk follows its target, so a "../" past the link
	// names another file than the one read. A linked file is read and named
	// by its own path, which the canonical path resolves.
	linked bool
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

// rootLists reports whether the root kustomization lists file itself.
func (g *loadGraph) rootLists(file string) bool {
	return slices.Contains(g.listed[g.rootKust], file)
}

// trusted reports whether the walk resolves the entries reaching file as
// Kustomize does: the root kustomization is not linked from another
// directory, no entry names a kustomization directory through a symlink, and
// no unproven kustomization lies on the way. Kustomize records origins lexically, so past
// a link or an unproven kustomization the file an origin names may not be the
// one read, nor the chain the walk found the one taken.
func (g *loadGraph) trusted(file string) bool {
	return !g.rootLinked && !g.linked && !g.pastUnproven(file)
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
		rootReported: r.rootAsNamed(root, rootKust)}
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
				// Linked from another directory: Kustomize resolves its
				// entries from p, the chain walk from the target's.
				if filepath.Dir(child) != p {
					g.unproven[kust] = true
				}
				children[kust] = append(children[kust], child)
				g.linked = g.linked || p != lexical
				g.reachedFromRoot(kust, child, e)
				if _, ok := g.chains[child]; !ok {
					g.chains[child] = append(slices.Clone(g.chains[kust]), child)
				}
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

// canonical returns p in the symlink-free form the source cache is keyed by:
// an origin keeps the name a kustomization listed, not the file it read.
func (r *Renderer) canonical(p string) string {
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache}
	if abs, ok := a.resolve(p); ok {
		return abs
	}
	return p
}

// affixDocument returns the only document of kind in docs, across every
// namespace, whose name between prefix and suffix gives the rendered name;
// none or several are a mapping failure.
func affixDocument(docs []sourceDoc, kind, name, prefix, suffix string) (int, sourceDoc) {
	found := -1
	for i, d := range docs {
		if d.kind != kind || prefix+d.name+suffix != name {
			continue
		}
		if found >= 0 {
			return -1, sourceDoc{}
		}
		found = i
	}
	if found < 0 {
		return -1, sourceDoc{}
	}
	return found, docs[found]
}

// exactDocument returns the document of kind named name, the one in namespace
// when several are; any other tie is a mapping failure.
func exactDocument(docs []sourceDoc, kind, name, namespace string) (int, sourceDoc) {
	exact, ambiguous := -1, false
	for i, d := range docs {
		if d.kind == kind && d.name == name {
			exact, ambiguous = pickExact(docs, exact, i, ambiguous, namespace)
		}
	}
	if exact < 0 || ambiguous {
		return -1, sourceDoc{}
	}
	return exact, docs[exact]
}

// pickExact folds document i, an exact name match, into the current one:
// the document in the rendered namespace wins, any other tie is ambiguous.
func pickExact(docs []sourceDoc, exact, i int, ambiguous bool, namespace string) (int, bool) {
	inNs := docs[i].namespace == namespace
	switch {
	case exact < 0:
		return i, false
	case inNs && docs[exact].namespace != namespace:
		return i, false
	case inNs == (docs[exact].namespace == namespace):
		return exact, true
	}
	return exact, ambiguous
}

// isCollection reports whether the document is a collection Kustomize
// flattens: a kind ending in List and an items field, whatever its value. The
// field is looked up as Kustomize does, in the decoded map.
func isCollection(node *yaml.Node, kind string) bool {
	if !strings.HasSuffix(kind, "List") {
		return false
	}
	var top map[string]any
	if err := node.Decode(&top); err != nil {
		// Not decodable here: not provably an ordinary object.
		return true
	}
	_, ok := top["items"]
	return ok
}

func (r *Renderer) sourceDocuments(path string) []sourceDoc {
	r.mu.Lock()
	defer r.mu.Unlock()
	if docs, ok := r.docs[path]; ok {
		return docs
	}
	content, _ := r.Source(path)
	var docs []sourceDoc
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			docs = append(docs, sourceDoc{})
			break
		}
		// Index documents as the runtime YAML parser does.
		if yamlparser.IsSkippedDocument(&node, true) {
			continue
		}
		var d struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
		}
		_ = node.Decode(&d)
		docs = append(docs, sourceDoc{kind: d.Kind, name: d.Metadata.Name, namespace: d.Metadata.Namespace,
			list: isCollection(&node, d.Kind)})
	}
	r.docs[path] = docs
	return docs
}

// generatedAs reports whether name is the output of generator entry name n:
// n itself with the hash disabled, else n and one hash segment.
func generatedAs(name, n string, hashOff bool) bool {
	if hashOff {
		return name == n
	}
	return name != n && hashSuffix.ReplaceAllString(name, "") == n
}

// generatorArgs returns the ConfigMap and Secret generators of genKind
// declared in k.
func generatorArgs(k *types.Kustomization, genKind string) []types.GeneratorArgs {
	var args []types.GeneratorArgs
	switch genKind {
	case configMapGeneratorID:
		for i := range k.ConfigMapGenerator {
			args = append(args, k.ConfigMapGenerator[i].GeneratorArgs)
		}
	case secretGeneratorID:
		for i := range k.SecretGenerator {
			args = append(args, k.SecretGenerator[i].GeneratorArgs)
		}
	}
	return args
}

func generatorHashDisabled(k *types.Kustomization, arg *types.GeneratorArgs) bool {
	return k.GeneratorOptions != nil && k.GeneratorOptions.DisableNameSuffixHash ||
		arg.Options != nil && arg.Options.DisableNameSuffixHash
}

// generatorName returns the only generator entry of genKind
// (ConfigMapGenerator or SecretGenerator) in the kustomization at path whose
// name between prefix and suffix, with its hash unless disabled, is the
// rendered name; none or several return nil.
func (r *Renderer) generatorName(path, genKind, rendered, prefix, suffix string) *types.GeneratorArgs {
	k, ok := r.Kustomization(path)
	if !ok {
		return nil
	}
	args := generatorArgs(k, genKind)
	hashOff := k.GeneratorOptions != nil && k.GeneratorOptions.DisableNameSuffixHash
	var best *types.GeneratorArgs
	for i := range args {
		n := args[i].Name
		off := hashOff || args[i].Options != nil && args[i].Options.DisableNameSuffixHash
		switch {
		case n == "" || !generatedAs(rendered, prefix+n+suffix, off):
		case best != nil:
			return nil
		default:
			best = &args[i]
		}
	}
	return best
}
