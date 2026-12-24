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
	generatorReplace = "replace"
	// The fields of an object that pick it, and the YAML tags of a null, a
	// string and a merge key.
	apiVersionField = "apiVersion"
	kindField       = "kind"
	metadataField   = "metadata"
	nullTag         = "!!null"
	strTag          = "!!str"
	mergeTag        = "!!merge"
	mergeKey        = "<<"
	opAdd           = "add"
	opTest          = "test"
	opMove          = "move"
	opReplace       = "replace"
	opRemove        = "remove"
)

type sourceDoc struct {
	kind, name, namespace string
	// list is set for a collection: a kind ending in List with an items field,
	// which Kustomize replaces by the objects it holds. Without items the
	// document stays an ordinary object, as does any custom resource named
	// like a list.
	list bool
	// schema is set when a comment of the document may give a field its
	// schema, as kyaml reads one: see hasSchemaComment.
	schema bool
	// identity is set when the document writes an annotation that steers
	// Kustomize's identity of it: see declaresIdentity.
	identity bool
	// previous is set when the document, or an item of a collection,
	// declares a previous identity, and hashes when it asks for its name to
	// be hashed: see declaresPreviousIdentity and declaresHash.
	previous, hashes bool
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
	mode, ambiguous, renamed, facts := r.renameMode(res.Reads, res.LoadedDirs)
	g := r.loadGraph(ctx, res.Root, rootKust, closure)
	g.ambiguousGenerators = ambiguous
	g.facts = facts
	g.loadedDirs = res.LoadedDirs
	// Counted once mapping is done, every walk the graph took included.
	defer func() { res.graphSteps += g.steps }()
	// What refers to a renamed object may be renamed in any object.
	renderMode := mode
	if len(renamed) > 0 {
		renderMode = renameAny
	}
	renames, err := r.renderRenames(g, res, generatedMode(renderMode, ambiguous, true, ""), expired)
	if err != nil {
		return err
	}
	g.renames = renames
	g.configured = r.configuredWriters(res.Reads, res.LoadedDirs)
	for _, rs := range m.Resources() {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		doc, ok := r.mapResource(res, rs, g, kindMode(mode, renamed, rs.GetKind()))
		if !ok {
			return &RenderError{Reason: ReasonRenderError}
		}
		res.Documents = append(res.Documents, doc)
	}
	rejectCollisions(res)
	r.locateUnmapped(res, g)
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

// readInflated reports whether an object of a chart the render inflated
// declares a previous identity, and whether one asks for its name to be
// hashed; a manifest that cannot be read does both.
func readInflated(res *Result, expired func() bool) (previous, hashes bool, err error) {
	for _, manifest := range res.inflated {
		if expired() {
			return false, false, &RenderError{Reason: ReasonTimeout}
		}
		nodes, failed := decodeSource(manifest)
		previous = previous || failed || slices.ContainsFunc(nodes, declaresPreviousIdentity)
		hashes = hashes || failed || slices.ContainsFunc(nodes, declaresHash)
	}
	return previous, hashes, nil
}

// annotatesPreviousIdentity reports whether k gives the objects it loads or
// generates a previous identity: by commonAnnotations, or the options of its
// generators.
func annotatesPreviousIdentity(k *types.Kustomization) bool {
	maps := []map[string]string{k.CommonAnnotations}
	generates := false
	for _, genKind := range []string{configMapGeneratorID, secretGeneratorID} {
		args := generatorArgs(k, genKind)
		generates = generates || len(args) > 0
		for i := range args {
			if args[i].Options != nil {
				maps = append(maps, args[i].Options.Annotations)
			}
		}
	}
	// generatorOptions apply only to the generators of k.
	if k.GeneratorOptions != nil && generates {
		maps = append(maps, k.GeneratorOptions.Annotations)
	}
	return slices.ContainsFunc(maps, func(m map[string]string) bool {
		return slices.ContainsFunc(previousIdentityAnnotations, func(key string) bool { _, ok := m[key]; return ok })
	})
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
		case a.Generator != nil && a.Generator.Kind == helmGeneratorKind:
			// An entry makes any number of objects: they share what they answer at.
			continue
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
			res.unmapped(UnmappedSharedDocument, sharedKind(d), d.FileName)
		}
	}
}

// readFile returns file when the render read it, else "": an origin
// annotation a transformer or a variable wrote may hold data.
func (r *Renderer) readFile(file string) string {
	if _, ok := r.Source(file); ok {
		return file
	}
	return ""
}

// generatorKind returns kind when it is a built-in generator's, else "": the
// origin annotation that records it may hold data.
func generatorKind(kind string) string {
	if kind == configMapGeneratorID || kind == secretGeneratorID {
		return kind
	}
	return ""
}

// sharedKind is the kind of an object attributed to a source document or
// generator entry: one the source declares, which the match compared.
func sharedKind(d *model.ResolvedHelm) string {
	if g := d.Kustomize.Generator; g != nil {
		return g.Kind
	}
	return d.Kustomize.Kind
}

// declaredKind returns kind when a document of file declares it, else "": a
// rendered kind may hold data a replacement copied there.
func (r *Renderer) declaredKind(file, kind string) string {
	if slices.ContainsFunc(r.sourceDocuments(file), func(d sourceDoc) bool { return d.kind == kind }) {
		return kind
	}
	return ""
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
// parent's objects). Reads are symlink-resolved: a kustomization is known by
// its decoded entry whatever the target file is named, and one named as a
// kustomization without an entry is unproven. ambiguous reports generator
// entries that are not unambiguous (generatorEntries): what generators make
// or merge into is then proven entry by entry (see provesEntry), and the
// names of the render may be rewritten (see generatedMode). A transformer
// configuration that renames only objects of the kinds its field specs name
// leaves mode to the others: renamed holds those kinds, which renameAny
// applies to (see kindMode). facts records what may still prove an object's
// source past ambiguous generators or a patch that replaces annotations
// whole, which renames nothing but makes Kustomize forget the names an object
// had.
func (r *Renderer) renameMode(reads []string, loadedDirs map[string][]string) (mode renameMode, ambiguous bool,
	renamed map[string]bool, facts renameFacts) {
	mode = renameNone
	facts = renameFacts{wipers: map[string]bool{}, modes: map[string]renameMode{}}
	gens := &facts.generators
	for _, p := range reads {
		r.cache.mu.Lock()
		_, decoded := r.cache.kusts[p]
		r.cache.mu.Unlock()
		if !decoded && !IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		k, ok := r.Kustomization(p)
		if ok && !gens.add(p, k) {
			ambiguous = true
		}
		if !ok {
			return renameAny, true, nil, facts
		}
		dirs := kustomizationDirs(p, loadedDirs)
		m := r.kustomizationMode(dirs, k, map[string]bool{annotationWipesField: true})
		if m == renameAny {
			kinds, ok := r.configurationRenames(dirs, k)
			if !ok || kinds[""] {
				return renameAny, ambiguous, nil, facts
			}
			if m = r.kustomizationMode(dirs, k, map[string]bool{configurationsField: true, annotationWipesField: true}); m == renameAny {
				return renameAny, ambiguous, nil, facts
			}
			if renamed == nil {
				renamed = map[string]bool{}
			}
			for kind := range kinds {
				renamed[kind] = true
			}
		}
		mode = min(mode, m)
		facts.modes[p] = m
		if len(k.Patches) > 0 && !r.keepsIdentity(dirs, k, false) {
			// Its patches keep identity only by letting wipes through.
			facts.wipers[p] = true
		}
	}
	return mode, ambiguous, renamed, facts
}

// annotationWipesField, set in the fields renames leaves aside, lets a
// patches entry replace annotations whole (see wipesAnnotations).
const annotationWipesField = "annotation wipes"

// renameFacts are what renameMode read of a render beyond its mode. wipers
// are the kustomizations whose patches entries replace an object's
// annotations whole, and modes how far each kustomization renames by itself.
// Kustomize applies those entries before the namespace and the affixes of
// their own kustomization, and forgets the names the objects they patch had:
// that is safe only for an object nothing renamed first. generators are the
// generator entries of the kustomizations.
type renameFacts struct {
	wipers     map[string]bool
	modes      map[string]renameMode
	generators generatorEntries
}

// wipedMode is mode for an object of file, or renameAny when a kustomization
// that replaces annotations whole may patch the object after another renamed
// it: one on the chain to file renames below one that wipes. With wipes, file
// must be reached by a single chain.
func (g *loadGraph) wipedMode(mode renameMode, file string) renameMode {
	if mode == renameAny || len(g.facts.wipers) == 0 {
		return mode
	}
	chain := g.chains[file]
	if chain == nil || g.count(file) != 1 {
		return renameAny
	}
	for i, p := range chain {
		if !g.facts.wipers[p] {
			continue
		}
		for _, below := range chain[i+1:] {
			if m, ok := g.facts.modes[below]; !ok || m != renameNone {
				return renameAny
			}
		}
	}
	return mode
}

// kustomizationMode is how far k, loaded from dirs, can rename, the fields of
// also aside.
func (r *Renderer) kustomizationMode(dirs []string, k *types.Kustomization, also map[string]bool) renameMode {
	affixes := map[string]bool{}
	for _, fields := range []map[string]bool{affixFields, also} {
		for f := range fields {
			affixes[f] = true
		}
	}
	switch {
	case !r.renames(dirs, k, also):
		return renameNone
	case !r.renames(dirs, k, affixes) && k.Kind != types.ComponentKind:
		return renameAffix
	}
	return renameAny
}

// kindMode is how far the render can rename an object of kind, given what
// renameMode returned.
func kindMode(mode renameMode, renamed map[string]bool, kind string) renameMode {
	if renamed[kind] {
		return renameAny
	}
	return mode
}

// generatorKinds are the kinds of the objects Kustomize's generators make, and
// so the kinds a generator entry may merge into and hash.
var generatorKinds = map[string]bool{"ConfigMap": true, "Secret": true}

// generatedMode is how far the render may rename an object of kind, generated
// or not: renameAny for one a generator may make or merge into when the
// generator entries are ambiguous, else mode.
func generatedMode(mode renameMode, ambiguous, generated bool, kind string) renameMode {
	if ambiguous && (generated || generatorKinds[kind]) {
		return renameAny
	}
	return mode
}

// generatorEntries proves generated names unambiguous across the graph: every
// entry creates (merge and replace keep the base origin under another
// kustomization's options), and no entry name repeats, in any namespace or
// level. Entries may hash differently: each is matched by its own hashing.
// Short of that, it proves one entry, or an object of a generator's kind, apart
// (see provesEntry and provesObject).
type generatorEntries struct {
	names map[string]bool
	// entries counts the entries of each kind, namespace and name.
	entries map[generatorKey]int
	// merging are the names of the entries of each kind that merge, which
	// keep the origin of the object they merge into.
	merging map[string][]string
	// replacing are the names of the entries that replace, by kind and
	// kustomization: the object they replace takes the origin of theirs.
	replacing map[kindIn][]string
}

// kindIn is a kind in a kustomization file.
type kindIn struct {
	kind, file string
}

// generatedKinds are the kinds of what each built-in generator makes.
var generatedKinds = map[string]string{configMapGeneratorID: "ConfigMap", secretGeneratorID: "Secret"}

// generatorKey is an entry by the kind of what it generates, its namespace
// and its name.
type generatorKey struct {
	kind, namespace, name string
}

// add records the generator entries of k, the kustomization at path, and
// reports whether they leave the graph's entries unambiguous.
func (g *generatorEntries) add(path string, k *types.Kustomization) bool {
	if g.names == nil {
		g.names, g.entries, g.merging = map[string]bool{}, map[generatorKey]int{}, map[string][]string{}
		g.replacing = map[kindIn][]string{}
	}
	ok := true
	for genKind, kind := range generatedKinds {
		args := generatorArgs(k, genKind)
		for i := range args {
			a := &args[i]
			if (a.Behavior != "" && a.Behavior != generatorCreate) || g.names[a.Name] {
				ok = false
			}
			switch a.Behavior {
			case "", generatorCreate:
			case generatorReplace:
				key := kindIn{kind: kind, file: path}
				g.replacing[key] = append(g.replacing[key], a.Name)
			default:
				g.merging[kind] = append(g.merging[kind], a.Name)
			}
			g.names[a.Name] = true
			g.entries[generatorKey{kind: kind, namespace: a.Namespace, name: a.Name}]++
		}
	}
	return ok
}

// provesEntry reports whether the object rendered as rendered from a generator
// entry of genKind in file, under the affixes of its chain, is that entry's
// alone: the only entry of its kind, namespace and name, which nothing merges
// into or replaces (see provesObject).
func (g *generatorEntries) provesEntry(genKind, file, rendered, prefix, suffix string, entry *types.GeneratorArgs) bool {
	kind := generatedKinds[genKind]
	return g.entries[generatorKey{kind: kind, namespace: entry.Namespace, name: entry.Name}] == 1 &&
		g.provesObject(kind, file, rendered, prefix, suffix)
}

// provesObject reports whether no generator entry merges into or replaces the
// object of kind, from file, rendered as rendered under the affixes of its
// chain. Kustomize merges or replaces the object that has, or had, the
// entry's name, before the affixes of the entry's level and above and before
// the hash, and the result keeps the object's name. A merge keeps the
// object's origin, so it may come from any level above; a replace gives it
// its own kustomization's, the object having had any affixes below.
func (g *generatorEntries) provesObject(kind, file, rendered, prefix, suffix string) bool {
	names := baseNames(rendered, prefix, suffix)
	return len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool {
		return slices.ContainsFunc(g.merging[kind], func(m string) bool { return affixedAs(m, n, prefix, suffix) }) ||
			slices.ContainsFunc(g.replacing[kindIn{kind: kind, file: file}],
				func(m string) bool { return strings.Contains(n, m) })
	})
}

// baseNames returns the names rendered may have had before the affixes of its
// chain, with and without a hash.
func baseNames(rendered, prefix, suffix string) []string {
	var names []string
	for _, r := range []string{rendered, hashSuffix.ReplaceAllString(rendered, "")} {
		if len(r) >= len(prefix)+len(suffix) && strings.HasPrefix(r, prefix) && strings.HasSuffix(r, suffix) {
			names = append(names, r[len(prefix):len(r)-len(suffix)])
		}
	}
	return names
}

// affixedAs reports whether name is n under the inner part of the affixes of
// its chain: what the levels below some level added.
func affixedAs(name, n, prefix, suffix string) bool {
	for i := range len(prefix) + 1 {
		inner := prefix[i:] + n
		if strings.HasPrefix(name, inner) && strings.HasPrefix(suffix, name[len(inner):]) {
			return true
		}
	}
	return false
}

// identitySafe are the kustomization fields that cannot change an object's
// name: labels and annotations on their built-in field specs, images,
// replicas, inputs, generators and inflated charts with their options (the hash is matched apart),
// variables, whose built-in field specs name no identity field (a
// configuration that adds one is not safe), and metadata of the build
// itself. Any other field, including one added to the schema later, may
// rename: namespace renames Namespace objects.
var identitySafe = map[string]bool{
	"TypeMeta": true, "MetaData": true, "CommonLabels": true, "CommonAnnotations": true,
	"Labels": true, "Images": true, "ImageTags": true, "Replicas": true, "Resources": true, "Components": true,
	"Bases": true, "ConfigMapGenerator": true, "SecretGenerator": true, "GeneratorOptions": true,
	"SortOptions": true, "BuildMetadata": true, "Vars": true,
	// Inflated charts add objects of their own and rename none.
	"HelmCharts": true, "HelmGlobals": true, "HelmChartInflationGenerator": true,
}

// kustomizationDirs returns the directories the kustomization file at path
// was loaded from, which Kustomize resolves its entries from: its own, unless
// it is linked from others.
func kustomizationDirs(path string, loadedDirs map[string][]string) []string {
	if dirs := loadedDirs[path]; len(dirs) > 0 {
		return dirs
	}
	return []string{filepath.Dir(path)}
}

// renames reports whether k, loaded from dirs, sets a field that can rename an
// object: one outside identitySafe and also, patches and replacements unless
// keepsIdentity proves they cannot from each of dirs, transformer
// configurations unless configurationsKeepIdentity does, transformers unless
// transformersWriters proves what they write, and labels with their own field
// specs, which can target metadata/name.
func (r *Renderer) renames(dirs []string, k *types.Kustomization, also map[string]bool) bool {
	v := reflect.ValueOf(k).Elem()
	patchesSafe := -1
	for i := 0; i < v.NumField(); i++ {
		n := v.Type().Field(i).Name
		if v.Field(i).IsZero() || identitySafe[n] || also[n] ||
			n == configurationsField && r.configurationsKeepIdentity(dirs, k) {
			continue
		}
		if n == "Transformers" {
			if _, ok := r.transformersWriters(dirs, k); ok {
				continue
			}
			return true
		}
		if !patchFields[n] {
			return true
		}
		if patchesSafe < 0 {
			patchesSafe = 0
			if r.keepsIdentity(dirs, k, also[annotationWipesField]) {
				patchesSafe = 1
			}
		}
		if patchesSafe == 0 {
			return true
		}
	}
	return slices.ContainsFunc(k.Labels, func(l types.Label) bool { return len(l.FieldSpecs) > 0 })
}

func (r *Renderer) mapResource(res *Result, rs *resource.Resource, g *loadGraph, mode renameMode) (model.ResolvedHelm, bool) {
	if r.mapHook != nil {
		r.mapHook(rs.GetName())
	}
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

	mode = r.attributeSource(res, origin, attr, &doc, g, mode)
	if doc.SourceDocumentIndex < 0 && attr.Generator == nil && doc.FileName != rootKust {
		res.unmapped(UnmappedNoDocument, r.declaredKind(doc.FileName, attr.Kind), r.readFile(doc.FileName))
	}
	file, index := doc.FileName, doc.SourceDocumentIndex
	r.attributeWriters(attr, rs, res.LoadedDirs, g, g.record(attr, file), g.count(file) == 1, mode,
		sourceRef{r: r, file: file, index: index})
	attr.CallSite, attr.CallSiteIgnored = r.callSite(g, doc.FileName)
	doc.OriginalData, _ = r.Source(doc.FileName)
	return doc, true
}

// attributeSource maps a rendered resource to the file a developer edits: the
// generating kustomization entry, its source document, or the root
// kustomization when the origin is unusable. It returns mode as it applies
// to that file (see wipedMode).
func (r *Renderer) attributeSource(res *Result, origin *resource.Origin, attr *model.KustomizeAttribution,
	doc *model.ResolvedHelm, g *loadGraph, mode renameMode) renameMode {
	rootKust := g.rootKust
	switch {
	case origin != nil && origin.ConfiguredIn != "":
		configuredPath := filepath.Clean(filepath.Join(res.Root, filepath.FromSlash(origin.ConfiguredIn)))
		doc.FileName = r.canonical(configuredPath)
		attr.SourcePaths = []string{configuredPath, doc.FileName}
		mode = g.wipedMode(mode, doc.FileName)
		// Built-in generators record only their kind in the origin: the
		// namespace comes from the matched entry.
		entry := r.matchGenerator(attr, g, doc.FileName, origin.ConfiguredBy.Kind, mode)
		if entry == nil {
			res.unmapped(UnmappedNoEntry, generatorKind(origin.ConfiguredBy.Kind), r.readFile(doc.FileName))
			entry = &types.GeneratorArgs{}
		}
		attr.Generator = &model.KustomizeGenerator{Kind: origin.ConfiguredBy.Kind, Name: entry.Name}
		attr.SourceName, attr.SourceNamespace = entry.Name, entry.Namespace
	case origin != nil && origin.Path != "" && origin.Repo == "":
		originPath := filepath.Clean(filepath.Join(res.Root, filepath.FromSlash(origin.Path)))
		doc.FileName = r.canonical(originPath)
		if chart, ok := r.cache.inflatedFileAt(doc.FileName); ok {
			// An object of an inflated chart is generated: it has no source file,
			// and answers at the helmCharts entry that makes it.
			doc.FileName = chart.kustomization
			attr.SourcePaths = []string{chart.kustomization}
			attr.Generator = &model.KustomizeGenerator{Kind: helmGeneratorKind, Name: chart.chart}
			if !chart.unique {
				attr.Generator.Name = ""
			}
			attr.SourceName, attr.SourceNamespace = attr.RenderedName, attr.RenderedNamespace
			return mode
		}
		attr.SourcePaths = []string{originPath, doc.FileName}
		mode = g.wipedMode(mode, doc.FileName)
		idx, src := r.matchDocument(attr, g, doc.FileName, mode)
		if idx >= 0 && g.ambiguousGenerators && generatorKinds[attr.Kind] && !r.provesDocument(g, attr, doc.FileName, mode) {
			// A generator entry may merge into it, or into another document.
			return renameAny
		}
		doc.SourceDocumentIndex = idx
		if idx >= 0 {
			attr.SourceName, attr.SourceNamespace = src.name, src.namespace
		}
	default:
		res.unmapped(UnmappedNoOrigin, "", "")
		doc.FileName = rootKust
		attr.SourcePaths = []string{rootKust}
	}
	return mode
}

// provesDocument reports whether no generator entry merges into or replaces
// the object of a generator's kind attr renders from file (see
// provesObject). A merge also reaches an object by a name it declares it
// had, which its rendered name does not tell: a document of the file that
// declares a previous identity proves nothing apart from a merge. Only a
// ConfigMap or a Secret, or an item of a collection, may be one: a previous
// identity keeps the object's group and version, which a generator's core
// kinds do not share with any other kind.
func (r *Renderer) provesDocument(g *loadGraph, attr *model.KustomizeAttribution, file string, mode renameMode) bool {
	gens := &g.facts.generators
	prefix, suffix, _ := r.affixes(g, g.record(attr, file), mode, g.count(file))
	return gens.provesObject(attr.Kind, file, attr.RenderedName, prefix, suffix) &&
		(len(gens.merging[attr.Kind]) == 0 || !slices.ContainsFunc(r.sourceDocuments(file), func(d sourceDoc) bool {
			return d.previous && (generatorKinds[d.kind] || d.list)
		}))
}

// attributeWriters records which fields the kustomizations above attr's source
// may have written, and what the patches among them write in rs. Patches are
// followed only where nothing renames but namespaces and name affixes: each
// then selects the object under the identities those leave (see
// sourceTarget). A generated object has no source file to write.
func (r *Renderer) attributeWriters(attr *model.KustomizeAttribution, rs *resource.Resource,
	loadedDirs map[string][]string, g *loadGraph, chain []string, proven bool, mode renameMode, object sourceRef) {
	if attr.Generator != nil {
		return
	}
	levels, ok := r.writerLevels(chain, loadedDirs)
	proven = proven && ok
	// A transformer configuration may write fields of the object's kind,
	// which no entry or patch accounts for.
	configured := g.configuredFor(attr.Kind)
	if mode != renameAny {
		w := orWriters(r.fieldWriters(g, levels, proven, true, chainFollowed{}), configured)
		if !w.Any {
			if g.patches == nil {
				g.patches = newRenderPatches()
				g.patches.declared = g.declared
			}
			if patches, followed, ok := r.patchWrites(rs, attr, levels, loadedDirs, g.patches, w, object); ok {
				attr.Writers, attr.Patches = orWriters(r.fieldWriters(g, levels, proven, true, followed), configured), patches
				return
			}
		}
	}
	attr.Writers = orWriters(r.fieldWriters(g, levels, proven, false, chainFollowed{}), configured)
}

// writerLevel is a kustomization that may write an object, at path, and
// whether it is an overlay of the object (see model.KustomizePatchNode.Overlay).
type writerLevel struct {
	path    string
	overlay bool
}

// maxComponentDepth bounds how deep components nest under one level: past it,
// the levels are not told.
const maxComponentDepth = 32

// writerLevels returns the kustomizations that may write an object whose
// source chain lists, outermost first: those of chain, and the components
// that apply to the object in between. A kustomization applies its
// components to what its resources and generators made, in the order it lists
// them, before its own transformers, and a component does the same with its
// own components: a level's components follow it, the last one listed first.
// Of the components of a level the chain goes through by one of them, only
// those listed after that one apply. A component is an overlay of the object
// when the level that lists it is: the source's own kustomization is not, and
// every one above it is. ok is false when a kustomization cannot be read, or
// a component's kustomization file is not the only one of its directory or is
// loaded from several directories.
func (r *Renderer) writerLevels(chain []string, loadedDirs map[string][]string) ([]writerLevel, bool) {
	var levels []writerLevel
	var expand func(path string, overlay bool, from int, depth int) bool
	// expand adds the kustomization at path, then the components it lists from
	// index from on that apply after the chain's next level.
	expand = func(path string, overlay bool, from, depth int) bool {
		k, ok := r.Kustomization(path)
		if !ok || depth > maxComponentDepth {
			return false
		}
		levels = append(levels, writerLevel{path: path, overlay: overlay})
		for i := len(k.Components) - 1; i >= from; i-- {
			c, ok := r.componentKustomization(path, k.Components[i], loadedDirs)
			if !ok || !expand(c, overlay, 0, depth+1) {
				return false
			}
		}
		return true
	}
	for i, p := range chain {
		overlay := i == 0 || i < len(chain)-1
		from := 0
		if i+1 < len(chain) {
			k, ok := r.Kustomization(p)
			if !ok {
				return nil, false
			}
			// The next level, reached through a component of p, is applied
			// after the components before it.
			for j, e := range k.Components {
				if c, ok := r.componentKustomization(p, e, loadedDirs); ok && c == chain[i+1] {
					from = j + 1
				}
			}
		}
		if !expand(p, overlay, from, 0) {
			return nil, false
		}
	}
	return levels, true
}

// componentKustomization returns the kustomization file of the component entry
// e of the kustomization at kust, as the load graph reaches it: the only one
// in the directory e names, loaded from that directory alone.
func (r *Renderer) componentKustomization(kust, e string, loadedDirs map[string][]string) (string, bool) {
	dir := r.canonical(filepath.Join(filepath.Dir(kust), filepath.FromSlash(e)))
	found := ""
	for _, name := range KustomizationFileNames {
		child := r.canonical(filepath.Join(dir, name))
		if _, ok := r.Kustomization(child); !ok {
			continue
		}
		if found != "" || filepath.Dir(child) != dir || len(loadedDirs[child]) > 1 {
			return "", false
		}
		found = child
	}
	return found, found != ""
}

// fieldWriters summarizes which fields the kustomizations of levels, the ones
// above a source and the components applied to it, may write: their patches
// aside when patchesApart, and their images, replicas, labels and annotations
// aside when followed. An unproven chain, or a source loaded through several,
// may be written by anything. Names and namespaces are also written from
// outside the chain: a generator's hash or a rename in a sibling base rewrites
// the references to it from every object the render root loads.
func (r *Renderer) fieldWriters(g *loadGraph, levels []writerLevel, proven, patchesApart bool,
	followed chainFollowed) model.KustomizeWriters {
	if levels == nil || !proven {
		return model.KustomizeWriters{Any: true}
	}
	var w model.KustomizeWriters
	for _, at := range levels {
		p := at.path
		k, ok := r.Kustomization(p)
		if !ok {
			return model.KustomizeWriters{Any: true}
		}
		kw := r.levelWriters(g, p, k, patchesApart, followed)
		w.Any = w.Any || kw.Any
		w.Images = w.Images || kw.Images
		w.Replicas = w.Replicas || kw.Replicas
		w.Metadata = w.Metadata || kw.Metadata
	}
	w.Any = w.Any || g.renames.Any
	w.Names, w.Namespaces = g.renames.Names, g.renames.Namespaces
	// Kustomize fills variables once patches have selected, from any
	// kustomization of the render: a reference in a label or an annotation is
	// not what a selector saw, whatever the labels entries replayed.
	w.Metadata = w.Metadata || g.renames.Metadata
	return w
}

// levelWriters is what the kustomization k at p may write in the objects
// below it, its fields' writes aside as fieldWriters says, and its
// transformers entries' added.
func (r *Renderer) levelWriters(g *loadGraph, p string, k *types.Kustomization, patchesApart bool,
	followed chainFollowed) model.KustomizeWriters {
	kw := kustomizationWriters(k, patchesApart)
	kw.Images, kw.Replicas = kw.Images && !followed.images, kw.Replicas && !followed.replicas
	kw.Metadata = kw.Metadata && !followed.metadata
	if len(k.Transformers) > 0 {
		tw, ok := r.transformersWriters(kustomizationDirs(p, g.loadedDirs), k)
		kw.Any = kw.Any || !ok
		kw.Images, kw.Replicas, kw.Metadata = kw.Images || tw.Images, kw.Replicas || tw.Replicas, kw.Metadata || tw.Metadata
	}
	return kw
}

// renderRenames returns what may rename across the whole render, read once
// before mapping: Names and Namespaces from any kustomization, and Any when
// one cannot be read. A kustomization, a resource the render loads or an
// object of a chart it inflated may also declare a previous identity, under
// which Kustomize resolves references and may rewrite any of them, a
// subject's namespace as well as a name: Any; or ask for a name to be hashed:
// Names. A kustomization that may rename beyond affixes (mode) may add that
// hash too, by a patch or a transformer.
func (r *Renderer) renderRenames(g *loadGraph, res *Result, mode renameMode, expired func() bool) (model.KustomizeWriters, error) {
	w := r.kustomizationRenames(g)
	if w.Any {
		return w, nil
	}
	if expired() {
		return w, &RenderError{Reason: ReasonTimeout}
	}
	w.Names = w.Names || mode == renameAny
	for _, p := range r.resourceFiles(g, res) {
		if expired() {
			return w, &RenderError{Reason: ReasonTimeout}
		}
		for _, d := range r.sourceDocuments(p) {
			if d.previous {
				return model.KustomizeWriters{Any: true}, nil
			}
			w.Names = w.Names || d.hashes
		}
	}
	previous, hashes, err := readInflated(res, expired)
	w.Any, w.Names = previous, w.Names || hashes
	return w, err
}

// kustomizationRenames is what the kustomizations of the render may rename,
// and Metadata when one declares variables, which fill labels and annotations
// anywhere in the build.
func (r *Renderer) kustomizationRenames(g *loadGraph) model.KustomizeWriters {
	var w model.KustomizeWriters
	for p := range g.kusts {
		k, ok := r.Kustomization(p)
		if !ok || annotatesPreviousIdentity(k) {
			return model.KustomizeWriters{Any: true}
		}
		// A hash of a generated name, or of the names commonAnnotations ask
		// to hash, renames what refers to them.
		w.Names = w.Names || k.NamePrefix != "" || k.NameSuffix != "" || generatorsHash(k) ||
			k.CommonAnnotations[needsHashAnnotation] == hashEnabled
		w.Namespaces = w.Namespaces || k.Namespace != ""
		w.Metadata = w.Metadata || len(k.Vars) > 0 //nolint:staticcheck // legacy vars still render
	}
	return w
}

// resourceFiles returns the files the render read that are neither
// kustomizations nor read only as a generator's data, which Kustomize does
// not parse as objects: one an entry also lists, or read while a load is
// unproven, is kept.
func (r *Renderer) resourceFiles(g *loadGraph, res *Result) []string {
	listed := map[string]bool{}
	for _, files := range g.listed {
		for _, f := range files {
			listed[f] = true
		}
	}
	data := r.GeneratorInputs(res.Reads, res.LoadedDirs)
	var out []string
	for _, p := range res.Reads {
		_, kust := r.Kustomization(p)
		_, generated := data[p]
		if !kust && (!generated || listed[p] || len(g.unproven) > 0) {
			out = append(out, p)
		}
	}
	return out
}

// kustomizationWriters reports which fields k may write in the objects below
// it. The fields that load or generate objects, order the build or only
// configure patches write none; the field transformers write what their name
// suggests. Any other field that is set may write any field, including one
// added to the schema later, so a transformer this does not know of fails
// toward the object's start. Patches and replacements write any field too,
// unless patchesApart: then what they write is followed apart.
func kustomizationWriters(k *types.Kustomization, patchesApart bool) model.KustomizeWriters {
	w := model.KustomizeWriters{
		Images:   len(k.Images) > 0 || len(k.ImageTags) > 0, //nolint:staticcheck // legacy imageTags
		Replicas: len(k.Replicas) > 0,
		Metadata: len(k.Labels) > 0 || len(k.CommonAnnotations) > 0 || len(k.BuildMetadata) > 0 ||
			len(k.CommonLabels) > 0, //nolint:staticcheck // legacy commonLabels
	}
	// A label with field specs of its own can write any field.
	w.Any = slices.ContainsFunc(k.Labels, func(l types.Label) bool { return len(l.FieldSpecs) > 0 })
	rest := *k
	rest.TypeMeta, rest.MetaData = types.TypeMeta{}, nil
	// Components write what their own fields do, as levels of their own (see
	// writerLevels).
	rest.Resources, rest.Bases, rest.Components = nil, nil, nil //nolint:staticcheck // legacy bases
	rest.GeneratorOptions, rest.SortOptions, rest.OpenAPI = nil, nil, nil
	rest.HelmGlobals, rest.HelmCharts, rest.HelmChartInflationGenerator = nil, nil, nil //nolint:staticcheck // legacy chart inflation
	rest.Images, rest.ImageTags, rest.Replicas = nil, nil, nil                          //nolint:staticcheck // legacy imageTags
	rest.NamePrefix, rest.NameSuffix, rest.Namespace = "", "", ""
	rest.ConfigMapGenerator, rest.SecretGenerator = nil, nil
	// What transformers write is added by fieldWriters, which reads them.
	rest.Transformers = nil
	// What configurations write is added by attributeWriters, for the kinds
	// they name (configuredWriters).
	rest.Configurations = nil
	rest.Labels, rest.CommonLabels, rest.CommonAnnotations, rest.BuildMetadata = nil, nil, nil, nil //nolint:staticcheck // legacy commonLabels
	if patchesApart {
		// Replacements are followed with the patches (see patchWriter.replacements).
		rest.Patches, rest.PatchesStrategicMerge, rest.PatchesJson6902 = nil, nil, nil //nolint:staticcheck // legacy patch fields
		rest.Replacements = nil
	}
	// A variable writes its value in place of a $(NAME) reference, at the line
	// that holds it.
	rest.Vars = nil //nolint:staticcheck // legacy vars still render
	w.Any = w.Any || !reflect.ValueOf(rest).IsZero()
	return w
}

// generatorsHash reports whether a generator entry of k may add a hash suffix
// to the name of what it generates, which rewrites every reference to it.
// Kustomize hashes names once, after the whole build, the objects its build
// annotation marks: an entry marks its object unless generatorOptions or its
// own options disable the hash, and a merge or replace keeps the merging
// entry's mark. A hashed name thus needs an entry that may hash, and the
// render's names are checked over all its kustomizations (renderRenames).
func generatorsHash(k *types.Kustomization) bool {
	for _, genKind := range []string{configMapGeneratorID, secretGeneratorID} {
		args := generatorArgs(k, genKind)
		for i := range args {
			if !generatorHashDisabled(k, &args[i]) {
				return true
			}
		}
	}
	return false
}

// matchGenerator returns the generator entry of genKind in file attr renders,
// unless another entry may make, merge into or replace what it renders.
func (r *Renderer) matchGenerator(attr *model.KustomizeAttribution, g *loadGraph, file, genKind string,
	mode renameMode) *types.GeneratorArgs {
	prefix, suffix, ok := r.affixes(g, g.record(attr, file), mode, g.count(file))
	if !ok {
		return nil
	}
	entry := r.generatorName(file, genKind, attr.RenderedName, prefix, suffix)
	if entry != nil && g.ambiguousGenerators &&
		!g.facts.generators.provesEntry(genKind, file, attr.RenderedName, prefix, suffix, entry) {
		return nil
	}
	return entry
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
	nodes, failed := decodeSource(content)
	docs := make([]sourceDoc, 0, len(nodes)+1)
	for _, node := range nodes {
		var d struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
		}
		_ = node.Decode(&d)
		docs = append(docs, sourceDoc{kind: d.Kind, name: d.Metadata.Name, namespace: d.Metadata.Namespace,
			list: isCollection(node, d.Kind), schema: schemaCommented(node), identity: declaresIdentity(node),
			previous: declaresPreviousIdentity(node), hashes: declaresHash(node)})
	}
	if failed {
		docs = append(docs, sourceDoc{schema: true})
	}
	r.docs[path] = docs
	return docs
}

// sourceRef is an object's source document: the document at index of file,
// as sourceDocuments indexes them.
type sourceRef struct {
	r     *Renderer
	file  string
	index int
}

// schemaCommented reports whether the document may give a field its schema in
// a comment; an unknown document may.
func (s sourceRef) schemaCommented() bool {
	return s.r.sourceSchemaCommented(s.file, s.index)
}

// declaresIdentity reports whether the document writes an annotation that
// steers Kustomize's identity of it; an unknown document is reported on its
// file, whatever its patches write.
func (s sourceRef) declaresIdentity() bool {
	docs := s.r.sourceDocuments(s.file)
	return s.index >= 0 && s.index < len(docs) && docs[s.index].identity
}

// node returns the document, decoded once for all the objects of its file in a
// render. It is only read.
func (s sourceRef) node() (*yaml.Node, bool) {
	nodes := s.r.sourceNodes(s.file)
	if s.index < 0 || s.index >= len(nodes) || nodes[s.index] == nil {
		return nil, false
	}
	return nodes[s.index], true
}

// sourceNodes returns the documents of the source file, indexed as
// sourceDocuments indexes them: nil for the one that does not decode.
func (r *Renderer) sourceNodes(path string) []*yaml.Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	if nodes, ok := r.nodes[path]; ok {
		return nodes
	}
	content, _ := r.Source(path)
	nodes, failed := decodeSource(content)
	if failed {
		nodes = append(nodes, nil)
	}
	r.nodes[path] = nodes
	return nodes
}

// decodeSource decodes the documents of a source file the runtime YAML parser
// indexes. failed is set when one does not decode: it and the documents after
// it are unknown.
func decodeSource(content []byte) (nodes []*yaml.Node, failed bool) {
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			return nodes, false
		}
		if err != nil {
			return nodes, true
		}
		if !yamlparser.IsSkippedDocument(&node, true) {
			nodes = append(nodes, &node)
		}
	}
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

// generatorAnnotation returns the value of the annotation key the options of
// entry arg give the generated object, the entry's over k's.
func generatorAnnotation(k *types.Kustomization, arg *types.GeneratorArgs, key string) string {
	for _, o := range []*types.GeneratorOptions{arg.Options, k.GeneratorOptions} {
		if o == nil {
			continue
		}
		if v, ok := o.Annotations[key]; ok {
			return v
		}
	}
	return ""
}

// generatorHashDisabled reports whether entry arg of k generates an object
// whose name Kustomize does not hash: generatorOptions or its options disable
// the hash, and do not ask for it by the needsHashSuffix annotation.
func generatorHashDisabled(k *types.Kustomization, arg *types.GeneratorArgs) bool {
	disabled := k.GeneratorOptions != nil && k.GeneratorOptions.DisableNameSuffixHash ||
		arg.Options != nil && arg.Options.DisableNameSuffixHash
	return disabled && generatorAnnotation(k, arg, needsHashAnnotation) != hashEnabled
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
	var best *types.GeneratorArgs
	for i := range args {
		n := args[i].Name
		switch {
		case n == "" || !generatedAs(rendered, prefix+n+suffix, generatorHashDisabled(k, &args[i])):
		case best != nil:
			return nil
		default:
			best = &args[i]
		}
	}
	return best
}
