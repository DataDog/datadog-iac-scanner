package kustomize

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"sigs.k8s.io/kustomize/api/builtins" //nolint:staticcheck // the builtin plugins' own config decoding
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

// The codes of PlannedRoot.SkipDetail: what the planner refused, never what
// the input holds.
const (
	skipRemoteResource          = "remote_resource"
	skipNonLocalPath            = "non_local_path"
	skipPlugin                  = "plugin"
	skipCRDs                    = "crds"
	skipOpenAPI                 = "openapi"
	skipHelmChart               = "unsupported_helm_chart"
	skipImageName               = "invalid_image_name"
	skipUnsupportedTransformer  = "unsupported_transformer"
	skipReservedKeyWrite        = "reserved_key_write"
	skipVarInResourcePath       = "var_in_resource_path"
	skipInvalidKustomization    = "invalid_kustomization"
	skipUnreadableKustomization = "unreadable_kustomization"
	skipMultipleKustomizations  = "multiple_kustomization_files"
	skipNoKustomization         = "no_kustomization"
	skipCycle                   = "cycle"
	// skipUnreached: only a chart or a cycle references the directory, so no
	// render reaches it.
	skipUnreached = "unreached"
)

type plannedKustomization struct {
	k *types.Kustomization
	// refusal is why the render refuses k (a skip* code), empty when it does not.
	refusal string
	// refs are the entries k loads as files, as written. Its dependencies are
	// the local graph edges, which for a k that could not be decoded for
	// rendering come from decodePlanDependencies.
	refs kustomizationRefs
	// edgesKnown is false when the edges could not be read at all; every root
	// whose closure includes the node is then skipped.
	edgesKnown bool
	found      bool
}

// kustomizationRefs partitions the entries a kustomization loads as files, as
// written, by what Kustomize does with them.
type kustomizationRefs struct {
	// dependencies are the resources, bases and components: entries the render
	// follows, and so the graph edges.
	dependencies []string
	// fragments are the entries loaded only into transformers: patches,
	// replacements, configurations, transformer configuration files, and
	// patchesStrategicMerge entries that are not patch content.
	fragments []string
	// generated are the files handed to a configMapGenerator or secretGenerator,
	// and the env files of one: their contents become data of a generated object.
	generated []string
}

// refsOf returns the entries of k that load files. A patchesStrategicMerge
// entry is an inline patch, not a file, when Kustomize decodes it as a resource.
func refsOf(k *types.Kustomization) kustomizationRefs {
	var refs kustomizationRefs
	refs.dependencies = append(refs.dependencies, k.Resources...)
	refs.dependencies = append(refs.dependencies, k.Bases...) //nolint:staticcheck // legacy kustomizations still declare bases
	refs.dependencies = append(refs.dependencies, k.Components...)
	refs.fragments = append(refs.fragments, k.Configurations...)
	for _, p := range k.Patches {
		refs.fragments = append(refs.fragments, p.Path)
	}
	for _, p := range k.PatchesJson6902 { //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		refs.fragments = append(refs.fragments, p.Path)
	}
	for _, p := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy kustomizations still declare patchesStrategicMerge
		if !IsInlinePatch(string(p)) {
			refs.fragments = append(refs.fragments, string(p))
		}
	}
	for _, r := range k.Replacements {
		refs.fragments = append(refs.fragments, r.Path)
	}
	for _, t := range k.Transformers {
		if !IsInlinePatch(t) {
			refs.fragments = append(refs.fragments, t)
		}
	}
	for _, kind := range [...]string{configMapGeneratorID, secretGeneratorID} {
		args := generatorArgs(k, kind)
		for i := range args {
			g := &args[i]
			for _, source := range g.FileSources {
				refs.generated = append(refs.generated, fileSourcePath(source))
			}
			refs.generated = append(refs.generated, g.EnvSources...)
			if g.EnvSource != "" {
				refs.generated = append(refs.generated, g.EnvSource)
			}
		}
	}
	return refs
}

// fileSourcePath returns the file of a generator's file source, an entry being
// "path" or "key=path" as in Kustomize's ParseFileSource.
func fileSourcePath(source string) string {
	if _, file, found := strings.Cut(source, "="); found {
		return file
	}
	return source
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
	// SkipDetail is, for a ReasonPlanSkip, the fixed code of what the planner
	// refused (a skip* constant): never a name, path or value of the input.
	SkipDetail string
	// Closure maps each kustomization directory the root reaches to the
	// affixes applied to resources loaded there.
	Closure map[string]Affixes
	// Files holds the local entries the root's kustomizations list that are not
	// kustomizations themselves: the manifests it loads directly. A root that
	// cannot be rendered leaves them to the raw scan.
	Files map[string]struct{}
	// Fragments holds the local files the root's kustomizations load only into
	// transformers: patches, replacements and configurations. A root that
	// cannot be rendered leaves them to the raw scan too, even when another
	// root's render read them: no render reports what they set for this root.
	Fragments map[string]struct{}
	// Undecoded holds the directories of the kustomizations the render cannot
	// build, which Closure leaves out: no render covers what they list.
	Undecoded map[string]struct{}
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
// Planning stops when ctx ends and returns its error with no roots: a partial
// graph cannot tell which directories are top-level, so nothing is rendered
// and every file is scanned as written.
func Plan(ctx context.Context, dirs, chartRoots []string, read func(string) ([]byte, error),
	canonical func(string) (string, bool)) ([]PlannedRoot, error) {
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
	return selectRoots(ctx, known, display, charts, kusts, canonical)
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
		for _, child := range canonicalChildren(dir, graph[dir].refs.dependencies, canonical) {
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
//
// A referenced directory no root reaches, a member of a cycle nothing else
// references or a directory only a chart references, is planned too, skipped:
// no render reaches it, so it leaves its files and fragments to the raw scan,
// as any root that cannot be rendered does.
func selectRoots(ctx context.Context, known map[string]bool, display map[string]string, charts map[string]bool,
	kusts map[string]plannedKustomization, canonical func(string) (string, bool)) ([]PlannedRoot, error) {
	referenced := referencedNodes(known, kusts, canonical)
	visited := map[string]bool{}
	var out []PlannedRoot
	for node := range known {
		kustomization := kusts[node]
		if referenced[node] || charts[node] || isComponent(kustomization.k) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, planRoot(node, display[node], kusts, canonical, visited))
	}
	unreached, err := planUnreached(ctx, known, display, charts, kusts, canonical, referenced, visited)
	if err != nil {
		return nil, err
	}
	out = append(out, unreached...)
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	if err := ctx.Err(); err != nil {
		// The context ended while the last root was planned: its closure may be
		// cut short, and a skipped root is never rendered to report a timeout.
		return nil, err
	}
	return out, nil
}

// planUnreached plans the referenced directories no root reaches as skipped
// roots. The tops of the chains, those no other unreached directory
// references, come first, so each chain is planned once from its top whatever
// the names of its directories; what remains, the members of cycles, follows in
// name order.
func planUnreached(ctx context.Context, known map[string]bool, display map[string]string, charts map[string]bool,
	kusts map[string]plannedKustomization, canonical func(string) (string, bool),
	referenced, visited map[string]bool) ([]PlannedRoot, error) {
	var unreached []string
	for node := range known {
		if referenced[node] && !visited[node] && !charts[node] && !isComponent(kusts[node].k) {
			unreached = append(unreached, node)
		}
	}
	sort.Strings(unreached)
	inner := map[string]bool{}
	for _, node := range unreached {
		for _, child := range canonicalChildren(node, kusts[node].refs.dependencies, canonical) {
			if child != node {
				inner[child] = true
			}
		}
	}
	order := make([]string, 0, len(unreached))
	for _, wantInner := range [...]bool{false, true} {
		for _, node := range unreached {
			if inner[node] == wantInner {
				order = append(order, node)
			}
		}
	}
	var out []PlannedRoot
	for _, node := range order {
		if visited[node] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		root := planRoot(node, display[node], kusts, canonical, visited)
		root.Skip, root.SkipDetail = ReasonPlanSkip, cmp.Or(root.SkipDetail, skipUnreached)
		out = append(out, root)
	}
	return out, nil
}

func referencedNodes(known map[string]bool, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool)) map[string]bool {
	referenced := map[string]bool{}
	for dir, node := range kusts {
		for _, child := range canonicalChildren(dir, node.refs.dependencies, canonical) {
			if known[child] && child != dir {
				referenced[child] = true
			}
		}
	}
	return referenced
}

func isComponent(k *types.Kustomization) bool {
	return k != nil && k.Kind == types.ComponentKind
}

// planRoot plans the closure of dir and adds the directories it walks to
// visited.
func planRoot(dir, display string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool), visited map[string]bool) PlannedRoot {
	root := PlannedRoot{Dir: display, Closure: map[string]Affixes{}, Files: map[string]struct{}{},
		Fragments: map[string]struct{}{}, Undecoded: map[string]struct{}{}}
	if refusal := planClosure(dir, kusts, canonical, &root, visited); refusal != "" {
		root.Skip, root.SkipDetail = ReasonPlanSkip, refusal
	}
	return root
}

// loadKustomization reads the kustomization files of dir. A file that cannot
// be read, or whose edges cannot be decoded, leaves the node with unknown
// edges; it never fails the plan.
func loadKustomization(dir string, read func(string) ([]byte, error)) plannedKustomization {
	unknown := plannedKustomization{refusal: skipUnreadableKustomization, found: true}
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
		k, refs, refusal := decodeKustomizationForPlan(content)
		if k != nil {
			if refusal == "" {
				refusal = transformerFilesRefusal(dir, k.Transformers, read)
			}
			if refusal == "" {
				refusal = kustomizeKeysRefusal(dir, k, read)
			}
			files = append(files, plannedKustomization{
				k: k, refusal: refusal, refs: refs, edgesKnown: true, found: true,
			})
			continue
		}
		dependencies, ok := decodePlanDependencies(content)
		if !ok {
			return plannedKustomization{refusal: skipInvalidKustomization, found: true}
		}
		// Its fragments come from a lenient decoding of the whole file, and only
		// keep files in the raw scan: none when that fails.
		lenientRefs := kustomizationRefs{dependencies: dependencies}
		if lenient, ok := decodePlanLenient(content); ok {
			lenientRefs.fragments = refsOf(lenient).fragments
		}
		files = append(files, plannedKustomization{
			refusal: skipInvalidKustomization, refs: lenientRefs, edgesKnown: true, found: true,
		})
	}
	switch len(files) {
	case 0:
		return plannedKustomization{refusal: skipNoKustomization, edgesKnown: true}
	case 1:
		return files[0]
	}
	combined := plannedKustomization{refusal: skipMultipleKustomizations, edgesKnown: true, found: true}
	for _, file := range files {
		combined.refs.dependencies = append(combined.refs.dependencies, file.refs.dependencies...)
		combined.refs.fragments = append(combined.refs.fragments, file.refs.fragments...)
		combined.refs.generated = append(combined.refs.generated, file.refs.generated...)
	}
	return combined
}

// decodePlanLenient decodes a kustomization Kustomize refuses, as Kustomize
// reads keys (YAML to JSON, then encoding/json), ignoring unknown fields and
// normalizing as FixKustomization does. It reports false when the file does not
// decode that way.
func decodePlanLenient(content []byte) (*types.Kustomization, bool) {
	raw, err := yaml.YAMLToJSON(content)
	if err != nil {
		return nil, false
	}
	var k types.Kustomization
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, false
	}
	k.FixKustomization()
	return &k, true
}

// runsPlugins reports whether k runs generators, validators or inline
// transformers: their configurations can load any file and make objects of it.
// A transformers entry that is a file is a fragment, which the planner admits
// only when it configures builtin transformers (transformerFilesRefusal). Helm
// charts are not plugins here: the renderer inflates them itself (see inflate).
func runsPlugins(k *types.Kustomization) bool {
	// Kustomize reads a transformers entry as inline configuration when it
	// decodes as resources, as it reads a patchesStrategicMerge entry.
	return len(k.Generators) > 0 || len(k.Validators) > 0 || slices.ContainsFunc(k.Transformers, IsInlinePatch)
}

// builtinTransformerKinds are the builtin transformers a transformers entry
// may configure: those that load no file and keep names unhashed. Kustomize
// keeps its list internal (builtinhelpers). The patch, replacement and
// value-add kinds load files the planner does not follow, and HashTransformer
// hashes names no generator entry accounts for.
var builtinTransformerKinds = map[string]bool{
	annotationsTransformerKind: true, imageTagTransformerKind: true, labelTransformerKind: true,
	namespaceTransformerKind: true, prefixSuffixTransformerKind: true, prefixTransformerKind: true,
	suffixTransformerKind: true, replicaCountTransformerKind: true,
}

// The builtin transformer kinds whose writes mapping proves.
const (
	annotationsTransformerKind = "AnnotationsTransformer"
	imageTagTransformerKind    = "ImageTagTransformer"
	labelTransformerKind       = "LabelTransformer"
)

// The other builtin transformer kinds a transformers entry may configure.
const (
	namespaceTransformerKind    = "NamespaceTransformer"
	prefixSuffixTransformerKind = "PrefixSuffixTransformer"
	prefixTransformerKind       = "PrefixTransformer"
	suffixTransformerKind       = "SuffixTransformer"
	replicaCountTransformerKind = "ReplicaCountTransformer"
)

// transformerFilesRefusal checks that every transformers entry of the
// kustomization in dir is a file whose documents, decoded as Kustomize decodes
// them, all configure a kind of builtinTransformerKinds under the builtin
// apiVersion: Kustomize runs those statically linked, and refuses any other
// kind under the disabled plugin config (see run). A directory, a missing
// file or one that does not decode is refused, as is a configuration Kustomize
// cannot run safely (transformerConfigRefusal). Mapping proves what the label,
// annotation, image tag and replica count kinds write (transformersWriters);
// the renaming kinds leave the render's names and fields unproven. It returns
// skipUnsupportedTransformer, or skipReservedKeyWrite for a configuration that
// writes one of Kustomize's keys, when it refuses an entry, and empty otherwise.
func transformerFilesRefusal(dir string, entries []string, read func(string) ([]byte, error)) string {
	for _, entry := range entries {
		content, err := read(filepath.Join(dir, filepath.FromSlash(entry)))
		if err != nil {
			return skipUnsupportedTransformer
		}
		configs, err := resourceFactory.SliceFromBytes(content)
		if err != nil || len(configs) == 0 {
			return skipUnsupportedTransformer
		}
		for _, c := range configs {
			if c.GetApiVersion() != konfig.BuiltinPluginApiVersion || !builtinTransformerKinds[c.GetKind()] {
				return skipUnsupportedTransformer
			}
			if refusal := transformerConfigRefusal(c); refusal != "" {
				return refusal
			}
		}
	}
	return ""
}

// transformerConfigRefusal checks that a builtin transformer configuration,
// decoded by the transformer's own Config, writes no label or annotation of
// Kustomize's (kustomizeKey), which could rename the object or point its
// origin at another file, and has no image tag name that is not a pattern
// (see validateImages). Labels count whatever their field specs name, as they
// may name the annotations, and no field spec may name one of Kustomize's
// annotations (fieldSpecWritesKustomizeKeys): a prefix or a namespace written
// there rewrites the origin. It returns skipUnsupportedTransformer for a
// configuration that does not decode, skipReservedKeyWrite for one that writes
// a key of Kustomize's, and empty otherwise.
func transformerConfigRefusal(c *resource.Resource) string {
	content, err := c.AsYAML()
	if err != nil {
		return skipUnsupportedTransformer
	}
	specs, keys, err := transformerFieldSpecs(c.GetKind(), content)
	switch {
	case err != nil:
		return skipUnsupportedTransformer
	case slices.ContainsFunc(keys, kustomizeKey) ||
		slices.ContainsFunc(specs, func(spec types.FieldSpec) bool { return fieldSpecWritesKustomizeKeys(spec.Path) }):
		return skipReservedKeyWrite
	}
	return ""
}

// transformerFieldSpecs decodes a builtin transformer configuration with the
// transformer's own Config, and returns its field specs and the labels or
// annotations it adds. Kustomize runs a PrefixSuffixTransformer as a prefix
// and a suffix transformer configured from the same bytes.
func transformerFieldSpecs(kind string, content []byte) ([]types.FieldSpec, []string, error) {
	switch kind {
	case labelTransformerKind:
		p := &builtins.LabelTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, slices.Collect(maps.Keys(p.Labels)), err
	case annotationsTransformerKind:
		p := &builtins.AnnotationsTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, slices.Collect(maps.Keys(p.Annotations)), err
	case imageTagTransformerKind:
		p := &builtins.ImageTagTransformerPlugin{}
		err := p.Config(nil, content)
		if err == nil {
			err = validImageName(p.ImageTag.Name)
		}
		return p.FieldSpecs, nil, err
	case namespaceTransformerKind:
		p := &builtins.NamespaceTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, nil, err
	case replicaCountTransformerKind:
		p := &builtins.ReplicaCountTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, nil, err
	case prefixTransformerKind:
		p := &builtins.PrefixTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, nil, err
	case suffixTransformerKind:
		p := &builtins.SuffixTransformerPlugin{}
		err := p.Config(nil, content)
		return p.FieldSpecs, nil, err
	case prefixSuffixTransformerKind:
		prefix, _, err := transformerFieldSpecs(prefixTransformerKind, content)
		if err != nil {
			return nil, nil, err
		}
		suffix, _, err := transformerFieldSpecs(suffixTransformerKind, content)
		return slices.Concat(prefix, suffix), nil, err
	}
	return nil, nil, errRefused
}

// kustomizeKey reports whether an annotation is one Kustomize or kyaml reads
// back: the origin and the others of config.kubernetes.io, or one that
// steersIdentity.
func kustomizeKey(key string) bool {
	return strings.HasPrefix(key, "config.kubernetes.io/") || steersIdentity(key)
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
func canonicalChildren(dir string, dependencies []string, canonical func(string) (string, bool)) []string {
	entries := dependencies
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

// localFiles lists the entries Kustomize's file loader reads from disk, as
// paths canonicalized inside the repository: every entry but an HTTP(S) URL,
// relative to dir unless absolute. The render may refuse some of them, a name
// with an @ for one; they only keep files in the raw scan, so the more the
// safer.
func localFiles(dir string, entries []string, canonical func(string) (string, bool)) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		lower := strings.ToLower(entry)
		if entry == "" || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			continue
		}
		path := filepath.FromSlash(entry)
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		} else if !strings.EqualFold(filepath.VolumeName(path), filepath.VolumeName(dir)) {
			// Resolving a path on another volume, a network share on Windows,
			// would reach out of the checkout before confinement is checked.
			continue
		}
		if file, ok := canonical(path); ok {
			out = append(out, file)
		}
	}
	return out
}

// planClosure records the directories dir reaches with their affixes,
// visiting each directory once so a converging graph costs nodes plus edges,
// not once per path. It returns why the closure cannot render, the refusal of
// a kustomization or skipCycle, and empty when it can.
// A directory reached through several chains, or below one, is marked
// MultiChain with empty affixes: the affixes are path-dependent and unknown,
// so attribution must fail closed instead of using one arbitrary chain.
func planClosure(dir string, kusts map[string]plannedKustomization,
	canonical func(string) (string, bool), root *PlannedRoot, visited map[string]bool) string {
	planner := closurePlanner{
		kusts: kusts, canonical: canonical,
		closure: root.Closure, files: root.Files, fragments: root.Fragments, undecoded: root.Undecoded, steps: &root.steps,
		state: make(map[string]uint8), edges: make(map[string][]string),
	}
	refusal := planner.walk(dir, Affixes{})
	for d := range planner.state {
		visited[d] = true
	}
	if refusal != "" {
		return refusal
	}
	planner.markMultiChain(dir)
	return ""
}

type closurePlanner struct {
	kusts     map[string]plannedKustomization
	canonical func(string) (string, bool)
	closure   map[string]Affixes
	files     map[string]struct{}
	fragments map[string]struct{}
	undecoded map[string]struct{}
	steps     *int
	state     map[string]uint8 // 1 visiting, 2 done
	postorder []string
	edges     map[string][]string
}

// walk returns the first refusal met below dir, the closure's own first, and
// empty when there is none.
func (p *closurePlanner) walk(dir string, outer Affixes) string {
	switch p.state[dir] {
	case 1:
		return skipCycle
	case 2:
		return ""
	}
	*p.steps++
	node := p.kusts[dir]
	if node.k == nil {
		p.undecoded[dir] = struct{}{}
	}
	p.state[dir] = 1
	affixes := outer
	if node.k != nil {
		affixes = Affixes{Prefix: outer.Prefix + node.k.NamePrefix, Suffix: node.k.NameSuffix + outer.Suffix}
		p.closure[dir] = affixes
	}
	kids := canonicalChildren(dir, node.refs.dependencies, p.canonical)
	*p.steps += len(kids)
	for _, fragment := range localFiles(dir, node.refs.fragments, p.canonical) {
		p.fragments[fragment] = struct{}{}
	}
	refusal := node.refusal
	if refusal == "" && (node.k == nil || !node.edgesKnown) {
		refusal = skipInvalidKustomization
	}
	for _, child := range kids {
		if _, reachable := p.kusts[child]; !reachable {
			p.files[child] = struct{}{}
			continue
		}
		p.edges[dir] = append(p.edges[dir], child)
		if childRefusal := p.walk(child, affixes); refusal == "" {
			refusal = childRefusal
		}
	}
	p.state[dir] = 2
	p.postorder = append(p.postorder, dir)
	return refusal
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
