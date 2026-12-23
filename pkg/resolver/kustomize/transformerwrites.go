package kustomize

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/builtins" //nolint:staticcheck // the builtin plugins' own config decoding
	"sigs.k8s.io/kustomize/api/filters/imagetag"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

// imageFieldSpecs are the paths the images transformer reads image references
// from, besides every image of a containers or initContainers list, which it
// finds at any depth (see imagetag.LegacyFilter).
var imageFieldSpecs = func() types.FsSlice {
	specs := make(types.FsSlice, 0, len(model.KustomizeImageFieldSpecs))
	for _, path := range model.KustomizeImageFieldSpecs {
		specs = append(specs, types.FieldSpec{Path: path, CreateIfNotPresent: true})
	}
	return specs
}()

// replicaKinds are the kinds the replicas transformer writes spec.replicas of.
var replicaKinds = []string{"Deployment", "ReplicationController", "ReplicaSet", "StatefulSet"}

// crdKind is the kind the images transformer leaves alone.
const crdKind = "CustomResourceDefinition"

// chainFollowed says which of the images, replicas, and labels and
// annotations of an object's chain are followed in it: what they write is
// among its nodes, on the entry that wrote it, so they are not among its
// writers.
type chainFollowed struct {
	images, replicas, metadata bool
}

// chainLevel is a kustomization of the chain, at path, and whether it is an
// overlay of the object (see model.KustomizePatchNode.Overlay).
type chainLevel struct {
	path    string
	k       *types.Kustomization
	overlay bool
}

// replicaEntry is entry index of the replicas of levels[level].
type replicaEntry struct {
	level, index int
}

// level records k, at path, once its patches are recorded and its renames
// applied to the target: Kustomize applies its replicas and images after
// them, and the replicas entries name the object by any name it has had up to
// k. An entry of a kustomization above sets spec.replicas again.
func (w *patchWriter) level(path string, k *types.Kustomization, overlay bool) {
	w.levels = append(w.levels, chainLevel{path: path, k: k, overlay: overlay})
	if kind, _ := w.rendered[kindField].(string); !slices.Contains(replicaKinds, kind) {
		return
	}
	for i := range k.Replicas {
		named := func(id resid.ResId) bool { return id.Name == k.Replicas[i].Name }
		if len(w.target.GetMatchingResourcesByAnyId(named)) > 0 {
			w.replica = &replicaEntry{level: len(w.levels) - 1, index: i}
		}
	}
}

// transformers records what the images, replicas, labels and annotations of
// the chain's kustomizations write in the object, once the patches of the chain are
// recorded. Each applies to what the entries before it left, a
// kustomization's after those of the ones below it. A field they write is
// reported on the entry that wrote it, as one a patch writes is reported on
// the patch. What is not followed stays among the object's writers.
func (w *patchWriter) transformers() chainFollowed {
	// A transformers entry runs after its kustomization's fields and may write
	// what an entry did: no entry is the last writer.
	if slices.ContainsFunc(w.levels, func(at chainLevel) bool { return len(at.k.Transformers) > 0 }) {
		return chainFollowed{}
	}
	// The patches' nodes alone, which an entry's write must not overlap.
	patched := &model.KustomizePatches{Nodes: slices.Clone(w.out.Nodes), Reordered: w.out.Reordered}
	return chainFollowed{replicas: w.replicas(), images: w.images(patched), metadata: w.metadata(patched)}
}

// kustEntries are the entries of a kustomization as written.
type kustEntries struct {
	nodes  inlineNodes
	served bool
}

// entriesOf returns the entries of the kustomization at path, decoded once
// for all the objects of the render.
func (w *patchWriter) entriesOf(path string) *kustEntries {
	if e, ok := w.entries[path]; ok {
		return e
	}
	e := &kustEntries{}
	if _, ok := w.r.Source(path); ok {
		e.nodes, e.served = inlinePatchNodes(w.r, path), true
	}
	w.entries[path] = e
	return e
}

// entryNode returns the patch node an entry of the kustomization at at
// writes at path, on n's line there, 0 when it has none. The kustomization
// is a source of the object's nodes under the name it was declared by.
func (w *patchWriter) entryNode(at chainLevel, path []model.KustomizePatchStep, group int, n *yaml.Node) model.KustomizePatchNode {
	name := w.named(at.path)
	line := 0
	if lines := len(w.kustomizationSource(at.path).Lines); n != nil && n.Line >= 1 && n.Line <= lines {
		line = n.Line
	}
	return model.KustomizePatchNode{Path: path, Kind: model.PatchSet, Group: group, File: name, Line: line, Overlay: at.overlay}
}

// replicas records the entry that wrote spec.replicas: the last one naming the
// object (see level), which sets it whatever it held. An object of another
// kind is not written.
func (w *patchWriter) replicas() bool {
	if w.replica == nil {
		return true
	}
	at := w.levels[w.replica.level]
	replicas, entries := at.k.Replicas, w.entriesOf(at.path)
	if !entries.served {
		return false
	}
	item := entries.nodes.at("replicas", w.replica.index, "")
	if item == nil || entries.nodes.length("replicas") != len(replicas) {
		return false
	}
	spec, _ := w.rendered["spec"].(map[string]any)
	if fmt.Sprint(spec["replicas"]) != fmt.Sprint(replicas[w.replica.index].Count) || len(w.out.Nodes) >= maxPatchNodes {
		return false
	}
	w.group++
	w.out.Nodes = append(w.out.Nodes,
		w.entryNode(at, []model.KustomizePatchStep{{Key: "spec"}, {Key: "replicas"}}, w.group, foldedValue(item, "count")))
	return true
}

// imageEntry is entry index of the images of levels[level].
type imageEntry struct {
	level, index int
}

// chainImages returns the images entries of the chain in the order Kustomize
// applies them, deepest kustomization first, each with where it is written.
// ok is false when a kustomization's entries as written do not line up with
// its images: a legacy imageTags list is appended to images when the
// kustomization is read, and has no entry there.
func (w *patchWriter) chainImages() (images []types.Image, from []imageEntry, ok bool) {
	for level, at := range w.levels {
		if len(at.k.Images) == 0 {
			continue
		}
		if entries := w.entriesOf(at.path); !entries.served || entries.nodes.length("images") != len(at.k.Images) {
			return nil, nil, false
		}
		for i := range at.k.Images {
			images = append(images, at.k.Images[i])
			from = append(from, imageEntry{level: level, index: i})
		}
	}
	return images, from, true
}

// images records the entry that wrote each image of the object. Each image is
// replayed alone from its value in the object's source document, through
// Kustomize's own filters, entry by entry: the last entry to change it wrote
// it. Every image must come out as Kustomize rendered it, and none may be
// written by a patch: an entry that matches the value a patch left, even
// without changing it, is the last to write it, and the replay from the source
// cannot tell. A patch of any kustomization runs between the images of the
// ones below and its own, so the replay through all of them holds only then.
// Otherwise nothing is recorded and the images stay among the writers.
func (w *patchWriter) images(patched *model.KustomizePatches) bool {
	if !slices.ContainsFunc(w.levels, func(at chainLevel) bool { return len(at.k.Images) > 0 }) {
		return true
	}
	// The images transformer leaves a custom resource definition alone, and
	// what an entry writes stays an image of the object.
	if kind, _ := w.rendered[kindField].(string); kind == crdKind {
		return true
	}
	leaves := imageLeaves(w.rendered, nil)
	if len(leaves) == 0 {
		return true
	}
	images, from, ok := w.chainImages()
	if !ok {
		return false
	}
	doc, ok := w.object.node()
	if !ok || hasAnchors(doc) {
		return false
	}
	var nodes []model.KustomizePatchNode
	lists := map[listKey]*listNames{}
	for _, leaf := range leaves {
		steps, value, ok := w.sourceImage(doc, leaf, patched, lists)
		if !ok {
			return false
		}
		if verdict, _ := patched.Locate(steps); verdict != model.PatchUntouched {
			return false
		}
		got, entry, before, ok := replayImage(w.rendered, leaf, value, images)
		if want, _ := renderedAt(w.rendered, leaf).(string); !ok || got != want {
			return false
		}
		if entry < 0 {
			continue
		}
		at := w.levels[from[entry].level]
		item := w.entriesOf(at.path).nodes.at("images", from[entry].index, "")
		nodes = append(nodes, w.entryNode(at, steps, w.group+1+len(nodes), imageEntryLine(item, &images[entry], before, got)))
	}
	// Past the bound on an object's nodes, the images are not followed; the
	// patches keep theirs.
	if len(w.out.Nodes)+len(nodes) > maxPatchNodes {
		return false
	}
	w.group += len(nodes)
	w.out.Nodes = append(w.out.Nodes, nodes...)
	return true
}

// sourceImage returns the value the object's source document holds at leaf, a
// path of positions in the rendered object, and the path a finding there is
// located by. An element with a name of its own is found by it, wherever a
// patch moved it; one without is found by position, unless a patch may have
// moved the elements of its list.
func (w *patchWriter) sourceImage(doc *yaml.Node, leaf []model.KustomizePatchStep, patched *model.KustomizePatches,
	lists map[listKey]*listNames) (steps []model.KustomizePatchStep, value string, ok bool) {
	at, node := any(w.rendered), doc
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	for _, step := range leaf {
		if step.Kind == model.PatchKey {
			m, _ := at.(map[string]any)
			at, node = m[step.Key], mappingValue(node, step.Key)
			steps = appendStep(steps, step)
		} else if at, node, steps, ok = sourceElement(at, node, step, steps, patched, lists); !ok {
			return nil, "", false
		}
		if node == nil {
			return nil, "", false
		}
	}
	if node.Kind != yaml.ScalarNode || node.Tag != strTag {
		return nil, "", false
	}
	return steps, node.Value, true
}

// sourceElement follows step, a position in the rendered list at, into the
// source list node: by the element's name when it has one of its own, else by
// its position.
func sourceElement(at any, node *yaml.Node, step model.KustomizePatchStep, steps []model.KustomizePatchStep,
	patched *model.KustomizePatches, lists map[listKey]*listNames) (any, *yaml.Node, []model.KustomizePatchStep, bool) {
	list, _ := at.([]any)
	if node == nil || node.Kind != yaml.SequenceNode || step.Index >= len(list) {
		return nil, nil, nil, false
	}
	// Two rendered lists may come from one source list, one element found
	// by its name and another by its position: each pair has its index.
	key := listKey{source: node, rendered: &list[0]}
	names := lists[key]
	if names == nil {
		names = &listNames{rendered: uniqueNames(list), source: itemsByName(node)}
		lists[key] = names
	}
	index := step.Index
	if name := names.rendered[step.Index]; name != "" {
		index = -1
		if i, ok := names.source[name]; ok {
			index = i
		}
		steps = appendStep(steps, model.KustomizePatchStep{Kind: model.PatchElement, Index: step.Index, Key: name})
	} else {
		if patched.Reorders(steps) {
			return nil, nil, nil, false
		}
		steps = appendStep(steps, step)
	}
	if index < 0 || index >= len(node.Content) {
		return nil, nil, nil, false
	}
	return list[step.Index], node.Content[index], steps, true
}

// listKey is a rendered list of the object, by its first element, and the
// source list it is followed into.
type listKey struct {
	source   *yaml.Node
	rendered *any
}

// listNames are the names of the elements of a list of the object, rendered
// and in its source, indexed once for all the images in it.
type listNames struct {
	// rendered is the name of each rendered element when no other has it.
	rendered []string
	// source is the position of each name only one source element has.
	source map[string]int
}

// itemsByName returns the position of each name only one element of seq has.
func itemsByName(seq *yaml.Node) map[string]int {
	positions, counts := map[string]int{}, map[string]int{}
	for i, item := range seq.Content {
		if n := mappingValue(item, "name"); n != nil && n.Kind == yaml.ScalarNode {
			positions[n.Value] = i
			counts[n.Value]++
		}
	}
	for name, count := range counts {
		if count > 1 {
			delete(positions, name)
		}
	}
	return positions
}

// replayImage applies the entries in order to value, the image at leaf of the
// object, and returns what they leave, the last entry that changed it, -1 for
// none, and what that entry changed. ok is false when an entry cannot be
// applied.
func replayImage(obj map[string]any, leaf []model.KustomizePatchStep, value string,
	images []types.Image) (final string, last int, before string, ok bool) {
	last, final = -1, value
	for i := range images {
		// Kustomize matches an image by a pattern that starts with the
		// entry's name: a name without pattern characters matches only an
		// image that starts with it.
		if name := images[i].Name; regexp.QuoteMeta(name) == name && !strings.HasPrefix(final, name) {
			continue
		}
		next, applied := applyImage(obj, leaf, final, &images[i])
		if !applied {
			return "", -1, "", false
		}
		if next != final {
			last, before = i, final
		}
		final = next
	}
	return final, last, before, true
}

// applyImage returns value, the image at leaf of obj, as the images transformer
// leaves it with entry: Kustomize's filters run on a document holding only that
// image, at its path in an object of obj's kind, which is all they read of it.
// ok is false when an entry fails. Entry names are patterns: validateImages
// refused the others.
func applyImage(obj map[string]any, leaf []model.KustomizePatchStep, value string, entry *types.Image) (string, bool) {
	doc, at := imageDocument(obj, leaf, value)
	rn, err := kyaml.FromMap(doc)
	if err != nil {
		return "", false
	}
	nodes := []*kyaml.RNode{rn}
	if _, err := (imagetag.LegacyFilter{ImageTag: *entry}).Filter(nodes); err != nil {
		return "", false
	}
	if _, err := (imagetag.Filter{ImageTag: *entry, FsSlice: imageFieldSpecs}).Filter(nodes); err != nil {
		return "", false
	}
	m, err := rn.Map()
	if err != nil {
		return "", false
	}
	out, ok := renderedAt(m, at).(string)
	return out, ok
}

// imageDocument returns a document of obj's apiVersion, kind and name holding
// only value at leaf, each list on the way holding one element, and the path
// of value in it.
func imageDocument(obj map[string]any, leaf []model.KustomizePatchStep, value string) (map[string]any, []model.KustomizePatchStep) {
	at := make([]model.KustomizePatchStep, len(leaf))
	var v any = value
	for i := len(leaf) - 1; i >= 0; i-- {
		if leaf[i].Kind == model.PatchKey {
			at[i] = leaf[i]
			v = map[string]any{leaf[i].Key: v}
		} else {
			at[i] = model.KustomizePatchStep{Kind: model.PatchIndex}
			v = []any{v}
		}
	}
	doc, _ := v.(map[string]any)
	meta, _ := doc[metadataField].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		doc[metadataField] = meta
	}
	rendered, _ := obj[metadataField].(map[string]any)
	meta["name"] = rendered["name"]
	doc[apiVersionField], doc[kindField] = obj[apiVersionField], obj[kindField]
	return doc, at
}

// hasAnchors reports whether node holds an anchor, an alias or a merge key.
func hasAnchors(node *yaml.Node) bool {
	if node.Anchor != "" || node.Kind == yaml.AliasNode || node.Tag == mergeTag {
		return true
	}
	return slices.ContainsFunc(node.Content, hasAnchors)
}

// uniqueNames returns, for each element of list, its name when no other
// element has it, else "".
func uniqueNames(list []any) []string {
	counts := map[string]int{}
	names := make([]string, len(list))
	for i, item := range list {
		element, _ := item.(map[string]any)
		names[i], _ = element["name"].(string)
		counts[names[i]]++
	}
	for i, name := range names {
		if counts[name] != 1 {
			names[i] = ""
		}
	}
	return names
}

// imageLeaves returns the paths of obj that hold an image reference the images
// transformer may write, in the order of their steps: an image at any depth,
// as the transformer finds a container's, and the reference of an image volume.
func imageLeaves(obj any, path []model.KustomizePatchStep) [][]model.KustomizePatchStep {
	leaves := collectImageLeaves(obj, path, nil)
	slices.SortFunc(leaves, compareSteps)
	return leaves
}

func collectImageLeaves(obj any, path []model.KustomizePatchStep, leaves [][]model.KustomizePatchStep) [][]model.KustomizePatchStep {
	switch v := obj.(type) {
	case map[string]any:
		for key, value := range v {
			step := appendStep(path, model.KustomizePatchStep{Key: key})
			if _, isString := value.(string); isString && (key == "image" || key == "reference" && model.IsKustomizeImageField(sourcePathOf(step))) {
				leaves = append(leaves, step)
				continue
			}
			leaves = collectImageLeaves(value, step, leaves)
		}
	case []any:
		for i, value := range v {
			leaves = collectImageLeaves(value, appendStep(path, model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}), leaves)
		}
	}
	return leaves
}

// compareSteps orders two paths step by step, keys before positions.
func compareSteps(a, b []model.KustomizePatchStep) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		switch {
		case a[i].Kind != b[i].Kind:
			return int(a[i].Kind) - int(b[i].Kind)
		case a[i].Key != b[i].Key:
			return strings.Compare(a[i].Key, b[i].Key)
		case a[i].Index != b[i].Index:
			return a[i].Index - b[i].Index
		}
	}
	return len(a) - len(b)
}

// sourcePathOf reads a path of keys and positions as a source path.
func sourcePathOf(steps []model.KustomizePatchStep) model.SourcePath {
	path := make(model.SourcePath, len(steps))
	for i, step := range steps {
		if step.Kind == model.PatchKey {
			path[i] = model.PathSegment{Key: step.Key}
		} else {
			path[i] = model.PathSegment{Index: step.Index, IsIndex: true}
		}
	}
	return path
}

// imageEntryLine returns the node of an images entry that sets what an image
// changed in: its tag or digest when only that changed, its new name when only
// the name did, else the entry itself.
func imageEntryLine(entry *yaml.Node, image *types.Image, before, after string) *yaml.Node {
	if entry == nil {
		return nil
	}
	beforeName, beforeTag, beforeDigest := splitImage(before)
	afterName, afterTag, afterDigest := splitImage(after)
	tagChanged, digestChanged := beforeTag != afterTag, beforeDigest != afterDigest
	switch {
	case beforeName == afterName && (tagChanged || digestChanged):
		switch {
		case digestChanged && image.Digest != "":
			return foldedValue(entry, "digest")
		case tagChanged && image.NewTag != "":
			return foldedValue(entry, "newTag")
		case tagChanged && image.TagSuffix != "":
			return foldedValue(entry, "tagSuffix")
		}
	case beforeName != afterName && !tagChanged && !digestChanged:
		return foldedValue(entry, "newName")
	}
	return entry
}

// splitImage splits an image reference into its name, its tag and its digest.
func splitImage(image string) (name, tag, digest string) {
	if i := strings.Index(image, "@"); i >= 0 {
		image, digest = image[:i], image[i:]
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[:i], image[i:], digest
	}
	return image, "", digest
}

// transformersWriters returns what the transformers entries of k, loaded from
// dirs, may write in an object, under the flag of the kustomization field
// each configuration stands for: labels and annotations as Metadata, an image
// tag as Images, a replica count as Replicas. ok is false when one may write
// anything else, a name, a namespace or a kind included: a prefix, suffix or
// namespace configuration, a field spec its flag does not cover, or a file
// the render did not read. The planner refuses labels and annotations that
// steer identity (validTransformerConfig). The writes are not followed to an
// entry (see transformers).
func (r *Renderer) transformersWriters(dirs []string, k *types.Kustomization) (model.KustomizeWriters, bool) {
	var w model.KustomizeWriters
	for _, entry := range k.Transformers {
		for _, dir := range dirs {
			path := filepath.Join(dir, filepath.FromSlash(entry))
			if canonical, ok := r.Canonical(path); ok {
				path = canonical
			}
			content, ok := r.Source(path)
			if !ok {
				return w, false
			}
			configs, err := resourceFactory.SliceFromBytes(content)
			if err != nil {
				return w, false
			}
			for _, c := range configs {
				cw, ok := configWriters(c)
				if !ok {
					return w, false
				}
				w.Images, w.Replicas, w.Metadata = w.Images || cw.Images, w.Replicas || cw.Replicas, w.Metadata || cw.Metadata
			}
		}
	}
	return w, true
}

// configWriters returns what a builtin transformer configuration writes,
// decoded by the transformer's own Config, which reads nothing else.
func configWriters(c *resource.Resource) (model.KustomizeWriters, bool) {
	content, err := c.AsYAML()
	if err != nil {
		return model.KustomizeWriters{}, false
	}
	var flag model.KustomizeWriters
	var specs types.FsSlice
	var writes bool
	switch c.GetKind() {
	case labelTransformerKind:
		p := &builtins.LabelTransformerPlugin{}
		err = p.Config(nil, content)
		flag.Metadata, specs, writes = true, p.FieldSpecs, len(p.Labels) > 0
	case annotationsTransformerKind:
		p := &builtins.AnnotationsTransformerPlugin{}
		err = p.Config(nil, content)
		flag.Metadata, specs, writes = true, p.FieldSpecs, len(p.Annotations) > 0
	case imageTagTransformerKind:
		p := &builtins.ImageTagTransformerPlugin{}
		err = p.Config(nil, content)
		// Every container image is written, whatever the field specs.
		flag.Images, specs, writes = true, p.FieldSpecs, true
	case replicaCountTransformerKind:
		p := &builtins.ReplicaCountTransformerPlugin{}
		err = p.Config(nil, content)
		flag.Replicas, specs, writes = true, p.FieldSpecs, len(p.FieldSpecs) > 0
	default:
		return model.KustomizeWriters{}, false
	}
	if err != nil {
		return model.KustomizeWriters{}, false
	}
	if !writes {
		return model.KustomizeWriters{}, true
	}
	written := flag
	for _, spec := range specs {
		w, ok := specWriters(flag, fieldSegments(spec.Path))
		if !ok {
			return model.KustomizeWriters{}, false
		}
		written = orWriters(written, w)
	}
	return written, true
}

// specWriters returns what the transformer of flag writes at a field spec
// path, split as Kustomize's field spec filter splits it (fieldSegments): flag
// when it covers the path, and so everything below it, with Metadata when the
// path runs through labels, annotations or selectors, which patches select
// objects by.
func specWriters(flag model.KustomizeWriters, segments []string) (model.KustomizeWriters, bool) {
	path := make(model.SourcePath, 0, len(segments))
	for _, key := range segments {
		path = append(path, model.PathSegment{Key: key})
	}
	if len(path) == 0 || !flag.MayWrite(path) {
		return model.KustomizeWriters{}, false
	}
	flag.Metadata = flag.Metadata || model.KustomizeWriters{Metadata: true}.MayWrite(path)
	return flag, true
}
