package kustomize

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/fieldmeta"
	"sigs.k8s.io/kustomize/kyaml/openapi"
	kyamlutils "sigs.k8s.io/kustomize/kyaml/utils"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

// maxPatchNodes bounds the nodes recorded for one object: past it, its patches
// are not followed and may write anything.
const maxPatchNodes = 10000

// renderPatches is what the objects of a render share while their patches are
// recorded.
type renderPatches struct {
	sources map[string]*model.KustomizePatchSource
	// lines are the lines of the files holding patches, by canonical file,
	// shared by the declarations of a file.
	lines map[string][]string
	// entries are the kustomizations' entries as written, by path, decoded
	// once for all the objects.
	entries map[string]*kustEntries
	// declared names a kustomization reached under another name than its
	// own; see loadGraph.
	declared map[string]string
}

func newRenderPatches() *renderPatches {
	return &renderPatches{sources: map[string]*model.KustomizePatchSource{}, lines: map[string][]string{},
		entries: map[string]*kustEntries{}}
}

// patchWriter collects what the patches of a chain write in one rendered object.
type patchWriter struct {
	r *Renderer
	*renderPatches
	// target is the object alone, under the identities it has where the
	// patches being recorded apply (see sourceTarget).
	target resmap.ResMap
	out    *model.KustomizePatches
	group  int
	// selectsByLabels and selectsByAnnotations are set once a patch target
	// selects by labels or by annotations, which only the object's final ones
	// are known of.
	selectsByLabels, selectsByAnnotations bool
	// rendered is the object as rendered, and schema its OpenAPI schema,
	// nil for a kind Kustomize has none of.
	rendered map[string]any
	schema   *openapi.ResourceSchema
	// metadataWritten is set once a patch, applied to the object or not, may
	// write labels or annotations: one that applies may change what the
	// object answers a selector, one that does not may have, while
	// Kustomize applied it, matched labels the object no longer has.
	metadataWritten bool
	// keyed are the lists whose elements strategic merge patches were matched
	// to by merge-key values in the rendered object, by patch group.
	keyed map[int][]keyedList
	// object is the object's source document. When it may give a field its
	// schema in a comment, no strategic merge applying to it is followed.
	object sourceRef
	// levels are the kustomizations of the chain whose patches are recorded,
	// deepest first, and replica the last replicas entry naming the object;
	// see level.
	levels  []chainLevel
	replica *replicaEntry
}

// keyedList is a list of path a strategic merge patch of group merged
// elements into by keys.
type keyedList struct {
	path    []model.KustomizePatchStep
	keys    []string
	group   int
	file    string
	overlay bool
}

// patchWrites returns the nodes the patches of levels write in rs, which
// Kustomize applies in each kustomization of levels (see writerLevels), and those its images,
// replicas, labels and annotations write after its patches, with which of
// them are followed. ok is false when the patches cannot be told: a patch that does not
// decode, is not served, or whose target cannot be decided.
// Identities may change only by the namespace, name prefix and suffix of the
// chain: the kustomizations are visited deepest first, as Kustomize builds
// them, renaming the object as each does, so that each patch target selects
// it under the identities it had there, and the replay must end on the
// rendered identity. writers tells whether its labels and annotations may
// differ from the rendered ones when a patch applied, and object is the
// object's source document, attr its attribution.
func (r *Renderer) patchWrites(rs *resource.Resource, attr *model.KustomizeAttribution, levels []writerLevel,
	loadedDirs map[string][]string, shared *renderPatches, writers model.KustomizeWriters,
	object sourceRef) (*model.KustomizePatches, chainFollowed, bool) {
	chain := make([]string, len(levels))
	for i := range levels {
		chain[i] = levels[i].path
	}
	target, renamed, ok := r.sourceTarget(rs, chain, attr, object)
	if !ok {
		return nil, chainFollowed{}, false
	}
	obj, err := rs.Map()
	if err != nil {
		return nil, chainFollowed{}, false
	}
	w := &patchWriter{r: r, renderPatches: shared, target: target, out: &model.KustomizePatches{Sources: shared.sources},
		rendered: obj, object: object, schema: openapi.SchemaForResourceType(kyaml.TypeMeta{APIVersion: rs.GetApiVersion(), Kind: rs.GetKind()})}
	for i := len(chain) - 1; i >= 0; i-- {
		k, ok := r.Kustomization(chain[i])
		overlay := levels[i].overlay
		// A proven chain holds no kustomization linked from another directory.
		if !ok || !w.kustomization(kustomizationDirs(chain[i], loadedDirs)[0], chain[i], k, overlay, renamed, attr.Kind) {
			return nil, chainFollowed{}, false
		}
		w.level(chain[i], k, overlay)
	}
	if renamed.GetName() != attr.RenderedName || renamed.GetNamespace() != attr.RenderedNamespace || !w.selectorsStable(writers) {
		return nil, chainFollowed{}, false
	}
	if len(w.out.Nodes) > maxPatchNodes {
		return nil, chainFollowed{}, false
	}
	w.rekeyed()
	w.pinElements(obj)
	return w.out, w.transformers(), true
}

// rekeyed makes unknown the lists strategic merge patches merged elements
// into by keys whose values another patch may have changed since: its matches
// in the rendered object may name other elements than it merged into. A
// strategic merge of the same list by the same keys keeps them.
func (w *patchWriter) rekeyed() {
	for _, lists := range w.keyed {
		for i := range lists {
			list := &lists[i]
			for j := range w.out.Nodes {
				n := &w.out.Nodes[j]
				if n.Group != list.group && changesKey(n, list) && !w.keepsKeys(n.Group, list) {
					w.out.Nodes = append(w.out.Nodes, model.KustomizePatchNode{
						Path: list.path, Kind: model.PatchOpaque, Group: list.group, File: list.file, Overlay: list.overlay,
					})
					break
				}
			}
		}
	}
}

// keepsKeys reports whether group is a strategic merge of list by its keys,
// which matches elements by their values and so leaves them.
func (w *patchWriter) keepsKeys(group int, list *keyedList) bool {
	return slices.ContainsFunc(w.keyed[group], func(other keyedList) bool {
		return len(other.path) == len(list.path) && model.Overlaps(other.path, list.path) && slices.Equal(other.keys, list.keys)
	})
}

// changesKey reports whether node n may write a merge key of an element of
// list: the key itself or the whole element, or, above them, the list or what
// holds it, by any but a merge into it.
func changesKey(n *model.KustomizePatchNode, list *keyedList) bool {
	at := len(list.path)
	if len(n.Path) <= at {
		return n.Kind != model.PatchMerge && model.Overlaps(n.Path, list.path)
	}
	if !model.Overlaps(n.Path[:at], list.path) {
		return false
	}
	return len(n.Path) == at+1 || n.Path[at+1].Kind == model.PatchKey && slices.Contains(list.keys, n.Path[at+1].Key)
}

// pinElements tells, from the rendered object obj, what the number tokens of
// JSON patches pick: a key, in a mapping; in a list, the name of the element
// at that position, when no other patch may have moved the list's elements
// since and it alone has its name.
func (w *patchWriter) pinElements(obj map[string]any) {
	pin := func(path []model.KustomizePatchStep, group int) []model.KustomizePatchStep {
		pinned := path
		set := func(i int, step model.KustomizePatchStep) {
			if &pinned[0] == &path[0] {
				pinned = append([]model.KustomizePatchStep(nil), path...)
			}
			pinned[i] = step
		}
		for i, step := range path {
			if step.Kind != model.PatchNumber {
				continue
			}
			switch parent := renderedAt(obj, path[:i]).(type) {
			case map[string]any:
				set(i, model.KustomizePatchStep{Key: step.Key})
			case []any:
				if w.movedAtOrAbove(path[:i], group) {
					// The tokens below may go through another element than the
					// rendered object holds there.
					return pinned
				}
				if step.Index >= len(parent) || w.movedByOther(path[:i], group) {
					continue
				}
				if name := uniqueName(parent, step.Index); name != "" {
					set(i, model.KustomizePatchStep{Kind: model.PatchElement, Index: step.Index, Key: name})
				}
			}
		}
		return pinned
	}
	nodes := make([][]model.KustomizePatchStep, len(w.out.Nodes))
	for i := range w.out.Nodes {
		nodes[i] = pin(w.out.Nodes[i].Path, w.out.Nodes[i].Group)
	}
	lists := make([][]model.KustomizePatchStep, len(w.out.Reordered))
	for i := range w.out.Reordered {
		lists[i] = pin(w.out.Reordered[i].Path, w.out.Reordered[i].Group)
	}
	for i := range nodes {
		w.out.Nodes[i].Path = nodes[i]
	}
	for i := range lists {
		w.out.Reordered[i].Path = lists[i]
	}
}

// movedByOther reports whether a patch other than group may have moved the
// elements of the list at path.
func (w *patchWriter) movedByOther(path []model.KustomizePatchStep, group int) bool {
	for _, list := range w.out.Reordered {
		if list.Group != group && model.Overlaps(path, list.Path) {
			return true
		}
	}
	return false
}

// movedAtOrAbove reports whether a patch other than group may have moved the
// elements of the list at path or of a list holding it: then a position in
// it may now pick another element. A list inside its elements may not.
func (w *patchWriter) movedAtOrAbove(path []model.KustomizePatchStep, group int) bool {
	for _, list := range w.out.Reordered {
		if list.Group != group && len(list.Path) <= len(path) && model.Overlaps(path, list.Path) {
			return true
		}
	}
	return false
}

// renderedAt returns the value of obj at path, nil when there is none or the
// path does not pick one value.
func renderedAt(obj any, path []model.KustomizePatchStep) any {
	at := obj
	for _, step := range path {
		switch v := at.(type) {
		case map[string]any:
			if step.Kind != model.PatchKey && step.Kind != model.PatchNumber {
				return nil
			}
			at = v[step.Key]
		case []any:
			index := -1
			switch step.Kind {
			case model.PatchIndex, model.PatchNumber, model.PatchElement:
				index = step.Index
			case model.PatchName:
				index = namedElement(v, step.Key)
			}
			if index < 0 || index >= len(v) {
				return nil
			}
			at = v[index]
		default:
			return nil
		}
	}
	return at
}

// namedElement returns the position of the only element of list named name,
// or -1.
func namedElement(list []any, name string) int {
	found := -1
	for i, item := range list {
		element, _ := item.(map[string]any)
		if n, ok := element["name"].(string); ok && n == name {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	return found
}

// uniqueName returns the name of element index of list when no other element
// has it, else "".
func uniqueName(list []any, index int) string {
	element, _ := list[index].(map[string]any)
	name, ok := element["name"].(string)
	if !ok || namedElement(list, name) != index {
		return ""
	}
	return name
}

// kustomization records the patches and replacements of k, loaded from dir
// as path, and applies its renames to obj, the object of kind in the target,
// between its patches and its legacy JSON 6902 patches, as Kustomize does.
func (w *patchWriter) kustomization(dir, path string, k *types.Kustomization, overlay bool, obj *resource.Resource, kind string) bool {
	if !w.replacements(dir, path, k, overlay, obj) {
		return false
	}
	if len(k.Patches)+len(k.PatchesStrategicMerge)+len(k.PatchesJson6902) == 0 { //nolint:staticcheck // legacy patch fields
		return renameAs(obj, k, kind)
	}
	inline := w.entriesOf(path).nodes
	for i := range k.Patches {
		p := &k.Patches[i]
		if !w.patch(dir, p.Path, p.Patch, inline.at("patches", i, "patch"), p.Target, path, overlay) {
			return false
		}
	}
	for i, entry := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy patchesStrategicMerge
		file, text := string(entry), ""
		if IsInlinePatch(file) {
			file, text = "", file
		}
		if !w.strategicMerge(dir, file, text, inline.at("patchesStrategicMerge", i, ""), nil, path, overlay) {
			return false
		}
	}
	if !renameAs(obj, k, kind) {
		return false
	}
	for i := range k.PatchesJson6902 { //nolint:staticcheck // legacy patchesJson6902
		p := &k.PatchesJson6902[i] //nolint:staticcheck // legacy patchesJson6902
		if !w.json6902(dir, p.Path, p.Patch, inline.at("patchesJson6902", i, "patch"), p.Target, path, overlay) {
			return false
		}
	}
	return true
}

// replacements records what the replacements of k may write in obj: every
// field path of a target that may select it, at no line, since the value
// comes from another field. Kustomize applies them last, after k's other
// transformers, to the objects whose group, version and kind the target
// selects; its name, namespace, labels and annotations are not read here, so
// a target that does not select the object by them still counts. In a
// chain whose patches are followed, no replacement writes an identity (see
// replacementsKeepIdentity).
func (w *patchWriter) replacements(dir, path string, k *types.Kustomization, overlay bool, obj *resource.Resource) bool {
	for i := range k.Replacements {
		replacements, ok := w.r.replacements(dir, &k.Replacements[i])
		if !ok {
			return false
		}
		for j := range replacements {
			for _, target := range replacements[j].Targets {
				if target == nil {
					return false
				}
				if target.Select != nil {
					if sr, err := types.NewSelectorRegex(target.Select); err == nil && !sr.MatchGvk(obj.GetGvk()) {
						continue
					}
				}
				fieldPaths := target.FieldPaths
				if len(fieldPaths) == 0 {
					fieldPaths = []string{types.DefaultReplacementFieldPath}
				}
				w.group++
				for _, fieldPath := range fieldPaths {
					steps := replacementSteps(fieldPath)
					if renames(steps) {
						// The element may now answer to another name than its source's.
						steps = steps[:len(steps)-1]
					}
					w.out.Nodes = append(w.out.Nodes, model.KustomizePatchNode{
						Path: steps, Kind: model.PatchOpaque, Group: w.group, File: w.named(path), Overlay: overlay,
					})
					// A patch above may have selected the object by labels it wrote.
					w.metadataWritten = w.metadataWritten || model.Overlaps(steps, labelSteps) || model.Overlaps(steps, annotationSteps)
				}
			}
		}
	}
	return true
}

var (
	labelSteps      = []model.KustomizePatchStep{{Key: metadataField}, {Key: "labels"}}
	annotationSteps = []model.KustomizePatchStep{{Key: metadataField}, {Key: "annotations"}}
)

// replacementSteps reads a replacement field path as Kustomize splits it: a
// key, or a list element picked by a [field=value] selector, a position or
// the * wildcard, which may pick any element or, for *, any key.
func replacementSteps(fieldPath string) []model.KustomizePatchStep {
	parts := kyamlutils.SmarterPathSplitter(fieldPath, ".")
	steps := make([]model.KustomizePatchStep, len(parts))
	for i, part := range parts {
		steps[i] = model.KustomizePatchStep{Kind: model.PatchKey, Key: part}
		if kyaml.IsListIndex(part) || kyaml.IsIdxNumber(part) || kyaml.IsWildcard(part) {
			steps[i] = model.KustomizePatchStep{Kind: model.PatchAnyElement}
		}
	}
	return steps
}

// patch records a patches entry, read as PatchTransformer reads it: a
// strategic merge patch when it decodes as resources, a JSON 6902 patch
// otherwise.
func (w *patchWriter) patch(dir, file, text string, at *yaml.Node, target *types.Selector, kust string, overlay bool) bool {
	body, ok := w.r.patchText(dir, file, strings.TrimSpace(text))
	if !ok {
		return false
	}
	if _, err := resourceFactory.SliceFromBytes([]byte(body)); err == nil {
		return w.strategicMerge(dir, file, strings.TrimSpace(text), at, target, kust, overlay)
	}
	return w.json6902(dir, file, text, at, target, kust, overlay)
}

// patchSource returns the text of a patch, the file holding it and how a line
// of the text maps to a line of that file. An inline patch is text, as the
// kustomization field at holds it or trimmed.
func (w *patchWriter) patchSource(dir, file, text string, at *yaml.Node, kust string) (body, holder string, line func(int) int, ok bool) {
	if file != "" {
		body, ok = w.r.servedFile(dir, file)
		if !ok {
			return "", "", nil, false
		}
		// A link to a file is another declaration of it, with its own scope.
		holder = filepath.Join(w.r.canonical(dir), filepath.FromSlash(file))
		src := w.source(holder, body)
		count := len(*utils.SplitLines(body))
		return body, holder, func(n int) int { return fileLine(src.Lines, n, n, count) }, true
	}
	if _, served := w.r.Source(kust); text == "" || !served {
		return "", "", nil, false
	}
	src := w.kustomizationSource(kust)
	// The kustomization is another declaration of its file when reached
	// through a link, with its own scope.
	kust = w.named(kust)
	// A literal block scalar holds the patch verbatim from the line after its
	// indicator, text from where trimming left it; any other style folds or
	// escapes it.
	start := -1
	if at != nil && at.Kind == yaml.ScalarNode && at.Style == yaml.LiteralStyle {
		if i := strings.Index(at.Value, text); i >= 0 {
			start = at.Line + strings.Count(at.Value[:i], "\n")
			src.Embedded = appendEmbedded(src.Embedded, model.KustomizePatchText{Offset: start, Text: text})
		}
	}
	count := len(*utils.SplitLines(text))
	return text, kust, func(n int) int {
		if start < 0 {
			return 0
		}
		return fileLine(src.Lines, start+n, n, count)
	}, true
}

// appendEmbedded adds text to the patches embedded in a file, once.
func appendEmbedded(embedded []model.KustomizePatchText, text model.KustomizePatchText) []model.KustomizePatchText {
	if slices.Contains(embedded, text) {
		return embedded
	}
	return append(embedded, text)
}

// source returns the shared source of file.
// named returns the kustomization at path under the name it was declared by.
func (w *patchWriter) named(path string) string {
	if name, ok := w.declared[path]; ok {
		return name
	}
	return path
}

// kustomizationSource returns the source of the kustomization at path, under
// the name it was declared by. Its bytes are copied only the first time a
// render needs them.
func (w *patchWriter) kustomizationSource(path string) *model.KustomizePatchSource {
	name := w.named(path)
	if src, ok := w.sources[name]; ok {
		return src
	}
	content, _ := w.r.Source(path)
	return w.source(name, string(content))
}

func (w *patchWriter) source(file, content string) *model.KustomizePatchSource {
	if src, ok := w.sources[file]; ok {
		return src
	}
	canonical := w.r.canonical(file)
	lines, shared := w.lines[canonical]
	if !shared {
		lines = *utils.SplitLines(content)
		w.lines[canonical] = lines
	}
	src := &model.KustomizePatchSource{Lines: lines}
	w.sources[file] = src
	return src
}

// fileLine returns line at of file lines, which holds line n of a text of
// count lines: 0 when either has no such line.
func fileLine(lines []string, at, n, count int) int {
	if n < 1 || n > count || at < 1 || at > len(lines) {
		return 0
	}
	return at
}

// strategicMerge records strategic merge patches: each document applies to
// the only object of its own identity, or, alone in its entry, to the objects
// the entry's target selects.
func (w *patchWriter) strategicMerge(dir, file, text string, at *yaml.Node, target *types.Selector, kust string, overlay bool) bool {
	body, holder, line, ok := w.patchSource(dir, file, text, at, kust)
	if !ok {
		return false
	}
	patches, err := resourceFactory.SliceFromBytes([]byte(body))
	docs, decoded := patchDocuments(body)
	if err != nil || !decoded || len(docs) != len(patches) || target != nil && len(patches) != 1 {
		return false
	}
	for i, patch := range patches {
		applies, known, maybe := w.applies(patch, target)
		switch {
		case !known:
			return false
		case applies && target != nil && !sameAPIVersion(patch, w.target):
			// A targeted patch writes the apiVersion it holds.
			return false
		case applies && w.object.schemaCommented():
			return false
		}
		n := w.nodeWriter(holder, line, overlay, applies)
		n.strategicDocument(docs[i])
		w.recorded(n, applies, maybe)
	}
	return true
}

// nodeWriter returns the writer of a new patch's nodes: into the object's
// when the patch applies to it, else apart.
func (w *patchWriter) nodeWriter(file string, line func(int) int, overlay, applies bool) *nodeWriter {
	w.group++
	out := w.out
	if !applies {
		out = &model.KustomizePatches{}
	}
	return &nodeWriter{w: w, out: out, first: len(out.Nodes), file: file, line: line, overlay: overlay}
}

// recorded notes whether the patch n wrote, which may have applied to the
// object, may write labels or annotations.
func (w *patchWriter) recorded(n *nodeWriter, applies, maybe bool) {
	if !maybe {
		return
	}
	probe := &model.KustomizePatches{Nodes: n.out.Nodes}
	if applies {
		probe.Nodes = n.out.Nodes[n.first:]
	}
	for _, q := range [][]model.KustomizePatchStep{
		{{Key: metadataField}, {Key: "labels"}}, {{Key: metadataField}, {Key: "annotations"}},
	} {
		if v, _ := probe.Locate(q); v != model.PatchUntouched {
			w.metadataWritten = true
		}
	}
}

// applies reports whether a strategic merge patch applies to the object: as
// PatchTransformer selects, through target, or else as the only object of the
// patch's own identity; see selects for maybe.
func (w *patchWriter) applies(patch *resource.Resource, target *types.Selector) (applies, known, maybe bool) {
	if target != nil {
		return w.selects(target)
	}
	_, err := w.target.GetById(patch.OrgId())
	return err == nil, true, err == nil
}

// selects reports whether target selects the object, as resmap.Select does,
// and whether it may have when the patch applied: by the labels or
// annotations the object had then.
func (w *patchWriter) selects(target *types.Selector) (selected, known, maybe bool) {
	found, err := w.target.Select(*target)
	selected, known, maybe = len(found) == 1, err == nil, len(found) == 1
	if target.LabelSelector == "" && target.AnnotationSelector == "" {
		return selected, known, maybe
	}
	// Its labels and annotations aside, the target may have selected the
	// object under the ones it had then. When it does not even so, the object's
	// metadata does not matter to it.
	stable := *target
	stable.LabelSelector, stable.AnnotationSelector = "", ""
	found, err = w.target.Select(stable)
	if err != nil || len(found) == 0 {
		return selected, known && err == nil, maybe
	}
	if selectsByBuildAnnotation(target.AnnotationSelector) {
		// Kustomize matched the object with the annotations it adds while it
		// builds, the origin among them, which the rendered object no longer has.
		return false, false, false
	}
	w.selectsByLabels = w.selectsByLabels || target.LabelSelector != ""
	w.selectsByAnnotations = w.selectsByAnnotations || target.AnnotationSelector != ""
	return selected, known, maybe || len(found) == 1
}

// selectorsStable reports whether the labels and annotations the patch
// targets selected by are the rendered ones: no transformer of the chain and
// no patch wrote them, and, for annotations, nothing renames, since Kustomize
// rewrites annotations that name a renamed object, such as an Ingress's auth
// secret, once the patches have selected.
func (w *patchWriter) selectorsStable(writers model.KustomizeWriters) bool {
	stable := !writers.Metadata && !w.metadataWritten
	return (!w.selectsByLabels || stable) && (!w.selectsByAnnotations || stable && !writers.Names)
}

// transformationsAnnotation is the annotation Kustomize records the
// transformations of an object in, and removes unless asked to keep it.
const transformationsAnnotation = "alpha.config.kubernetes.io/transformations"

// selectsByBuildAnnotation reports whether an annotation selector names an
// annotation Kustomize adds to an object while it builds: the origin, or one
// of its internal domain. Others, such as a local-config annotation an author
// wrote, are still on the rendered object.
func selectsByBuildAnnotation(selector string) bool {
	return strings.Contains(selector, originAnnotation) || strings.Contains(selector, transformationsAnnotation) ||
		strings.Contains(selector, konfig.ConfigAnnoDomain+"/")
}

func sameAPIVersion(patch *resource.Resource, m resmap.ResMap) bool {
	return patch.GetApiVersion() == "" || patch.GetApiVersion() == m.Resources()[0].GetApiVersion()
}

// json6902 records a JSON 6902 patch applied to the objects target selects:
// Kustomize refuses one without a target.
func (w *patchWriter) json6902(dir, file, text string, at *yaml.Node, target *types.Selector, kust string, overlay bool) bool {
	body, holder, line, ok := w.patchSource(dir, file, text, at, kust)
	if !ok {
		return false
	}
	applies, known, maybe := w.selects(target)
	if !known {
		return false
	}
	ops, err := jsonPatchFromBytes(body)
	if err != nil {
		return false
	}
	docs, decoded := patchDocuments(body)
	if !decoded || len(docs) != 1 || docs[0].Kind != yaml.SequenceNode || len(docs[0].Content) != len(ops) {
		return false
	}
	for i, op := range ops {
		n := w.nodeWriter(holder, line, overlay, applies)
		if !n.operation(op, docs[0].Content[i]) {
			return false
		}
		w.recorded(n, applies, maybe)
	}
	return true
}

// patchDocuments decodes the documents of a patch Kustomize keeps: not empty
// or null ones.
func patchDocuments(body string) ([]*yaml.Node, bool) {
	dec := yaml.NewDecoder(bytes.NewReader([]byte(body)))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, true
		}
		if err != nil {
			return nil, false
		}
		if len(doc.Content) == 0 || doc.Content[0].Tag == nullTag {
			continue
		}
		docs = append(docs, doc.Content[0])
	}
}

// nodeWriter records the nodes of one patch.
type nodeWriter struct {
	w   *patchWriter
	out *model.KustomizePatches
	// first is the index in out of the patch's first node.
	first   int
	file    string
	line    func(int) int
	overlay bool
}

func (n *nodeWriter) add(path []model.KustomizePatchStep, kind model.KustomizePatchNodeKind, at int) {
	line := 0
	if kind != model.PatchOpaque && at > 0 {
		line = n.line(at)
	}
	n.out.Nodes = append(n.out.Nodes, model.KustomizePatchNode{
		Path: path, Kind: kind, Group: n.w.group, File: n.file, Line: line, Overlay: n.overlay,
	})
}

func (n *nodeWriter) reorders(path []model.KustomizePatchStep) {
	n.out.Reordered = append(n.out.Reordered, model.KustomizePatchList{Path: path, Group: n.w.group})
}

// strategicDocument records a strategic merge patch document. Its kind,
// apiVersion, name and namespace pick the object, which keeps them.
func (n *nodeWriter) strategicDocument(doc *yaml.Node) {
	if doc.Kind != yaml.MappingNode || unfollowed(doc) || hasSchemaComment(doc) {
		// $patch: replace, say, replaces the whole object. A schema comment on
		// the patch's own mapping can state how its lists merge.
		n.add(nil, model.PatchOpaque, 0)
		return
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		key, value := doc.Content[i], doc.Content[i+1]
		switch {
		case key.Value == apiVersionField || key.Value == kindField:
		case key.Value == metadataField && value.Kind == yaml.MappingNode:
			path := []model.KustomizePatchStep{{Key: metadataField}}
			n.add(path, model.PatchMerge, key.Line)
			n.strategicMapping(path, value, field(n.w.schema, metadataField), "name", "namespace")
		default:
			n.strategicValue(key, value, nil, n.w.schema)
		}
	}
}

// strategicMapping records the fields of a mapping a strategic merge patch
// merges in, but skipped; schema is the mapping's, if known. A directive may
// change any of them.
func (n *nodeWriter) strategicMapping(path []model.KustomizePatchStep, m *yaml.Node, schema *openapi.ResourceSchema,
	skipped ...string) {
	if unfollowed(m) {
		n.add(path, model.PatchOpaque, 0)
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		key, value := m.Content[i], m.Content[i+1]
		if !slices.Contains(skipped, key.Value) {
			n.strategicValue(key, value, path, schema)
		}
	}
}

// strategicValue records the value a strategic merge patch writes under key
// of a mapping of schema, merged as kyaml merges it.
func (n *nodeWriter) strategicValue(key, value *yaml.Node, parent []model.KustomizePatchStep, schema *openapi.ResourceSchema) {
	path := appendStep(parent, model.KustomizePatchStep{Key: key.Value})
	child := field(schema, key.Value)
	switch {
	case value.Kind == yaml.AliasNode || value.Tag == nullTag || hasSchemaComment(key) || hasSchemaComment(value):
		// A null deletes the field; a comment can give it another schema.
		n.add(path, model.PatchOpaque, 0)
	case value.Kind == yaml.MappingNode:
		// An empty mapping merges nothing in.
		n.add(path, model.PatchMerge, key.Line)
		n.strategicMapping(path, value, child)
	case value.Kind == yaml.SequenceNode:
		n.strategicList(key, value, path, child)
	default:
		n.add(path, model.PatchSet, key.Line)
	}
}

// strategicList records a list a strategic merge patch writes at path, of
// schema: merged by its merge keys when it is associative, else replaced.
func (n *nodeWriter) strategicList(key, value *yaml.Node, path []model.KustomizePatchStep, schema *openapi.ResourceSchema) {
	n.reorders(path)
	keys, associative := mergeKeys(schema)
	switch {
	case !associative:
		// The patch's list replaces the object's.
		n.setValue(path, value)
	case len(value.Content) > 0 && allMappings(value) && len(keys) > 0:
		n.add(path, model.PatchMerge, key.Line)
		list, _ := renderedAt(n.w.rendered, path).([]any)
		if n.out == n.w.out {
			if n.w.keyed == nil {
				n.w.keyed = map[int][]keyedList{}
			}
			n.w.keyed[n.w.group] = append(n.w.keyed[n.w.group],
				keyedList{path: path, keys: keys, group: n.w.group, file: n.file, overlay: n.overlay})
		}
		for _, item := range value.Content {
			element := appendStep(path, mergedElement(list, item, keys))
			if !slices.Contains(keys, "name") && mappingValue(item, "name") != nil {
				// Matched by other keys, the element may take another name:
				// it is no longer the source's element of that name.
				n.add(element, model.PatchOpaque, 0)
				continue
			}
			n.add(element, model.PatchMerge, item.Line)
			n.strategicMapping(element, item, elements(schema))
		}
	case !slices.ContainsFunc(value.Content, func(item *yaml.Node) bool { return item.Kind != yaml.ScalarNode }):
		// Scalars merged into the object's.
		n.add(path, model.PatchMerge, key.Line)
	default:
		n.add(path, model.PatchOpaque, 0)
	}
}

// mergeKeys returns the keys kyaml merges a list's elements by, and whether
// it merges them at all: as its schema says. Kustomize does not infer them, so
// a list without a schema, as in a custom resource, is replaced.
func mergeKeys(schema *openapi.ResourceSchema) ([]string, bool) {
	if schema == nil {
		return nil, false
	}
	strategy, keys := schema.PatchStrategyAndKeyList()
	return keys, slices.Contains(strings.Split(strategy, ","), "merge")
}

// mergedElement returns the step to the element of the rendered list a patch
// element merged into: the only one holding its merge keys' values, known by
// its position, and by its name when no other element has it.
func mergedElement(list []any, item *yaml.Node, keys []string) model.KustomizePatchStep {
	found := -1
	for i, candidate := range list {
		element, _ := candidate.(map[string]any)
		if !holdsKeys(element, item, keys) {
			continue
		}
		if found >= 0 {
			return model.KustomizePatchStep{Kind: model.PatchAnyElement}
		}
		found = i
	}
	switch {
	case found < 0:
		return model.KustomizePatchStep{Kind: model.PatchAnyElement}
	case uniqueName(list, found) != "":
		return model.KustomizePatchStep{Kind: model.PatchElement, Index: found, Key: uniqueName(list, found)}
	}
	return model.KustomizePatchStep{Kind: model.PatchIndex, Index: found}
}

// holdsKeys reports whether element holds, for every key, the scalar the
// patch item holds: as a string, or as a decimal integer.
func holdsKeys(element map[string]any, item *yaml.Node, keys []string) bool {
	for _, key := range keys {
		want := mappingValue(item, key)
		if want == nil || want.Kind != yaml.ScalarNode {
			return false
		}
		switch got := element[key].(type) {
		case string:
			if want.Tag != strTag || got != want.Value {
				return false
			}
		case int64, float64:
			n, err := strconv.ParseInt(want.Value, 10, 64)
			if want.Tag != "!!int" || err != nil || strconv.FormatInt(n, 10) != want.Value || fmt.Sprint(got) != want.Value {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// field returns the schema of a mapping's field, nil when unknown.
func field(schema *openapi.ResourceSchema, key string) *openapi.ResourceSchema {
	if schema == nil {
		return nil
	}
	return schema.Field(key)
}

// elements returns the schema of a list's elements, nil when unknown.
func elements(schema *openapi.ResourceSchema) *openapi.ResourceSchema {
	if schema == nil {
		return nil
	}
	return schema.Elements()
}

// operation records a JSON 6902 operation, its node node.
func (n *nodeWriter) operation(op jsonpatch.Operation, node *yaml.Node) bool {
	path, err := op.Path()
	if err != nil {
		return false
	}
	steps := pointerSteps(path)
	if len(steps) == 0 || writtenField(node, "path") != path {
		return false
	}
	kind := op.Kind()
	if kind != opTest && renames(steps) {
		// The element may now answer to another name than its source's. A test
		// only reads it.
		n.add(steps[:len(steps)-1], model.PatchOpaque, 0)
	}
	switch kind {
	case opAdd, opReplace:
		value := mappingValue(node, "value")
		if value == nil {
			return false
		}
		n.setValue(steps, value)
		if kind == opAdd {
			n.reordersParent(steps)
		}
	case opRemove, "copy":
		n.removes(steps)
	case opMove:
		from, err := op.From()
		if err != nil || len(pointerSteps(from)) == 0 {
			return false
		}
		n.removes(steps)
		n.removes(pointerSteps(from))
	case opTest:
	default:
		return false
	}
	return true
}

// renames reports whether an operation at steps writes the name of a list
// element.
func renames(steps []model.KustomizePatchStep) bool {
	return len(steps) > 1 && steps[len(steps)-1] == model.KustomizePatchStep{Key: "name"} && isElement(steps[len(steps)-2])
}

// removes records what an operation removes, moves or copies at steps.
func (n *nodeWriter) removes(steps []model.KustomizePatchStep) {
	n.add(steps, model.PatchOpaque, 0)
	n.reordersParent(steps)
}

// reordersParent records that an operation at steps may move the elements of
// the list holding it.
func (n *nodeWriter) reordersParent(steps []model.KustomizePatchStep) {
	if isElement(steps[len(steps)-1]) {
		n.reorders(steps[:len(steps)-1])
	}
}

// setValue records every node of a value a JSON patch sets at path. An
// element of a list is known by its position, and also by its name when no
// other element of the list has it.
func (n *nodeWriter) setValue(path []model.KustomizePatchStep, value *yaml.Node) {
	if value.Kind == yaml.MappingNode && unfollowed(value) {
		n.add(path, model.PatchOpaque, 0)
		return
	}
	n.add(path, model.PatchSet, value.Line)
	switch value.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(value.Content); i += 2 {
			n.setValue(appendStep(path, model.KustomizePatchStep{Key: value.Content[i].Value}), value.Content[i+1])
		}
	case yaml.SequenceNode:
		names := elementNames(value)
		for i, item := range value.Content {
			step := model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}
			if names[i] != "" {
				step = model.KustomizePatchStep{Kind: model.PatchElement, Index: i, Key: names[i]}
			}
			n.setValue(appendStep(path, step), item)
		}
	case yaml.AliasNode:
		n.add(path, model.PatchOpaque, 0)
	}
}

// pointerSteps splits a JSON pointer as the JSON patch library Kustomize uses
// splits it: see writesIdentity.
func pointerSteps(path string) []model.KustomizePatchStep {
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	tokens := strings.Split(path, "/")[1:]
	steps := make([]model.KustomizePatchStep, 0, len(tokens))
	for _, token := range tokens {
		token = unescape.Replace(token)
		if token == "-" {
			steps = append(steps, model.KustomizePatchStep{Kind: model.PatchAnyElement})
		} else if i, err := strconv.Atoi(token); err == nil && i >= 0 {
			steps = append(steps, model.KustomizePatchStep{Kind: model.PatchNumber, Key: token, Index: i})
		} else {
			steps = append(steps, model.KustomizePatchStep{Key: token})
		}
	}
	return steps
}

// isElement reports whether a JSON patch step may pick a list element.
func isElement(step model.KustomizePatchStep) bool {
	return step.Kind == model.PatchAnyElement || step.Kind == model.PatchNumber
}

func appendStep(path []model.KustomizePatchStep, step model.KustomizePatchStep) []model.KustomizePatchStep {
	return append(append(make([]model.KustomizePatchStep, 0, len(path)+1), path...), step)
}

func allMappings(seq *yaml.Node) bool {
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			return false
		}
	}
	return len(seq.Content) > 0
}

// elementNames returns the name of each element of seq that alone in it has
// one, else "".
func elementNames(seq *yaml.Node) []string {
	names := make([]string, len(seq.Content))
	count := map[string]int{}
	for i, item := range seq.Content {
		if name := mappingValue(item, "name"); name != nil && name.Kind == yaml.ScalarNode && name.Tag == strTag {
			names[i] = name.Value
			count[name.Value]++
		}
	}
	for i, name := range names {
		if count[name] > 1 {
			names[i] = ""
		}
	}
	return names
}

// mappingValue returns the value of key in m, nil when absent or repeated.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var found *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			if found != nil {
				return nil
			}
			found = m.Content[i+1]
		}
	}
	return found
}

func writtenField(m *yaml.Node, key string) string {
	if v := mappingValue(m, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

// unfollowed reports whether mapping m holds a key whose effect is not
// followed: a strategic merge directive, or a YAML merge key, which merges
// another mapping's fields in.
func unfollowed(m *yaml.Node) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if key := m.Content[i]; strings.HasPrefix(key.Value, "$") || key.Tag == mergeTag || key.Value == "<<" {
			return true
		}
	}
	return false
}

// hasSchemaComment reports whether node carries a line or head comment that
// kyaml's field metadata reads as a schema for it.
func hasSchemaComment(node *yaml.Node) bool {
	fm := fieldmeta.FieldMeta{}
	comments := kyaml.NewRNode(&kyaml.Node{Kind: kyaml.ScalarNode, LineComment: node.LineComment, HeadComment: node.HeadComment})
	return fm.Read(comments) != nil || !fm.IsEmpty()
}

// schemaCommented reports whether node or a node under it carries a schema
// comment.
func schemaCommented(node *yaml.Node) bool {
	if hasSchemaComment(node) {
		return true
	}
	return slices.ContainsFunc(node.Content, schemaCommented)
}

// sourceSchemaCommented reports whether the document at index of the source
// file may give a field its schema in a comment; an unknown document may.
func (r *Renderer) sourceSchemaCommented(file string, index int) bool {
	docs := r.sourceDocuments(file)
	return index < 0 || index >= len(docs) || docs[index].schema
}

// inlineNodes are the patch fields of a kustomization as written.
type inlineNodes struct {
	doc *yaml.Node
}

// inlinePatchNodes decodes the kustomization at path for finding its inline
// patches.
func inlinePatchNodes(r *Renderer, path string) inlineNodes {
	content, ok := r.Source(path)
	if !ok {
		return inlineNodes{}
	}
	docs, decoded := patchDocuments(string(content))
	if !decoded || len(docs) != 1 {
		return inlineNodes{}
	}
	return inlineNodes{doc: docs[0]}
}

// at returns item i of the list field, or its key field when key is set, as
// Kustomize's decoder matches keys: case-insensitively. Nil when not provably
// that node.
func (in inlineNodes) at(field string, i int, key string) *yaml.Node {
	list := foldedValue(in.doc, field)
	if list == nil || list.Kind != yaml.SequenceNode || i >= len(list.Content) {
		return nil
	}
	item := list.Content[i]
	if key == "" {
		return item
	}
	return foldedValue(item, key)
}

// length returns the number of items of the list field.
func (in inlineNodes) length(field string) int {
	list := foldedValue(in.doc, field)
	if list == nil || list.Kind != yaml.SequenceNode {
		return 0
	}
	return len(list.Content)
}

// foldedValue returns the only value of m whose key folds to key.
func foldedValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var found *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if strings.EqualFold(m.Content[i].Value, key) {
			if found != nil {
				return nil
			}
			found = m.Content[i+1]
		}
	}
	return found
}
