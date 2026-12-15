package kustomize

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/filters/annotations"
	"sigs.k8s.io/kustomize/api/filters/labels"
	"sigs.k8s.io/kustomize/api/types"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
	sigsyaml "sigs.k8s.io/yaml"
)

// The field specs below are a copy of the default ones of Kustomize's
// label and annotation transformers, which its module keeps internal
// (api/internal/konfig/builtinpluginconsts, v0.21.1): commonLabels writes the
// selectors and the metadata labels, a labels entry the metadata labels it is
// asked for, commonAnnotations the annotations.
// TestMetadataFieldSpecsMatchKustomize checks them against Kustomize's render.
//
//nolint:lll // Kustomize's paths, copied as written.
const (
	selectorLabelSpecs = `
- path: spec/selector
  create: true
  version: v1
  kind: Service

- path: spec/selector
  create: true
  version: v1
  kind: ReplicationController

- path: spec/selector/matchLabels
  create: true
  kind: Deployment

- path: spec/template/spec/affinity/podAffinity/preferredDuringSchedulingIgnoredDuringExecution/podAffinityTerm/labelSelector/matchLabels
  group: apps
  kind: Deployment

- path: spec/template/spec/affinity/podAffinity/requiredDuringSchedulingIgnoredDuringExecution/labelSelector/matchLabels
  group: apps
  kind: Deployment

- path: spec/template/spec/affinity/podAntiAffinity/preferredDuringSchedulingIgnoredDuringExecution/podAffinityTerm/labelSelector/matchLabels
  group: apps
  kind: Deployment

- path: spec/template/spec/affinity/podAntiAffinity/requiredDuringSchedulingIgnoredDuringExecution/labelSelector/matchLabels
  group: apps
  kind: Deployment

- path: spec/template/spec/topologySpreadConstraints/labelSelector/matchLabels
  group: apps
  kind: Deployment

- path: spec/selector/matchLabels
  create: true
  kind: ReplicaSet

- path: spec/selector/matchLabels
  create: true
  kind: DaemonSet

- path: spec/selector/matchLabels
  create: true
  group: apps
  kind: StatefulSet

- path: spec/template/spec/affinity/podAffinity/preferredDuringSchedulingIgnoredDuringExecution/podAffinityTerm/labelSelector/matchLabels
  group: apps
  kind: StatefulSet

- path: spec/template/spec/affinity/podAffinity/requiredDuringSchedulingIgnoredDuringExecution/labelSelector/matchLabels
  group: apps
  kind: StatefulSet

- path: spec/template/spec/affinity/podAntiAffinity/preferredDuringSchedulingIgnoredDuringExecution/podAffinityTerm/labelSelector/matchLabels
  group: apps
  kind: StatefulSet

- path: spec/template/spec/affinity/podAntiAffinity/requiredDuringSchedulingIgnoredDuringExecution/labelSelector/matchLabels
  group: apps
  kind: StatefulSet

- path: spec/template/spec/topologySpreadConstraints/labelSelector/matchLabels
  group: apps
  kind: StatefulSet

- path: spec/selector/matchLabels
  group: batch
  kind: Job

- path: spec/jobTemplate/spec/selector/matchLabels
  group: batch
  kind: CronJob

- path: spec/selector/matchLabels
  group: policy
  kind: PodDisruptionBudget

- path: spec/podSelector/matchLabels
  group: networking.k8s.io
  kind: NetworkPolicy

- path: spec/ingress/from/podSelector/matchLabels
  group: networking.k8s.io
  kind: NetworkPolicy

- path: spec/egress/to/podSelector/matchLabels
  group: networking.k8s.io
  kind: NetworkPolicy
`
	metadataLabelSpecs = `
- path: metadata/labels
  create: true

- path: spec/template/metadata/labels
  create: true
  version: v1
  kind: ReplicationController

- path: spec/template/metadata/labels
  create: true
  kind: Deployment

- path: spec/template/metadata/labels
  create: true
  kind: ReplicaSet

- path: spec/template/metadata/labels
  create: true
  kind: DaemonSet

- path: spec/template/metadata/labels
  create: true
  group: apps
  kind: StatefulSet

- path: "spec/volumeClaimTemplates[]/metadata/labels"
  create: true
  group: apps
  kind: StatefulSet

- path: spec/template/metadata/labels
  create: true
  group: batch
  kind: Job

- path: spec/jobTemplate/metadata/labels
  create: true
  group: batch
  kind: CronJob

- path: spec/jobTemplate/spec/template/metadata/labels
  create: true
  group: batch
  kind: CronJob
`
	annotationSpecs = `
- path: metadata/annotations
  create: true

- path: spec/template/metadata/annotations
  create: true
  version: v1
  kind: ReplicationController

- path: spec/template/metadata/annotations
  create: true
  kind: Deployment

- path: spec/template/metadata/annotations
  create: true
  kind: ReplicaSet

- path: spec/template/metadata/annotations
  create: true
  kind: DaemonSet

- path: spec/template/metadata/annotations
  create: true
  kind: StatefulSet

- path: spec/template/metadata/annotations
  create: true
  group: batch
  kind: Job

- path: spec/jobTemplate/metadata/annotations
  create: true
  group: batch
  kind: CronJob

- path: spec/jobTemplate/spec/template/metadata/annotations
  create: true
  group: batch
  kind: CronJob
`
)

// metadataSpecs are the field specs of the label and annotation transformers,
// sorted as Kustomize sorts its configuration.
var metadataSpecs = func() (specs struct{ commonLabels, templateLabels, commonAnnotations types.FsSlice }) {
	parse := func(text string) types.FsSlice {
		var fs types.FsSlice
		if err := sigsyaml.UnmarshalStrict([]byte(text), &fs); err != nil {
			panic(err)
		}
		return fs
	}
	specs.commonLabels = append(parse(selectorLabelSpecs), parse(metadataLabelSpecs)...)
	specs.templateLabels = parse(metadataLabelSpecs)
	specs.commonAnnotations = parse(annotationSpecs)
	sort.Sort(specs.commonLabels)
	sort.Sort(specs.templateLabels)
	sort.Sort(specs.commonAnnotations)
	return specs
}()

// labelEntrySpecs are the field specs a labels entry writes, as Kustomize
// configures its transformer: its own, and the selectors with
// includeSelectors, else the metadata labels, those of the templates with
// includeTemplates.
func labelEntrySpecs(label *types.Label) (types.FsSlice, error) {
	fs := types.FsSlice(label.FieldSpecs)
	if label.IncludeSelectors {
		return fs.MergeAll(metadataSpecs.commonLabels)
	}
	if label.IncludeTemplates {
		var err error
		if fs, err = fs.MergeAll(metadataSpecs.templateLabels); err != nil {
			return nil, err
		}
	}
	return fs.MergeOne(types.FieldSpec{Path: "metadata/labels", CreateIfNotPresent: true})
}

// metadataEntry is a labels, commonLabels or commonAnnotations entry of
// levels[level]: the pairs it sets on the field specs, and the mapping that
// writes them.
type metadataEntry struct {
	level       int
	pairs       map[string]string
	specs       types.FsSlice
	annotations bool
	node        *yaml.Node
}

// chainMetadata returns the label and annotation entries of the chain in the
// order Kustomize applies them: deepest kustomization first, and in each its
// labels entries, then commonLabels, then commonAnnotations. ok is false when
// an entry is not provably the mapping written in the kustomization, or the
// build's metadata writes labels or annotations too.
func (w *patchWriter) chainMetadata() (out []metadataEntry, ok bool) {
	for level, at := range w.levels {
		k := at.k
		if len(k.BuildMetadata) > 0 {
			return nil, false
		}
		if len(k.Labels)+len(k.CommonLabels)+len(k.CommonAnnotations) == 0 { //nolint:staticcheck // legacy commonLabels
			continue
		}
		entries := w.entriesOf(at.path)
		if !entries.served {
			return nil, false
		}
		add := func(pairs map[string]string, specs types.FsSlice, annotations bool, node *yaml.Node) bool {
			if len(pairs) == 0 {
				return true
			}
			if !pairsWritten(node, pairs) {
				return false
			}
			out = append(out, metadataEntry{level: level, pairs: pairs, specs: specs, annotations: annotations, node: node})
			return true
		}
		for i := range k.Labels {
			label := &k.Labels[i]
			specs, err := labelEntrySpecs(label)
			if err != nil || !add(label.Pairs, specs, false, entries.nodes.at("labels", i, "pairs")) {
				return nil, false
			}
		}
		common := k.CommonLabels //nolint:staticcheck // legacy commonLabels
		if !add(common, metadataSpecs.commonLabels, false, foldedValue(entries.nodes.doc, "commonLabels")) ||
			!add(k.CommonAnnotations, metadataSpecs.commonAnnotations, true, foldedValue(entries.nodes.doc, "commonAnnotations")) {
			return nil, false
		}
	}
	return out, true
}

// pairsWritten reports whether node is a mapping that writes exactly pairs,
// each key once, with no anchor, alias or merge key. Kustomize keeps the last
// of repeated keys, which a key's line would not tell.
func pairsWritten(node *yaml.Node, pairs map[string]string) bool {
	return node != nil && node.Kind == yaml.MappingNode && !hasAnchors(node) && len(node.Content) == 2*len(pairs)
}

// pairKey returns the key node of key in a mapping pairsWritten accepts. Kustomize
// reads every key of it as the string written, or fails the render.
func pairKey(node *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i]
		}
	}
	return nil
}

// entryMarker starts the values the replay writes in place of an entry's.
const entryMarker = "dd-iac-scanner.kustomize-entry/"

// metadata records the entry that wrote each label and annotation of the
// object the label and annotation transformers write. The entries are
// replayed on the rendered object through Kustomize's own filters, in order,
// each writing a marker of its own: where a marker is left, its entry was the
// last to write. Each written value must be what the entry sets and what
// Kustomize rendered, and no patch may write it: one that runs after the
// entry, as a JSON 6902 patch of its kustomization or any patch above, would
// have written last. Otherwise nothing is recorded and the labels and
// annotations stay among the writers.
func (w *patchWriter) metadata(patched *model.KustomizePatches) bool {
	entries, ok := w.chainMetadata()
	if !ok {
		return false
	}
	if len(entries) == 0 {
		return true
	}
	written, ok := replayMetadata(w.rendered, entries)
	if !ok {
		return false
	}
	var nodes []model.KustomizePatchNode
	for _, write := range written {
		e := &entries[write.entry]
		if got, isString := renderedAt(w.rendered, write.path).(string); !isString || got != e.pairs[write.key] {
			return false
		}
		// A position in a list a patch may have reordered is not untouched.
		steps, ok := w.namedSteps(write.path)
		if !ok {
			return false
		}
		if verdict, _ := patched.Locate(steps); verdict != model.PatchUntouched {
			return false
		}
		at := w.levels[e.level]
		nodes = append(nodes, w.entryNode(at, steps, w.group+1+len(nodes), pairKey(e.node, write.key)))
	}
	if len(w.out.Nodes)+len(nodes) > maxPatchNodes {
		return false
	}
	w.group += len(nodes)
	w.out.Nodes = append(w.out.Nodes, nodes...)
	return true
}

// metadataWrite is a value entry wrote last for key, at path in the object.
type metadataWrite struct {
	path  []model.KustomizePatchStep
	entry int
	key   string
}

// replayMetadata applies entries in order to obj, each pair writing a marker
// of its entry and key, and returns where a marker is left, in the order of
// the paths. ok is false when an entry fails, obj already holds a marker,
// which the replay could not tell from its own, or a mapping with a key that
// is not a string, which it cannot walk.
func replayMetadata(obj map[string]any, entries []metadataEntry) (written []metadataWrite, ok bool) {
	if leaves, ok := markerLeaves(obj, nil, nil); !ok || len(leaves) != 0 {
		return nil, false
	}
	rn, err := kyaml.FromMap(obj)
	if err != nil {
		return nil, false
	}
	keys := make([][]string, len(entries))
	for i := range entries {
		e := &entries[i]
		keys[i] = kyaml.SortedMapKeys(e.pairs)
		markers := make(map[string]string, len(e.pairs))
		for j, key := range keys[i] {
			markers[key] = entryMarker + strconv.Itoa(i) + "/" + strconv.Itoa(j)
		}
		if applyMetadata(rn, markers, e) != nil {
			return nil, false
		}
	}
	m, err := rn.Map()
	if err != nil {
		return nil, false
	}
	return markerWrites(m, keys)
}

// markerWrites returns where obj holds a marker, as the write of its entry and
// key, keys being the keys of each entry in the order of their markers.
func markerWrites(obj map[string]any, keys [][]string) (written []metadataWrite, ok bool) {
	leaves, ok := markerLeaves(obj, nil, nil)
	if !ok {
		return nil, false
	}
	for _, leaf := range leaves {
		entry, key, found := strings.Cut(strings.TrimPrefix(leaf.value, entryMarker), "/")
		i, err1 := strconv.Atoi(entry)
		j, err2 := strconv.Atoi(key)
		if !found || err1 != nil || err2 != nil || i < 0 || i >= len(keys) || j < 0 || j >= len(keys[i]) {
			return nil, false
		}
		written = append(written, metadataWrite{path: leaf.path, entry: i, key: keys[i][j]})
	}
	return written, true
}

// applyMetadata writes pairs in rn on the field specs of e, through the filter
// of e's transformer.
func applyMetadata(rn *kyaml.RNode, pairs map[string]string, e *metadataEntry) error {
	nodes := []*kyaml.RNode{rn}
	var err error
	if e.annotations {
		_, err = annotations.Filter{Annotations: pairs, FsSlice: e.specs}.Filter(nodes)
	} else {
		_, err = labels.Filter{Labels: pairs, FsSlice: e.specs}.Filter(nodes)
	}
	return err
}

// markerLeaf is a string of the replayed object holding a marker, at path.
type markerLeaf struct {
	path  []model.KustomizePatchStep
	value string
}

// markerLeaves returns the strings of obj that hold a marker, by path in the
// order of their steps. ok is false when obj holds a mapping with a key that
// is not a string: its values are not walked.
func markerLeaves(obj any, path []model.KustomizePatchStep, leaves []markerLeaf) (_ []markerLeaf, ok bool) {
	switch v := obj.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if leaves, ok = markerLeaves(v[key], appendStep(path, model.KustomizePatchStep{Key: key}), leaves); !ok {
				return nil, false
			}
		}
	case []any:
		for i, item := range v {
			if leaves, ok = markerLeaves(item, appendStep(path, model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}), leaves); !ok {
				return nil, false
			}
		}
	case map[any]any:
		return nil, false
	case string:
		if strings.HasPrefix(v, entryMarker) {
			leaves = append(leaves, markerLeaf{path: path, value: v})
		}
	}
	return leaves, true
}

// namedSteps returns path, of keys and positions in the rendered object, as a
// finding there is located: an element with a name no other element of its
// list has is known by it too, one without by its position alone.
func (w *patchWriter) namedSteps(path []model.KustomizePatchStep) ([]model.KustomizePatchStep, bool) {
	steps := make([]model.KustomizePatchStep, 0, len(path))
	for i, step := range path {
		if step.Kind == model.PatchIndex {
			list, _ := renderedAt(w.rendered, path[:i]).([]any)
			if step.Index >= len(list) {
				return nil, false
			}
			if name := uniqueName(list, step.Index); name != "" {
				step = model.KustomizePatchStep{Kind: model.PatchElement, Index: step.Index, Key: name}
			}
		}
		steps = append(steps, step)
	}
	return steps, true
}
