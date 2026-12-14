package kustomize

import (
	"fmt"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/filters/imagetag"
	"sigs.k8s.io/kustomize/api/types"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

// imageFieldSpecs are the paths the images transformer reads image references
// from, besides every image of a containers or initContainers list, which it
// finds at any depth (see imagetag.LegacyFilter). They are Kustomize's
// defaults; a kustomization that configures its own makes its writers any
// field, so they are not followed.
var imageFieldSpecs = types.FsSlice{
	{Path: "spec/containers[]/image", CreateIfNotPresent: true},
	{Path: "spec/initContainers[]/image", CreateIfNotPresent: true},
	{Path: "spec/volumes[]/image/reference", CreateIfNotPresent: true},
	{Path: "spec/template/spec/containers[]/image", CreateIfNotPresent: true},
	{Path: "spec/template/spec/initContainers[]/image", CreateIfNotPresent: true},
	{Path: "spec/template/spec/volumes[]/image/reference", CreateIfNotPresent: true},
}

// imageField is the key of a container's image reference.
const imageField = "image"

// replicaKinds are the kinds the replicas transformer writes spec.replicas of.
var replicaKinds = []string{"Deployment", "ReplicationController", "ReplicaSet", "StatefulSet"}

// transformers records what the images and replicas of the render root's
// kustomization, found at path, write in the object: a field they write is
// reported on the entry that wrote it, as one a patch writes is reported on the
// patch. What cannot be told is returned as unfollowed: the object's images or
// replicas may then have been written anywhere, and the patches are followed
// all the same.
//
// They run after the patches, name and namespace transformers, and each entry
// applies to what the entries before it left.
func (w *patchWriter) transformers(path string, k *types.Kustomization) (unfollowed model.KustomizeWriters) {
	images, replicas := len(k.Images) > 0 || len(k.ImageTags) > 0, len(k.Replicas) > 0 //nolint:staticcheck // legacy imageTags
	if !images && !replicas {
		return unfollowed
	}
	content, ok := w.r.Source(path)
	if !ok {
		return model.KustomizeWriters{Images: images, Replicas: replicas}
	}
	entries := inlinePatchNodes(w.r, path)
	src := w.source(path, string(content))
	lineOf := func(n *yaml.Node) int {
		if n == nil || n.Line < 1 || n.Line > len(src.Lines) {
			return 0
		}
		return n.Line
	}
	unfollowed.Replicas = !w.replicas(path, k.Replicas, entries, lineOf)
	// A legacy image tag is applied with the images, in an order not followed.
	unfollowed.Images = len(k.ImageTags) > 0 || !w.images(path, k.Images, entries, lineOf) //nolint:staticcheck // legacy imageTags
	return unfollowed
}

// replicas records the entry that wrote spec.replicas: the last one of the
// object's name, which sets it whatever it held. An object of another kind is
// not written.
func (w *patchWriter) replicas(path string, replicas []types.Replica, entries inlineNodes, lineOf func(*yaml.Node) int) bool {
	if len(replicas) == 0 {
		return true
	}
	if kind, _ := w.rendered[kindField].(string); !slices.Contains(replicaKinds, kind) {
		return true
	}
	meta, _ := w.rendered[metadataField].(map[string]any)
	name, _ := meta["name"].(string)
	last := -1
	for i := range replicas {
		if replicas[i].Name == name {
			last = i
		}
	}
	if last < 0 {
		return true
	}
	item := entries.at("replicas", last, "")
	if item == nil || entries.length("replicas") != len(replicas) {
		return false
	}
	spec, _ := w.rendered["spec"].(map[string]any)
	if fmt.Sprint(spec["replicas"]) != fmt.Sprint(replicas[last].Count) {
		return false
	}
	w.group++
	w.out.Nodes = append(w.out.Nodes, model.KustomizePatchNode{
		Path:  []model.KustomizePatchStep{{Key: "spec"}, {Key: "replicas"}},
		Kind:  model.PatchSet,
		Group: w.group,
		File:  path,
		Line:  lineOf(foldedValue(item, "count")),
		Root:  true,
	})
	return true
}

// imageWrite is an image the entries changed: the leaf as a path of indexes in
// the object, and as the path a finding is located by, with the entry that
// last changed it.
type imageWrite struct {
	indexes, nodes []model.KustomizePatchStep
	entry          int
	before, after  string
}

// images records the entry that wrote each image of the object. Kustomize's own
// filters are applied, entry by entry, to the object's source document: an
// entry writes the images it changes, and the last to change one wrote it. It
// holds only when the result is what Kustomize rendered, for every image of
// the object: another writer, a patch, may then have written or hidden an entry's
// write, and nothing is claimed.
func (w *patchWriter) images(path string, images []types.Image, entries inlineNodes, lineOf func(*yaml.Node) int) bool {
	if len(images) == 0 {
		return true
	}
	if entries.length("images") != len(images) {
		return false
	}
	state, ok := w.sourceObject()
	if !ok {
		return false
	}
	last, final, ok := lastImageWrites(state, images)
	if !ok || !imagesHold(w.rendered, final) {
		return false
	}
	// In the order of the object, so that its nodes are the same every time.
	keys := make([]string, 0, len(last))
	for key := range last {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	// Nothing is recorded unless every image holds.
	nodes := make([]model.KustomizePatchNode, 0, len(keys))
	for i, key := range keys {
		c := last[key]
		if got, _ := renderedAt(w.rendered, c.indexes).(string); got != c.after || !namesAlign(w.rendered, c.nodes) {
			return false
		}
		nodes = append(nodes, model.KustomizePatchNode{
			Path:  c.nodes,
			Kind:  model.PatchSet,
			Group: w.group + 1 + i,
			File:  path,
			Line:  lineOf(imageEntryLine(entries.at("images", c.entry, ""), &images[c.entry], c.before, c.after)),
			Root:  true,
		})
	}
	w.group += len(nodes)
	w.out.Nodes = append(w.out.Nodes, nodes...)
	return true
}

// lastImageWrites applies the entries to the object in order, and returns the
// last entry to change each image, by its path of indexes, and the object they
// leave. ok is false when an entry fails or changes more than an image.
func lastImageWrites(state *kyaml.RNode, images []types.Image) (last map[string]*imageWrite, final map[string]any, ok bool) {
	last = map[string]*imageWrite{}
	before, err := state.Map()
	if err != nil {
		return nil, nil, false
	}
	for i := range images {
		next := state.Copy()
		nodes := []*kyaml.RNode{next}
		if _, err := (imagetag.LegacyFilter{ImageTag: images[i]}).Filter(nodes); err != nil {
			return nil, nil, false
		}
		if _, err := (imagetag.Filter{ImageTag: images[i], FsSlice: imageFieldSpecs}).Filter(nodes); err != nil {
			return nil, nil, false
		}
		after, err := next.Map()
		if err != nil {
			return nil, nil, false
		}
		var changed []*imageWrite
		if !diffLeaves(before, after, nil, nil, &changed) {
			return nil, nil, false
		}
		for _, c := range changed {
			c.entry = i
			last[fmt.Sprint(c.indexes)] = c
		}
		state, before = next, after
	}
	return last, before, true
}

// imagesHold reports whether every image the rendered object has is what the
// entries leave of the source's; what is not was written by something else,
// which may have hidden or changed what an entry wrote.
func imagesHold(rendered, final map[string]any) bool {
	for _, leaf := range imageLeaves(rendered, nil) {
		got, ok := renderedAt(final, leaf).(string)
		if want, _ := renderedAt(rendered, leaf).(string); !ok || got != want {
			return false
		}
	}
	return true
}

// namesAlign reports whether each element of path that is picked by position and
// by name holds that name in obj: a patch that removed or moved elements may
// have left another there.
func namesAlign(obj any, path []model.KustomizePatchStep) bool {
	for i, step := range path {
		if step.Kind != model.PatchElement {
			continue
		}
		list, ok := renderedAt(obj, path[:i]).([]any)
		if !ok || step.Index >= len(list) || uniqueName(list, step.Index) != step.Key {
			return false
		}
	}
	return true
}

// sourceObject returns the object's source document as Kustomize reads it. Not
// when it holds an anchor, alias or merge key, which the render of the object
// may have expanded elsewhere.
func (w *patchWriter) sourceObject() (*kyaml.RNode, bool) {
	if w.objectSource == nil {
		return nil, false
	}
	node, ok := w.objectSource()
	if !ok || hasAnchors(node) {
		return nil, false
	}
	text, err := yaml.Marshal(node)
	if err != nil {
		return nil, false
	}
	rn, err := kyaml.Parse(string(text))
	if err != nil {
		return nil, false
	}
	return rn, true
}

// hasAnchors reports whether node holds an anchor, an alias or a merge key.
func hasAnchors(node *yaml.Node) bool {
	if node.Anchor != "" || node.Kind == yaml.AliasNode || node.Tag == mergeTag {
		return true
	}
	return slices.ContainsFunc(node.Content, hasAnchors)
}

// diffLeaves collects into out the strings that differ between before and after,
// two renderings of one object. It is false when they differ in anything else:
// a transformer that adds or removes a field is not followed.
func diffLeaves(before, after any, indexes, nodes []model.KustomizePatchStep, out *[]*imageWrite) bool {
	switch b := before.(type) {
	case map[string]any:
		a, ok := after.(map[string]any)
		return ok && diffMaps(b, a, indexes, nodes, out)
	case []any:
		a, ok := after.([]any)
		return ok && diffLists(b, a, indexes, nodes, out)
	case string:
		a, ok := after.(string)
		if ok && a != b {
			*out = append(*out, &imageWrite{indexes: indexes, nodes: nodes, before: b, after: a})
		}
		return ok
	}
	return fmt.Sprint(before) == fmt.Sprint(after)
}

func diffMaps(before, after map[string]any, indexes, nodes []model.KustomizePatchStep, out *[]*imageWrite) bool {
	if len(before) != len(after) {
		return false
	}
	for key, value := range before {
		other, ok := after[key]
		step := model.KustomizePatchStep{Key: key}
		if !ok || !diffLeaves(value, other, appendStep(indexes, step), appendStep(nodes, step), out) {
			return false
		}
	}
	return true
}

func diffLists(before, after []any, indexes, nodes []model.KustomizePatchStep, out *[]*imageWrite) bool {
	if len(before) != len(after) {
		return false
	}
	names := uniqueNames(before)
	for i := range before {
		byIndex := model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}
		byNode := byIndex
		if name := names[i]; name != "" {
			byNode = model.KustomizePatchStep{Kind: model.PatchElement, Index: i, Key: name}
		}
		if !diffLeaves(before[i], after[i], appendStep(indexes, byIndex), appendStep(nodes, byNode), out) {
			return false
		}
	}
	return true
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
// transformer may write: a container's image, and the reference of an image
// volume.
func imageLeaves(obj any, path []model.KustomizePatchStep) [][]model.KustomizePatchStep {
	var leaves [][]model.KustomizePatchStep
	switch v := obj.(type) {
	case map[string]any:
		for key, value := range v {
			step := appendStep(path, model.KustomizePatchStep{Key: key})
			if _, isString := value.(string); isString && (key == imageField || key == "reference" && lastKey(path) == imageField) {
				leaves = append(leaves, step)
				continue
			}
			leaves = append(leaves, imageLeaves(value, step)...)
		}
	case []any:
		for i, value := range v {
			leaves = append(leaves, imageLeaves(value, appendStep(path, model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}))...)
		}
	}
	return leaves
}

// lastKey returns the key the path ends in, or the key before the position it
// ends in.
func lastKey(path []model.KustomizePatchStep) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i].Kind == model.PatchKey {
			return path[i].Key
		}
	}
	return ""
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
