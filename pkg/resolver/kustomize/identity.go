package kustomize

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	yamlv3 "gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
	kyamlutils "sigs.k8s.io/kustomize/kyaml/utils"
	"sigs.k8s.io/yaml"
)

const (
	configMapGeneratorID = "ConfigMapGenerator"
	secretGeneratorID    = "SecretGenerator"
)

// Identity is computed after source attribution is finalized. Ordinary objects
// use their rendered group/kind, namespace and name, independent of where they
// were written. Generated names lose only a proven content-hash suffix.
//
// Replacements may copy generated data into identity fields. Only the fields
// and kinds they may write use source values plus structural affixes. Ambiguous
// objects get source fallbacks; ordinals distinguish only true collision groups.
func (r *Renderer) assignResourceIDs(res *Result, resources []*resource.Resource, g *loadGraph, expired func() bool) error {
	edits := r.identityEdits(res.Reads)
	counts := make(map[string]int, len(resources))
	fieldsByType := make(map[resid.Gvk]identityFields)
	fieldsFor := func(gvk resid.Gvk) identityFields {
		if fields, ok := fieldsByType[gvk]; ok {
			return fields
		}
		fields := edits.fields(gvk)
		fieldsByType[gvk] = fields
		return fields
	}
	// Recovery depends on the original document and rendered type, never on
	// individual rendered names. Share it across expanded List siblings.
	type sourceKey struct {
		path     string
		document int
		gvk      resid.Gvk
	}
	type recoveredFields struct {
		fields identityFields
		safe   bool
	}
	sourceFields := make(map[sourceKey]recoveredFields)
	recoverSource := func(d *model.ResolvedHelm, rs *resource.Resource) (identityFields, bool) {
		key := sourceKey{path: d.FileName, document: d.SourceDocumentIndex, gvk: rs.GetGvk()}
		if cached, ok := sourceFields[key]; ok {
			return cached.fields, cached.safe
		}
		fields, safe := r.sourceIdentityEditFields(d, rs, edits)
		sourceFields[key] = recoveredFields{fields: fields, safe: safe}
		return fields, safe
	}
	for i, rs := range resources {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		fields := r.resourceIdentityFields(d, rs, edits, fieldsFor, recoverSource)
		// A changed GVK cannot safely use an identity inferred from the
		// final type alone. Fall back for this resource only.
		if len(rs.PrevIds()) > 0 && rs.PrevIds()[len(rs.PrevIds())-1].Gvk != rs.GetGvk() {
			fields |= identityAll
		}
		d.Kustomize.ResourceID = r.resourceID(d, rs, g, fields)
		counts[d.Kustomize.ResourceID]++
	}
	for i := range res.Documents {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		if counts[d.Kustomize.ResourceID] > 1 {
			d.Kustomize.ResourceID = sourceResourceID(res.Root, d.FileName, d.SourceDocumentIndex)
		}
	}
	collisions := make(map[string][]int)
	for i := range res.Documents {
		collisions[res.Documents[i].Kustomize.ResourceID] = append(collisions[res.Documents[i].Kustomize.ResourceID], i)
	}
	for _, indexes := range collisions {
		if len(indexes) < 2 {
			continue
		}
		for rank, i := range indexes {
			if expired() {
				return &RenderError{Reason: ReasonTimeout}
			}
			d := &res.Documents[i]
			d.Kustomize.ResourceID += "~" + strconv.Itoa(rank)
		}
	}
	return nil
}

type identityFields uint8

const (
	identityName identityFields = 1 << iota
	identityNamespace
	identityType
	identityFallback
	identityAll = identityName | identityNamespace | identityType
)

type identityEdit struct {
	selector         *types.SelectorRegex
	fields           identityFields
	matchHistorical  bool
	targetKind       string
	targetAPIVersion string
}

type jsonPatchOperation struct {
	Op    string
	Path  string
	Value any
}

type identityEdits []identityEdit

func (edits identityEdits) fields(gvk resid.Gvk) identityFields {
	var fields identityFields
	for _, edit := range edits {
		if edit.selector == nil || edit.selector.MatchGvk(gvk) {
			fields |= edit.fields
		}
	}
	return fields
}

// resourceIdentityFields considers the original GVK as well as Kustomize's
// previous IDs. JSON patches can rewrite kind/apiVersion without recording
// that change in PrevIds, so source selectors must be checked explicitly.
func (r *Renderer) resourceIdentityFields(
	d *model.ResolvedHelm, rs *resource.Resource, edits identityEdits,
	fieldsFor func(resid.Gvk) identityFields,
	recoverSource func(*model.ResolvedHelm, *resource.Resource) (identityFields, bool),
) identityFields {
	fields := fieldsFor(rs.GetGvk())
	for _, prior := range rs.PrevIds() {
		fields |= fieldsFor(prior.Gvk)
	}
	if len(edits) == 0 {
		return fields
	}
	if d.Kustomize.Generator != nil {
		if kind := generatorKind(d.Kustomize.Generator.Kind); kind != "" {
			sourceType := resid.NewGvk("", "v1", kind)
			sourceFields := edits.fields(sourceType)
			if sourceFields&identityType != 0 && edits.canProduceType(sourceType, rs.GetGvk()) {
				return identityAll | identityFallback
			}
			fields |= sourceFields
		}
		return fields
	}
	if !edits.writesType() {
		return fields
	}

	sourceFields, safe := recoverSource(d, rs)
	if !safe {
		return identityAll | identityFallback
	}
	return fields | sourceFields
}

func (r *Renderer) sourceIdentityEditFields(d *model.ResolvedHelm, rs *resource.Resource, edits identityEdits) (identityFields, bool) {
	documents, sourceKnown := r.identitySourceDocuments(d.FileName)
	if !sourceKnown || len(documents) == 0 {
		return 0, false
	}
	var fields identityFields
	for _, index := range sourceIdentityCandidates(d, documents) {
		source := documents[index].sourceDoc
		if source.kind == "" || source.apiVersion == "" {
			return 0, false
		}
		gvk := sourceGvk(source)
		sourceFields := edits.fields(gvk)
		if sourceFields == 0 {
			continue
		}
		if sourceFields&identityType != 0 && edits.canProduceType(gvk, rs.GetGvk()) {
			return 0, false
		}
		if gvk == rs.GetGvk() {
			fields |= sourceFields
		}
	}
	return fields, true
}

type identityTypeState struct {
	gvk     resid.Gvk
	changed bool
}

func (edit identityEdit) matchesTypeTransition(current resid.Gvk, reachable map[resid.Gvk]struct{}) bool {
	if edit.selector == nil || edit.selector.MatchGvk(current) {
		return true
	}
	if !edit.matchHistorical {
		return false
	}
	for historical := range reachable {
		if edit.selector.MatchGvk(historical) {
			return true
		}
	}
	return false
}

func (edit identityEdit) typeTarget(current resid.Gvk) (resid.Gvk, bool) {
	if edit.targetKind == "" && edit.targetAPIVersion == "" {
		return current, false
	}
	group, version, kind := current.Group, current.Version, current.Kind
	if edit.targetKind != "" {
		kind = edit.targetKind
	}
	if edit.targetAPIVersion != "" {
		group, version = resid.ParseGroupVersion(edit.targetAPIVersion)
	}
	return resid.NewGvk(group, version, kind), true
}

// canProduceType computes a conservative fixed point over source-reachable GVKs.
// Targetless strategic patches may match any GVK in that reachable history.
func (edits identityEdits) canProduceType(source, rendered resid.Gvk) bool {
	start := identityTypeState{gvk: source}
	reachable := map[identityTypeState]struct{}{start: {}}
	reachableGVKs := map[resid.Gvk]struct{}{source: {}}
	for {
		added := false
		for current := range reachable {
			for _, edit := range edits {
				if edit.fields&identityType == 0 || !edit.matchesTypeTransition(current.gvk, reachableGVKs) {
					continue
				}
				target, static := edit.typeTarget(current.gvk)
				if !static {
					if rendered != source || current.changed || edits.writesIdentityValue() {
						return true
					}
					continue
				}
				if target == current.gvk {
					continue
				}
				next := identityTypeState{gvk: target, changed: true}
				if _, seen := reachable[next]; seen {
					continue
				}
				reachable[next] = struct{}{}
				reachableGVKs[target] = struct{}{}
				added = true
			}
		}
		if !added {
			break
		}
	}
	_, ok := reachable[identityTypeState{gvk: rendered, changed: true}]
	return ok
}

func (edits identityEdits) writesIdentityValue() bool {
	for _, edit := range edits {
		if edit.fields&(identityName|identityNamespace) != 0 {
			return true
		}
	}
	return false
}

func (edits identityEdits) writesType() bool {
	for _, edit := range edits {
		if edit.fields&identityType != 0 {
			return true
		}
	}
	return false
}

func generatorKind(kind string) string {
	switch kind {
	case configMapGeneratorID:
		return "ConfigMap"
	case secretGeneratorID:
		return "Secret"
	default:
		return ""
	}
}

func sourceGvk(source sourceDoc) resid.Gvk {
	group, version := resid.ParseGroupVersion(source.apiVersion)
	return resid.NewGvk(group, version, source.kind)
}

type sourceIdentityDocument struct {
	sourceDoc
	documentIndex int
}

type cachedIdentityDocuments struct {
	documents []sourceIdentityDocument
	known     bool
}

// Cache successful and failed recovery alike. Each source is immutable during a
// scan; a List may supply thousands of resources, but needs only one decode.
func (r *Renderer) identitySourceDocuments(path string) ([]sourceIdentityDocument, bool) {
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	if cached, ok := r.identityDocs[path]; ok {
		return cached.documents, cached.known
	}
	documents, known := r.decodeIdentitySourceDocuments(path)
	if r.identityDocs == nil {
		r.identityDocs = make(map[string]cachedIdentityDocuments)
	}
	r.identityDocs[path] = cachedIdentityDocuments{documents: documents, known: known}
	return documents, known
}

func (r *Renderer) decodeIdentitySourceDocuments(path string) ([]sourceIdentityDocument, bool) {
	topLevel := r.sourceDocuments(path)
	hasList := false
	for _, doc := range topLevel {
		if strings.HasSuffix(doc.kind, "List") {
			hasList = true
			break
		}
	}
	if !hasList {
		out := make([]sourceIdentityDocument, len(topLevel))
		for i, doc := range topLevel {
			out[i] = sourceIdentityDocument{sourceDoc: doc, documentIndex: i}
		}
		return out, true
	}
	content, _ := r.Source(path)
	dec := yamlv3.NewDecoder(bytes.NewReader(content))
	var out []sourceIdentityDocument
	documentIndex := 0
	for {
		var node yamlv3.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false
		}
		if yamlparser.IsEmptyDocument(&node) {
			continue
		}
		var source map[string]interface{}
		if err := node.Decode(&source); err != nil || !flattenIdentityMap(source, documentIndex, &out) {
			return nil, false
		}
		documentIndex++
	}
	return out, true
}

func flattenIdentityMap(source map[string]interface{}, documentIndex int, out *[]sourceIdentityDocument) bool {
	if source == nil {
		return false
	}
	kind, kindOK := source["kind"].(string)
	apiVersion, apiVersionOK := source["apiVersion"].(string)
	if !kindOK || !apiVersionOK {
		return false
	}
	if strings.HasSuffix(kind, "List") {
		if rawItems, exists := source["items"]; exists {
			if rawItems == nil {
				return true
			}
			items, ok := rawItems.([]interface{})
			if !ok {
				return false
			}
			for _, rawItem := range items {
				item, ok := rawItem.(map[string]interface{})
				if !ok || !flattenIdentityMap(item, documentIndex, out) {
					return false
				}
			}
			return true
		}
	}
	var name, namespace string
	if rawMetadata, exists := source["metadata"]; exists {
		metadata, ok := rawMetadata.(map[string]interface{})
		if !ok {
			return false
		}
		name, _ = metadata["name"].(string)
		namespace, _ = metadata["namespace"].(string)
	}
	doc := sourceDoc{kind: kind, apiVersion: apiVersion, name: name, namespace: namespace}
	*out = append(*out, sourceIdentityDocument{sourceDoc: doc, documentIndex: documentIndex})
	return true
}

func sourceIdentityCandidates(d *model.ResolvedHelm, documents []sourceIdentityDocument) []int {
	if d.SourceDocumentIndex >= 0 {
		var indices []int
		for i := range documents {
			if documents[i].documentIndex == d.SourceDocumentIndex {
				indices = append(indices, i)
			}
		}
		if len(indices) > 0 {
			return indices
		}
	}
	indices := make([]int, len(documents))
	for i := range documents {
		indices[i] = i
	}
	return indices
}

func (r *Renderer) identityEdits(reads []string) identityEdits {
	var edits identityEdits
	for _, path := range reads {
		k, ok := r.Kustomization(path)
		if !ok {
			continue
		}
		// Custom field specs and legacy vars can write arbitrary identity fields.
		if len(k.Configurations) > 0 || len(k.Vars) > 0 { //nolint:staticcheck // supported legacy vars
			return identityEdits{{fields: identityAll}}
		}
		for _, patch := range slices.Concat(k.Patches, k.PatchesJson6902) { //nolint:staticcheck // supported legacy patches
			edits = append(edits, r.patchIdentityEdits(path, patch)...)
		}
		for _, entry := range k.Replacements {
			replacements := []types.Replacement{entry.Replacement}
			if entry.Path != "" {
				content, ok := r.Source(r.canonical(filepath.Join(filepath.Dir(path), entry.Path)))
				if !ok {
					return identityEdits{{fields: identityAll}}
				}
				if err := yaml.Unmarshal(content, &replacements); err != nil {
					var single types.Replacement
					if err := yaml.Unmarshal(content, &single); err != nil {
						return identityEdits{{fields: identityAll}}
					}
					replacements = []types.Replacement{single}
				}
			}
			for _, replacement := range replacements {
				for _, target := range replacement.Targets {
					fields := replacementIdentityFields(target.FieldPaths)
					if fields == 0 {
						continue
					}
					edits = append(edits, newIdentityEdit(target.Select, fields))
				}
			}
		}
	}
	return edits
}

func replacementIdentityFields(paths []string) identityFields {
	if len(paths) == 0 {
		return identityName
	} // Kustomize's default target.
	var fields identityFields
	for _, path := range paths {
		parts := kyamlutils.SmarterPathSplitter(strings.TrimLeft(path, "."), ".")
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "*":
			fields |= identityAll
		case "kind", "apiVersion":
			fields |= identityType
		case "metadata":
			if len(parts) == 1 || parts[1] == "*" {
				fields |= identityName | identityNamespace
			} else if parts[1] == "name" {
				fields |= identityName
			} else if parts[1] == "namespace" {
				fields |= identityNamespace
			}
		}
	}
	return fields
}

func (r *Renderer) sourceDocumentForType(d *model.ResolvedHelm, rs *resource.Resource) (sourceDoc, int, bool) {
	documents := r.sourceDocuments(d.FileName)
	if d.SourceDocumentIndex >= 0 && d.SourceDocumentIndex < len(documents) {
		return documents[d.SourceDocumentIndex], d.SourceDocumentIndex, true
	}
	if len(documents) == 1 {
		return documents[0], 0, true
	}
	var match *sourceDoc
	matchIndex := -1
	for i := range documents {
		if documents[i].name != rs.GetName() {
			continue
		}
		if match != nil {
			return sourceDoc{}, -1, false
		}
		match, matchIndex = &documents[i], i
	}
	if match == nil {
		return sourceDoc{}, -1, false
	}
	return *match, matchIndex, true
}

func typeFromSource(source sourceDoc, rs *resource.Resource) bool {
	group := ""
	if strings.Contains(source.apiVersion, "/") {
		group, _, _ = strings.Cut(source.apiVersion, "/")
	}
	version := source.apiVersion
	if strings.Contains(version, "/") {
		_, version, _ = strings.Cut(version, "/")
	}
	return source.kind != "" && source.kind == rs.GetKind() && group == rs.GetGvk().Group && version == rs.GetGvk().Version
}

func (r *Renderer) typeIdentitySource(d *model.ResolvedHelm, rs *resource.Resource) (sourceIndex int, typeProven, sourceKnown bool) {
	if d.Kustomize.Generator != nil {
		expectedKind := generatorKind(d.Kustomize.Generator.Kind)
		return -1, expectedKind != "" && rs.GetKind() == expectedKind && rs.GetGvk().Group == "" && rs.GetGvk().Version == "v1", false
	}
	source, index, known := r.sourceDocumentForType(d, rs)
	return index, known && typeFromSource(source, rs), known
}

func (r *Renderer) resourceID(d *model.ResolvedHelm, rs *resource.Resource, g *loadGraph, fields identityFields) string {
	sourceIndex := d.SourceDocumentIndex
	fallback := func() string {
		if sourceIndex < 0 && len(r.sourceDocuments(d.FileName)) == 1 {
			sourceIndex = 0
		}
		return sourceResourceID(d.Kustomize.RenderRoot, d.FileName, sourceIndex)
	}
	if fields&identityFallback != 0 {
		return fallback()
	}
	if fields&identityType != 0 {
		index, proven, known := r.typeIdentitySource(d, rs)
		if known && index >= 0 {
			sourceIndex = index
		}
		if !proven {
			return fallback()
		}
		fields &^= identityType
	}
	name, namespace := rs.GetName(), rs.GetNamespace()
	if d.Kustomize.Generator != nil {
		var ok bool
		name, ok = r.generatorIdentityName(d, g)
		if !ok {
			return fallback()
		}
	}
	if fields != 0 {
		written, ok := r.writtenIdentity(d, g)
		if !ok {
			return fallback()
		}
		if fields&identityName != 0 {
			name = written.name
		}
		if fields&identityNamespace != 0 {
			namespace = written.namespace
		}
	}
	if name == "" {
		return fallback()
	}
	return url.PathEscape(rs.GetGvk().Group) + "/" + url.PathEscape(rs.GetKind()) + "|" +
		url.PathEscape(namespace) + "|" + url.PathEscape(name)
}

// writtenIdentity recovers a single source object without consulting the
// rendered name (a replacement could have copied a sibling's name into it).
func (r *Renderer) writtenIdentity(d *model.ResolvedHelm, g *loadGraph) (sourceDoc, bool) {
	if d.Kustomize.Generator != nil || d.Kustomize.Kind == namespaceKind {
		return sourceDoc{}, false
	}
	var found sourceDoc
	count := 0
	for _, candidate := range r.sourceDocuments(d.FileName) {
		if candidate.kind == d.Kustomize.Kind {
			found = candidate
			count++
		}
	}
	chain := g.chains[d.FileName]
	if r.hasComponentTransforms(chain) {
		return sourceDoc{}, false
	}
	prefix, suffix, ok := r.affixes(chain, renameAffix, g.count(d.FileName))
	if !ok || count != 1 || found.name == "" {
		return sourceDoc{}, false
	}
	if !affixSkipped[found.kind] {
		found.name = prefix + found.name + suffix
	}
	if !sourceGvk(found).IsClusterScoped() {
		for _, path := range chain {
			if k, ok := r.Kustomization(path); ok && k.Namespace != "" {
				found.namespace = k.Namespace
				break // outermost namespace is applied last
			}
		}
	}
	return found, true
}

// hasComponentTransforms reports component configuration that can rename an
// object without appearing in that resource's ordinary load chain.
func (r *Renderer) hasComponentTransforms(chain []string) bool {
	for _, path := range chain {
		k, ok := r.Kustomization(path)
		if !ok || len(k.Components) > 0 {
			return true
		}
	}
	return false
}

// hashSuffix is the content hash Kustomize appends to generated objects.
var hashSuffix = regexp.MustCompile(`-[2456789bcdfghkmt]{10}$`)

func (r *Renderer) generatorIdentityName(d *model.ResolvedHelm, g *loadGraph) (string, bool) {
	k, ok := r.Kustomization(d.FileName)
	if !ok {
		return "", false
	}
	args := generatorArgs(k, d.Kustomize.Generator.Kind)
	if !r.generatorSettingsKnown(g.chains[d.FileName], d.Kustomize.Generator.Kind) {
		return "", false
	}
	prefix, suffix, affixed := r.affixes(g.chains[d.FileName], renameAffix, g.count(d.FileName))
	hashOn, hashOff := false, false
	matched := ""
	for i := range args {
		off := generatorHashDisabled(k, &args[i])
		hashOn, hashOff = hashOn || !off, hashOff || off
		if affixed && generatedAs(d.Kustomize.RenderedName, prefix+args[i].Name+suffix, off) {
			if off {
				return prefix + args[i].Name + suffix, true
			}
			matched = prefix + args[i].Name + suffix
		}
	}
	if matched != "" {
		return matched, true
	}
	// Even failed source attribution cannot make two default generators collapse.
	// Uniform hash settings prove whether the final suffix is a content hash.
	if hashOn && !hashOff {
		return hashSuffix.ReplaceAllString(d.Kustomize.RenderedName, ""), true
	}
	if hashOff && !hashOn {
		return d.Kustomize.RenderedName, true
	}
	return "", false
}

func sourceResourceID(root, file string, document int) string {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		rel = filepath.Base(file)
	}
	index := ""
	if document >= 0 {
		index = strconv.Itoa(document)
	}
	return "source:" + url.PathEscape(filepath.ToSlash(rel)) + "#" + index
}

func generatorHashDisabled(k *types.Kustomization, arg *types.GeneratorArgs) bool {
	return k.GeneratorOptions != nil && k.GeneratorOptions.DisableNameSuffixHash ||
		arg.Options != nil && arg.Options.DisableNameSuffixHash
}

// Select by type only: names, namespaces and labels may themselves have changed
// since the replacement ran. Overestimating affected objects is safe.
func newIdentityEdit(selector *types.Selector, fields identityFields) identityEdit {
	edit := identityEdit{fields: fields}
	if selector != nil {
		edit.selector, _ = types.NewSelectorRegex(selector)
	}
	return edit
}

func newStaticTypeEdit(selector *types.Selector, kind, apiVersion string) identityEdit {
	edit := identityEdit{fields: identityType, targetKind: kind, targetAPIVersion: apiVersion}
	if selector != nil {
		edit.selector, _ = types.NewSelectorRegex(selector)
	}
	return edit
}

// JSON patches can copy generator data into metadata just like replacements.
// Static patch values already come from source and need no identity redaction.
func (r *Renderer) patchIdentityEdits(kust string, patch types.Patch) identityEdits {
	content := []byte(patch.Patch)
	if patch.Path != "" {
		var ok bool
		content, ok = r.Source(r.canonical(filepath.Join(filepath.Dir(kust), patch.Path)))
		if !ok {
			return identityEdits{{fields: identityAll}}
		}
	}
	if patch.Options != nil && patch.Options.AllowKindChange {
		if edits := strategicTypeEdits(patch.Target, content); len(edits) > 0 {
			return edits
		}
	}
	var ops []jsonPatchOperation
	if err := yaml.Unmarshal(content, &ops); err != nil {
		return nil
	}
	var edits identityEdits
	if edit, ok := staticJSONPatchTypeEdit(patch.Target, ops); ok {
		edits = append(edits, edit)
	}
	for _, op := range ops {
		if op.Op != "copy" && op.Op != "move" {
			continue
		}
		fields := identityAll
		if op.Path != "" && op.Path != "/" {
			fields = replacementIdentityFields([]string{strings.ReplaceAll(strings.TrimPrefix(op.Path, "/"), "/", ".")})
		}
		if fields != 0 {
			edits = append(edits, newIdentityEdit(patch.Target, fields))
		}
	}
	return edits
}

func strategicTypeEdits(selector *types.Selector, content []byte) identityEdits {
	dec := yamlv3.NewDecoder(bytes.NewReader(content))
	var edits identityEdits
	for {
		var d struct {
			Kind       string `yaml:"kind"`
			APIVersion string `yaml:"apiVersion"`
		}
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil
		}
		if d.Kind == "" {
			continue
		}
		target := selector
		if target == nil {
			group, version := resid.ParseGroupVersion(d.APIVersion)
			target = &types.Selector{ResId: resid.NewResId(resid.NewGvk(group, version, d.Kind), "")}
		}
		edit := newStaticTypeEdit(target, d.Kind, "")
		edit.matchHistorical = selector == nil
		edits = append(edits, edit)
	}
	return edits
}

func staticJSONPatchTypeEdit(selector *types.Selector, ops []jsonPatchOperation) (identityEdit, bool) {
	kind, apiVersion := "", ""
	for _, op := range ops {
		value, ok := op.Value.(string)
		if !ok || op.Op == "test" {
			continue
		}
		switch op.Path {
		case "/kind":
			kind = value
		case "/apiVersion":
			apiVersion = value
		}
	}
	if kind == "" && apiVersion == "" {
		return identityEdit{}, false
	}
	return newStaticTypeEdit(selector, kind, apiVersion), true
}

// Merge/replace generators can inherit hash settings from another level.
// Use a source fallback when those settings cannot be proved from the origin.
func (r *Renderer) generatorSettingsKnown(chain []string, kind string) bool {
	for _, path := range chain {
		if k, ok := r.Kustomization(path); ok {
			args := generatorArgs(k, kind)
			for i := range args {
				if args[i].Behavior != "" && args[i].Behavior != generatorCreate {
					return false
				}
			}
		}
	}
	return true
}
