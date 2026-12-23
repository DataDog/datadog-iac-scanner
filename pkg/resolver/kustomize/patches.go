package kustomize

import (
	"path/filepath"
	"slices"
	"strings"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
	kyamlutils "sigs.k8s.io/kustomize/kyaml/utils"
	"sigs.k8s.io/yaml"
)

// patchFields are the kustomization fields that patch objects or replace
// their values. They are identity-safe when keepsIdentity proves that none of
// their patches and replacements can change an object's kind, name,
// namespace or origin annotation, which document attribution keys on.
var patchFields = map[string]bool{"Patches": true, "PatchesStrategicMerge": true, "PatchesJson6902": true, "Replacements": true}

// keepsIdentity reports whether the patches and replacements of k provably
// keep the kind, name, namespace and origin annotation of every object, read
// as Kustomize reads them: inline, or from files the render served, relative
// to each directory k was loaded from. Whatever is not served or does not
// decode may change them. With wipes, a patches entry may also replace an
// object's annotations whole (see wipesAnnotations).
func (r *Renderer) keepsIdentity(dirs []string, k *types.Kustomization, wipes bool) bool {
	for _, dir := range dirs {
		if !r.patchesKeepIdentity(dir, k, wipes) || !r.mergePatchFilesKeepIdentity(dir, k) ||
			!r.jsonPatchesKeepIdentity(dir, k) || !r.replacementsKeepIdentity(dir, k) {
			return false
		}
	}
	return true
}

// patchesKeepIdentity checks the patches entries of k.
func (r *Renderer) patchesKeepIdentity(dir string, k *types.Kustomization, wipes bool) bool {
	for i := range k.Patches {
		p := &k.Patches[i]
		text, ok := r.patchText(dir, p.Path, strings.TrimSpace(p.Patch))
		if !ok || !patchKeepsIdentity(text, p.Options, wipes) {
			return false
		}
	}
	return true
}

// mergePatchFilesKeepIdentity checks the legacy patchesStrategicMerge entries
// of k, inline or files, as PatchStrategicMergeTransformer reads them.
func (r *Renderer) mergePatchFilesKeepIdentity(dir string, k *types.Kustomization) bool {
	for _, entry := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy kustomizations still declare patchesStrategicMerge
		text := string(entry)
		if !IsInlinePatch(text) {
			served, ok := r.servedFile(dir, text)
			if !ok {
				return false
			}
			text = served
		}
		patches, err := resourceFactory.SliceFromBytes([]byte(text))
		if err != nil || !mergePatchesKeepIdentity(patches) {
			return false
		}
	}
	return true
}

// jsonPatchesKeepIdentity checks the legacy patchesJson6902 entries of k.
func (r *Renderer) jsonPatchesKeepIdentity(dir string, k *types.Kustomization) bool {
	for i := range k.PatchesJson6902 { //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		p := &k.PatchesJson6902[i] //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		text, ok := r.patchText(dir, p.Path, p.Patch)
		if !ok {
			return false
		}
		ops, err := jsonPatchFromBytes(text)
		if err != nil || !opsKeepIdentity(ops, false) {
			return false
		}
	}
	return true
}

// replacementsKeepIdentity checks the replacements entries of k.
func (r *Renderer) replacementsKeepIdentity(dir string, k *types.Kustomization) bool {
	for i := range k.Replacements {
		replacements, ok := r.replacements(dir, &k.Replacements[i])
		if !ok {
			return false
		}
		for j := range replacements {
			if !replacementKeepsIdentity(&replacements[j]) {
				return false
			}
		}
	}
	return true
}

// patchText returns the patch at path, relative to dir, or the inline one.
func (r *Renderer) patchText(dir, path, inline string) (string, bool) {
	if path != "" {
		return r.servedFile(dir, path)
	}
	return inline, inline != ""
}

// servedFile returns the bytes of the file at path, relative to dir, as the
// render served them. Kustomize joins the path to the directory's real path,
// then reads it.
func (r *Renderer) servedFile(dir, path string) (string, bool) {
	content, ok := r.Source(r.canonical(filepath.Join(r.canonical(dir), filepath.FromSlash(path))))
	return string(content), ok
}

// patchKeepsIdentity reads a patches entry as PatchTransformer does: a
// strategic merge patch when it decodes as resources, a JSON 6902 patch
// otherwise. A strategic merge patch cannot change an object's kind or name
// unless its options allow it, nor ever its namespace: resource.ApplySmPatch
// restores them. One that is both does not render. With wipes, a JSON 6902
// patch may replace the annotations whole (see wipesAnnotations).
func patchKeepsIdentity(text string, options *types.PatchArgs, wipes bool) bool {
	if merge, err := resourceFactory.SliceFromBytes([]byte(text)); err == nil {
		if options != nil && (options.AllowNameChange || options.AllowKindChange) {
			return false
		}
		return mergePatchesKeepIdentity(merge)
	}
	ops, err := jsonPatchFromBytes(text)
	return err == nil && opsKeepIdentity(ops, wipes)
}

// jsonPatchFromBytes decodes a JSON 6902 patch as Kustomize does: YAML is
// converted to JSON unless the text starts as a JSON array.
func jsonPatchFromBytes(text string) (jsonpatch.Patch, error) {
	ops := []byte(text)
	if len(ops) > 0 && ops[0] != '[' {
		converted, err := yaml.YAMLToJSON(ops)
		if err != nil {
			return nil, err
		}
		ops = converted
	}
	return jsonpatch.DecodePatch(ops)
}

// mergePatchesKeepIdentity reports whether strategic merge patches keep the
// origin annotation too, and leave Kustomize's own build annotations alone:
// none sets one, and none carries a directive or a null that can drop it. That is any directive or null within metadata, and any
// directive at the top level but $patch: delete, which removes the object
// whole. Kustomize refuses a null metadata.
func mergePatchesKeepIdentity(patches []*resource.Resource) bool {
	for _, p := range patches {
		for key := range p.GetAnnotations() {
			if steersIdentity(key) {
				return false
			}
		}
		m, err := p.Map()
		if err != nil {
			return false
		}
		for key, value := range m {
			if strings.HasPrefix(key, "$") && (key != "$patch" || value != "delete") {
				return false
			}
		}
		if holdsDirective(m["metadata"]) {
			return false
		}
	}
	return true
}

// holdsDirective reports whether v holds a strategic merge directive key, or
// a null, which deletes what it merges into.
func holdsDirective(v interface{}) bool {
	switch v := v.(type) {
	case map[string]interface{}:
		for key, value := range v {
			if strings.HasPrefix(key, "$") || value == nil || holdsDirective(value) {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if holdsDirective(item) {
				return true
			}
		}
	}
	return false
}

// steersIdentity reports whether an annotation is the origin, or one of the
// build annotations Kustomize reads from an object or a patch to rename it:
// allowNameChange, allowKindChange, needsHashSuffix, prefixes, suffixes,
// previousNames and the others of its internal domain.
func steersIdentity(annotation string) bool {
	return annotation == originAnnotation || strings.HasPrefix(annotation, konfig.ConfigAnnoDomain+"/")
}

// identityPointers are the JSON pointer paths, as token lists, whose writing
// can change an object's kind, name, namespace or origin annotation: those
// fields and every object holding one, and its apiVersion, by which later
// patches select it. Writing an annotation that
// steersIdentity can too.
var identityPointers = [][]string{
	{}, {apiVersionField}, {kindField}, {metadataField}, {metadataField, "name"}, {metadataField, "namespace"}, annotationsPointer,
}

// annotationsPointer is the JSON pointer path, as a token list, of an
// object's annotations.
var annotationsPointer = []string{"metadata", "annotations"}

// opsKeepIdentity reports whether no operation of a JSON 6902 patch writes,
// or moves away, one of identityPointers: a test or a copy only reads it.
// With wipes, an operation that wipesAnnotations is let through.
func opsKeepIdentity(ops jsonpatch.Patch, wipes bool) bool {
	for _, op := range ops {
		if path, err := op.Path(); err == nil && op.Kind() != opTest && writesIdentity(path) &&
			(!wipes || !wipesAnnotations(op)) {
			return false
		}
		if from, err := op.From(); err == nil && op.Kind() == opMove && writesIdentity(from) {
			return false
		}
	}
	return true
}

// wipesAnnotations reports whether a JSON 6902 operation adds or replaces an
// object's annotations whole with a map that sets no annotation that
// steersIdentity. It drops the origin and Kustomize's build annotations of
// what it patches: Kustomize then gives that object the patch transformer's
// origin, which no generator entry matches, and forgets the names it had
// before, which matters only where something renamed it first (see
// wipedMode).
func wipesAnnotations(op jsonpatch.Operation) bool {
	path, err := op.Path()
	if err != nil || op.Kind() != opAdd && op.Kind() != opReplace || !slices.Equal(pointerTokens(path), annotationsPointer) {
		return false
	}
	value, err := op.ValueInterface()
	annotations, ok := value.(map[string]interface{})
	if err != nil || !ok {
		return false
	}
	for key := range annotations {
		if steersIdentity(key) {
			return false
		}
	}
	return true
}

// writesIdentity reports whether the JSON pointer path is one of
// identityPointers or an annotation that steersIdentity, split as the JSON
// patch library Kustomize uses splits it: its first segment is dropped,
// whether the path starts with a slash or not, and each token is decoded as
// RFC 6901 says.
func writesIdentity(path string) bool {
	tokens := pointerTokens(path)
	for _, identity := range identityPointers {
		if slices.Equal(tokens, identity) {
			return true
		}
	}
	return len(tokens) == 3 && slices.Equal(tokens[:2], annotationsPointer) && steersIdentity(tokens[2])
}

// pointerTokens splits a JSON pointer path as the JSON patch library
// Kustomize uses splits it: see writesIdentity.
func pointerTokens(path string) []string {
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	tokens := strings.Split(path, "/")[1:]
	for i := range tokens {
		tokens[i] = unescape.Replace(tokens[i])
	}
	return tokens
}

// replacements returns the replacements of a replacements entry as
// ReplacementTransformer reads them: inline, or from a file holding a list or
// a single one.
func (r *Renderer) replacements(dir string, field *types.ReplacementField) ([]types.Replacement, bool) {
	if field.Path == "" {
		return []types.Replacement{field.Replacement}, true
	}
	content, ok := r.servedFile(dir, field.Path)
	if !ok {
		return nil, false
	}
	return decodeReplacements([]byte(content))
}

// decodeReplacements decodes a replacements file as ReplacementTransformer
// does: a list, or a single one.
func decodeReplacements(content []byte) ([]types.Replacement, bool) {
	var shape interface{}
	if yaml.Unmarshal(content, &shape) != nil {
		return nil, false
	}
	switch shape.(type) {
	case []interface{}:
		var list []types.Replacement
		if yaml.Unmarshal(content, &list) != nil {
			return nil, false
		}
		return list, true
	case map[string]interface{}:
		var one types.Replacement
		if yaml.Unmarshal(content, &one) != nil {
			return nil, false
		}
		return []types.Replacement{one}, true
	}
	return nil, false
}

// replacementKeepsIdentity reports whether no target of a replacement writes
// an object's apiVersion, kind, name, namespace or annotations. A target without field
// paths writes metadata.name, Kustomize's default.
func replacementKeepsIdentity(rep *types.Replacement) bool {
	for _, target := range rep.Targets {
		if target == nil || len(target.FieldPaths) == 0 {
			return false
		}
		for _, fieldPath := range target.FieldPaths {
			if fieldPathWritesIdentity(fieldPath) {
				return false
			}
		}
	}
	return true
}

// fieldPathWritesIdentity reports whether a replacement field path, split as
// Kustomize splits it, starts at apiVersion or kind, by which later
// replacements select the object, at metadata or its name, namespace or
// annotations, or at a wildcard. One annotation, named, is written alone, as
// a JSON patch writes it (writesIdentity): only one that steersIdentity can.
func fieldPathWritesIdentity(fieldPath string) bool {
	parts := kyamlutils.SmarterPathSplitter(fieldPath, ".")
	for i := range parts {
		parts[i] = strings.Trim(parts[i], "[]")
	}
	if len(parts) == 0 {
		return true
	}
	switch parts[0] {
	case apiVersionField, kindField, "*":
		return true
	case metadataField:
		if len(parts) == 3 && slices.Equal(parts[:2], annotationsPointer) {
			return parts[2] == "*" || steersIdentity(parts[2])
		}
		return len(parts) == 1 || parts[1] == "name" || parts[1] == "namespace" || parts[1] == "annotations" || parts[1] == "*"
	}
	return false
}
