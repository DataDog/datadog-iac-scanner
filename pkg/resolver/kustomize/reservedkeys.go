package kustomize

import (
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"sigs.k8s.io/kustomize/api/types"
	kyamlutils "sigs.k8s.io/kustomize/kyaml/utils"
	"sigs.k8s.io/yaml"
)

// kustomizeKeysRefusal reports whether k, loaded from dir, may write one of
// Kustomize's annotations (kustomizeKey) on an object after Kustomize loaded
// it. Kustomize sets the origin of an object it reads from a file over
// whatever the file says, but a generator keeps the origin its options set,
// and every transformer may overwrite it afterwards: with the annotations and
// labels it adds, as field specs or configurations may put labels into the
// annotations, with its patches and replacements, or at a path its field specs
// name. Mapping reads the origin as the object's source file, and the
// suppressions of that file apply to the object, so such a root is left to the
// raw scan. A file that does not exist fails the render instead; one that does
// not decode may write anything. Vars substitute their references in the
// fields varReference names, the annotations among them by default, and the
// origin holds a resources or components entry as written: an entry that may
// reference a var may point the origin anywhere. It returns why
// (skipVarInResourcePath or skipReservedKeyWrite), empty when k writes none.
func kustomizeKeysRefusal(dir string, k *types.Kustomization, read func(string) ([]byte, error)) string {
	if slices.ContainsFunc(slices.Concat(k.Resources, k.Components), referencesVar) {
		return skipVarInResourcePath
	}
	in := kustomizationInputs{dir: dir, read: read}
	if slices.ContainsFunc(addedKeys(k), kustomizeKey) || in.patchesWrite(k) || in.replacementsWrite(k) ||
		in.configurationsWrite(k) {
		return skipReservedKeyWrite
	}
	return ""
}

// referencesVar reports whether a kustomization entry holds the start of a
// var reference, $(NAME). FixKustomization has moved bases into resources.
func referencesVar(entry string) bool {
	return strings.Contains(entry, "$(")
}

// kustomizationInputs reads the files a kustomization in dir names.
type kustomizationInputs struct {
	dir  string
	read func(string) ([]byte, error)
}

// writes reports whether decode reports a write for the inline content, or
// for the file at path, relative to dir, when path is set. A file that cannot
// be read may write anything; one that does not exist writes nothing.
func (in kustomizationInputs) writes(path, inline string, decode func([]byte) bool) bool {
	if path == "" {
		return decode([]byte(inline))
	}
	content, err := in.read(filepath.Join(in.dir, filepath.FromSlash(path)))
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return decode(content)
}

// patchesWrite checks the patches of k, and its legacy strategic merge and
// JSON 6902 ones, as their transformers read them.
func (in kustomizationInputs) patchesWrite(k *types.Kustomization) bool {
	for i := range k.Patches {
		if in.writes(k.Patches[i].Path, k.Patches[i].Patch, patchWritesKustomizeKeys) {
			return true
		}
	}
	for i := range k.PatchesJson6902 { //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		p := &k.PatchesJson6902[i] //nolint:staticcheck // legacy kustomizations still declare patchesJson6902
		if in.writes(p.Path, p.Patch, jsonPatchWritesKustomizeKeys) {
			return true
		}
	}
	for _, entry := range k.PatchesStrategicMerge { //nolint:staticcheck // legacy kustomizations still declare patchesStrategicMerge
		text, path := string(entry), ""
		if !IsInlinePatch(text) {
			text, path = "", text
		}
		if in.writes(path, text, mergePatchWritesKustomizeKeys) {
			return true
		}
	}
	return false
}

// replacementsWrite checks the replacements of k, inline or files.
func (in kustomizationInputs) replacementsWrite(k *types.Kustomization) bool {
	decode := func(content []byte) bool {
		replacements, ok := decodeReplacements(content)
		return !ok || slices.ContainsFunc(replacements, replacementWritesKustomizeKeys)
	}
	for i := range k.Replacements {
		field := &k.Replacements[i]
		if field.Path == "" && replacementWritesKustomizeKeys(field.Replacement) ||
			field.Path != "" && in.writes(field.Path, "", decode) {
			return true
		}
	}
	return false
}

// configurationsWrite checks the transformer configuration files of k.
func (in kustomizationInputs) configurationsWrite(k *types.Kustomization) bool {
	decode := func(content []byte) bool {
		var config any
		return yaml.Unmarshal(content, &config) != nil || fieldSpecsWriteKustomizeKeys(config)
	}
	return slices.ContainsFunc(k.Configurations, func(path string) bool { return in.writes(path, "", decode) })
}

// addedKeys are the annotations and labels k adds to objects, generated ones
// included.
func addedKeys(k *types.Kustomization) []string {
	keys := slices.Concat(slices.Collect(maps.Keys(k.CommonAnnotations)),
		slices.Collect(maps.Keys(k.CommonLabels))) //nolint:staticcheck // legacy kustomizations still declare commonLabels
	for i := range k.Labels {
		keys = slices.AppendSeq(keys, maps.Keys(k.Labels[i].Pairs))
	}
	options := func(o *types.GeneratorOptions) {
		if o != nil {
			keys = slices.AppendSeq(keys, maps.Keys(o.Annotations))
		}
	}
	options(k.GeneratorOptions)
	for i := range k.ConfigMapGenerator {
		options(k.ConfigMapGenerator[i].Options)
	}
	for i := range k.SecretGenerator {
		options(k.SecretGenerator[i].Options)
	}
	return keys
}

// patchWritesKustomizeKeys reads a patches entry as PatchTransformer does (see
// patchKeepsIdentity); one that is neither patch may write anything.
func patchWritesKustomizeKeys(content []byte) bool {
	if _, err := resourceFactory.SliceFromBytes(content); err == nil {
		return mergePatchWritesKustomizeKeys(content)
	}
	return jsonPatchWritesKustomizeKeys(content)
}

// mergePatchWritesKustomizeKeys reports whether strategic merge patches set
// one of Kustomize's annotations, or do not decode. Metadata or annotations
// that are not a map count: GetAnnotations panics on them, and the planner
// runs outside the render's recovery.
func mergePatchWritesKustomizeKeys(content []byte) bool {
	patches, err := resourceFactory.SliceFromBytes(content)
	if err != nil {
		return true
	}
	for _, p := range patches {
		m, err := p.Map()
		if err != nil {
			return true
		}
		var annotations any
		switch metadata := m[metadataField].(type) {
		case nil:
		case map[string]any:
			annotations = metadata["annotations"]
		default:
			return true
		}
		switch annotations := annotations.(type) {
		case nil:
		case map[string]any:
			if slices.ContainsFunc(slices.Collect(maps.Keys(annotations)), kustomizeKey) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// jsonPatchWritesKustomizeKeys reports whether an operation of a JSON 6902
// patch writes one of Kustomize's annotations, or whether the patch does not
// decode. A test reads and a removal deletes; a value added at the object, its
// metadata or its annotations writes the annotations it holds, and a copy or a
// move there writes any.
func jsonPatchWritesKustomizeKeys(content []byte) bool {
	ops, err := jsonPatchFromBytes(string(content))
	if err != nil {
		return true
	}
	for _, op := range ops {
		if op.Kind() == opTest || op.Kind() == opRemove {
			continue
		}
		path, err := op.Path()
		if err != nil {
			return true
		}
		tokens := pointerTokens(path)
		if !writesKustomizeAnnotation(tokens, false) {
			continue
		}
		if len(tokens) <= len(annotationsPointer) && (op.Kind() == opAdd || op.Kind() == opReplace) {
			if value, err := op.ValueInterface(); err == nil && !holdsKustomizeKey(value, annotationsPointer[len(tokens):]) {
				continue
			}
		}
		return true
	}
	return false
}

// holdsKustomizeKey reports whether the map at path in v has one of
// Kustomize's annotations as a key.
func holdsKustomizeKey(v any, path []string) bool {
	for _, key := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		v = m[key]
	}
	m, ok := v.(map[string]any)
	return ok && slices.ContainsFunc(slices.Collect(maps.Keys(m)), kustomizeKey)
}

// replacementWritesKustomizeKeys reports whether a target field path of a
// replacement, split as Kustomize splits it, writes the object, its metadata,
// its annotations or one of Kustomize's. A target without field paths writes
// metadata.name.
func replacementWritesKustomizeKeys(rep types.Replacement) bool {
	for _, target := range rep.Targets {
		if target == nil {
			continue
		}
		for _, fieldPath := range target.FieldPaths {
			parts := kyamlutils.SmarterPathSplitter(fieldPath, ".")
			for i := range parts {
				parts[i] = strings.Trim(parts[i], "[]")
			}
			if writesKustomizeAnnotation(parts, false) {
				return true
			}
		}
	}
	return false
}

// fieldSpecsWriteKustomizeKeys reports whether a decoded transformer
// configuration or builtin transformer holds a field spec whose path, split as
// Kustomize splits it, is the object, its metadata or one of Kustomize's
// annotations. Its annotations are a map, which a transformer writing a value
// replaces or refuses, and to which the label and annotation transformers add
// their keys, which addedKeys and transformerConfigRefusal check. Any key named
// path counts, in any case, as Kustomize decodes keys.
func fieldSpecsWriteKustomizeKeys(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, child := range v {
			if path, ok := child.(string); ok && strings.EqualFold(key, "path") && fieldSpecWritesKustomizeKeys(path) {
				return true
			}
			if fieldSpecsWriteKustomizeKeys(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, fieldSpecsWriteKustomizeKeys)
	}
	return false
}

// fieldSpecWritesKustomizeKeys reports whether a field spec path, split as
// Kustomize splits it, is the object, its metadata or one of Kustomize's
// annotations (see fieldSpecsWriteKustomizeKeys).
func fieldSpecWritesKustomizeKeys(path string) bool {
	tokens := kyamlutils.PathSplitter(path, "/")
	for i := range tokens {
		tokens[i] = strings.TrimSuffix(tokens[i], "[]")
	}
	return writesKustomizeAnnotation(tokens, true)
}

// writesKustomizeAnnotation reports whether a field path, as tokens, is the
// object, its metadata, its annotations unless annotationsMap, or one of
// Kustomize's annotations; a wildcard token matches any.
func writesKustomizeAnnotation(tokens []string, annotationsMap bool) bool {
	is := func(i int, name string) bool { return tokens[i] == name || tokens[i] == "*" }
	switch {
	case len(tokens) == 0:
		return true
	case !is(0, metadataField):
		return false
	case len(tokens) == 1:
		return true
	case !is(1, "annotations"):
		return false
	case len(tokens) == 2:
		return !annotationsMap
	}
	return tokens[2] == "*" || kustomizeKey(tokens[2])
}
