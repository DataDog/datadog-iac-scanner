package kustomize

import (
	"path/filepath"
	"strings"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

// identityPaths are the field spec paths under which a transformer
// configuration writes an object's kind, name or namespace, whole or in part.
var identityPaths = map[string]bool{"": true, kindField: true, metadataField: true,
	metadataField + "/name": true, metadataField + "/namespace": true}

// configurationsField is the kustomization field of the transformer
// configurations.
const configurationsField = "Configurations"

// varReferenceSection is the configuration section whose field specs only
// variables write.
const varReferenceSection = "varReference"

// fieldSpec is a field a transformer configuration names: the kind it
// applies to, every kind when empty, and its path.
type fieldSpec struct {
	section, kind, path string
}

// configurationSpecs returns the field specs of the transformer configuration
// files of a kustomization loaded from dirs, and false when one is not served
// or does not decode, which may name any field.
func (r *Renderer) configurationSpecs(dirs, files []string) ([]fieldSpec, bool) {
	var specs []fieldSpec
	for _, dir := range dirs {
		for _, f := range files {
			content, ok := r.Source(filepath.Join(dir, f))
			var config map[string]any
			if !ok || yaml.Unmarshal(content, &config) != nil {
				return nil, false
			}
			for section, v := range config {
				specs = collectFieldSpecs(section, v, specs)
			}
		}
	}
	return specs, true
}

// collectFieldSpecs appends the field specs held in v, a section of a
// decoded configuration: every map that names a path.
func collectFieldSpecs(section string, v any, specs []fieldSpec) []fieldSpec {
	switch v := v.(type) {
	case map[string]any:
		if path, ok := v["path"].(string); ok {
			kind, _ := v["kind"].(string)
			specs = append(specs, fieldSpec{section: section, kind: kind, path: strings.Trim(path, "/")})
		}
		for _, child := range v {
			specs = collectFieldSpecs(section, child, specs)
		}
	case []any:
		for _, child := range v {
			specs = collectFieldSpecs(section, child, specs)
		}
	}
	return specs
}

// configurationsKeepIdentity reports whether the transformer configurations
// of k, loaded from dirs, provably write no kind, name or namespace: a
// configuration only adds fields for Kustomize's transformers to write, and
// those fields are reported apart, by configuredKinds.
func (r *Renderer) configurationsKeepIdentity(dirs []string, k *types.Kustomization) bool {
	specs, ok := r.configurationSpecs(dirs, k.Configurations)
	if !ok {
		return false
	}
	for _, s := range specs {
		if identityPaths[s.path] {
			return false
		}
	}
	return true
}

// configuredKinds returns the kinds of the objects in which a transformer
// configuration of a kustomization the render read names a field, "" for
// every kind. Kustomize merges every configuration into the transformers of
// the kustomizations above, so a configuration may write in any object of the
// render. Variable references count only when a kustomization declares
// variables.
func (r *Renderer) configuredKinds(reads []string, loadedDirs map[string][]string) map[string]bool {
	var specs []fieldSpec
	vars := false
	for _, p := range reads {
		r.cache.mu.Lock()
		_, decoded := r.cache.kusts[p]
		r.cache.mu.Unlock()
		if !decoded && !IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		k, ok := r.Kustomization(p)
		if !ok {
			return map[string]bool{"": true}
		}
		vars = vars || len(k.Vars) > 0 //nolint:staticcheck // legacy vars still render
		s, ok := r.configurationSpecs(kustomizationDirs(p, loadedDirs), k.Configurations)
		if !ok {
			return map[string]bool{"": true}
		}
		specs = append(specs, s...)
	}
	kinds := map[string]bool{}
	for _, s := range specs {
		if s.section != varReferenceSection || vars {
			kinds[s.kind] = true
		}
	}
	return kinds
}
