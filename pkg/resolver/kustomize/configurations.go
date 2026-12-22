package kustomize

import (
	"path/filepath"
	"strings"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
	"sigs.k8s.io/kustomize/kyaml/utils"
	"sigs.k8s.io/yaml"
)

// identityPaths are the field spec paths under which a transformer
// configuration writes an object's kind, name or namespace, whole or in part.
var identityPaths = map[string]bool{"": true, kindField: true, metadataField: true,
	metadataField + "/name": true, metadataField + "/namespace": true}

// annotationsPath is the field spec path of an object's annotations.
const annotationsPath = metadataField + "/annotations"

// mapSections are the configuration sections whose field specs receive a map
// of keys, which may hold the origin: labels and annotations.
var mapSections = map[string]bool{"commonLabels": true, "labels": true, "templateLabels": true, "commonAnnotations": true}

// configurationsField is the kustomization field of the transformer
// configurations.
const configurationsField = "Configurations"

// varReferenceSection is the configuration section whose field specs only
// variables write.
const varReferenceSection = "varReference"

// fieldSpec is a field a transformer configuration names: the kind it
// applies to, every kind when empty, and its path as Kustomize walks it.
type fieldSpec struct {
	section, kind, path string
}

// transformerConfig is a transformer configuration file as Kustomize decodes
// one: strictly, with keys matched in any case. Kustomize's own type is
// internal.
type transformerConfig struct {
	NamePrefix        types.FsSlice `json:"namePrefix,omitempty"`
	NameSuffix        types.FsSlice `json:"nameSuffix,omitempty"`
	NameSpace         types.FsSlice `json:"namespace,omitempty"`
	CommonLabels      types.FsSlice `json:"commonLabels,omitempty"`
	Labels            types.FsSlice `json:"labels,omitempty"`
	TemplateLabels    types.FsSlice `json:"templateLabels,omitempty"`
	CommonAnnotations types.FsSlice `json:"commonAnnotations,omitempty"`
	NameReference     []struct {
		resid.Gvk `json:",inline,omitempty"`
		Referrers types.FsSlice `json:"fieldSpecs,omitempty"`
	} `json:"nameReference,omitempty"`
	VarReference types.FsSlice `json:"varReference,omitempty"`
	Images       types.FsSlice `json:"images,omitempty"`
	Replicas     types.FsSlice `json:"replicas,omitempty"`
}

// configurationSpecs returns the field specs of the transformer configuration
// files of a kustomization loaded from dirs, and false when one is not served
// or does not decode, which may name any field.
func (r *Renderer) configurationSpecs(dirs, files []string) ([]fieldSpec, bool) {
	var specs []fieldSpec
	for _, dir := range dirs {
		for _, f := range files {
			content, ok := r.Source(filepath.Join(dir, f))
			var c transformerConfig
			if !ok || yaml.UnmarshalStrict(content, &c) != nil {
				return nil, false
			}
			for _, sec := range []struct {
				name  string
				specs types.FsSlice
			}{{"namePrefix", c.NamePrefix}, {"nameSuffix", c.NameSuffix}, {"namespace", c.NameSpace},
				{"commonLabels", c.CommonLabels}, {"labels", c.Labels}, {"templateLabels", c.TemplateLabels},
				{"commonAnnotations", c.CommonAnnotations}, {varReferenceSection, c.VarReference},
				{"images", c.Images}, {"replicas", c.Replicas}} {
				specs = appendFieldSpecs(specs, sec.name, sec.specs)
			}
			for _, ref := range c.NameReference {
				specs = appendFieldSpecs(specs, "nameReference", ref.Referrers)
			}
		}
	}
	return specs, true
}

// appendFieldSpecs appends the field specs of a configuration section.
func appendFieldSpecs(specs []fieldSpec, section string, fss types.FsSlice) []fieldSpec {
	for _, fs := range fss {
		specs = append(specs, fieldSpec{section: section, kind: fs.Kind, path: fieldPath(fs.Path)})
	}
	return specs
}

// fieldPath is a field spec path as Kustomize walks it: split on the slashes
// not escaped, a leading one dropped, each segment without its sequence hint.
func fieldPath(path string) string {
	segments := utils.PathSplitter(path, "/")
	for i, s := range segments {
		segments[i] = strings.TrimSuffix(s, "[]")
	}
	return strings.Join(segments, "/")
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
		if s.writesIdentity() {
			return false
		}
	}
	return true
}

// configurationRenames returns the kinds of the objects whose name or
// namespace the transformer configurations of k, loaded from dirs, may write:
// a field spec writes only in the objects of its kind. "" stands for every
// kind, also when a field spec may write a kind, which changes what an object
// is. ok is false when a configuration cannot be read.
func (r *Renderer) configurationRenames(dirs []string, k *types.Kustomization) (kinds map[string]bool, ok bool) {
	specs, ok := r.configurationSpecs(dirs, k.Configurations)
	if !ok {
		return nil, false
	}
	kinds = map[string]bool{}
	for _, s := range specs {
		switch {
		case s.path == "" || s.path == kindField:
			kinds[""] = true
		case s.writesIdentity():
			kinds[s.kind] = true
		}
	}
	return kinds, true
}

// writesIdentity reports whether a field spec may write an object's identity:
// its path is one of identityPaths or an annotation that steersIdentity, or
// it adds a map to the annotations, which may set the origin by which the
// object is mapped. Other sections only write values already there.
func (s fieldSpec) writesIdentity() bool {
	key, annotation := strings.CutPrefix(s.path, annotationsPath+"/")
	return identityPaths[s.path] || annotation && steersIdentity(key) || mapSections[s.section] && s.path == annotationsPath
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
