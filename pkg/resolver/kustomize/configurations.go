package kustomize

import (
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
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

// configurationsField is the kustomization field of the transformer
// configurations.
const configurationsField = "Configurations"

// varReferenceSection is the configuration section whose field specs only
// variables write.
const varReferenceSection = "varReference"

// fieldSpec is a field a transformer configuration names: the kind it
// applies to, every kind when empty, and its path as Kustomize walks it, as
// segments and joined. A segment may hold a slash that was escaped.
type fieldSpec struct {
	section, kind, path string
	segments            []string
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
		segments := fieldSegments(fs.Path)
		specs = append(specs, fieldSpec{section: section, kind: fs.Kind, path: strings.Join(segments, "/"), segments: segments})
	}
	return specs
}

// fieldSegments are the segments of a field spec path as Kustomize walks
// it: split on the slashes not escaped, a leading one dropped, each segment
// without its sequence hint.
func fieldSegments(path string) []string {
	segments := utils.PathSplitter(path, "/")
	for i, s := range segments {
		segments[i] = strings.TrimSuffix(s, "[]")
	}
	return segments
}

// configurationsKeepIdentity reports whether the transformer configurations
// of k, loaded from dirs, provably write no kind, name or namespace: a
// configuration only adds fields for Kustomize's transformers to write, and
// those fields are reported apart, by configuredWriters.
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
// its label or annotation section adds a map to the annotations, which may
// set the origin by which the object is mapped. Other sections only write
// values already there.
func (s fieldSpec) writesIdentity() bool {
	key, annotation := strings.CutPrefix(s.path, annotationsPath+"/")
	return identityPaths[s.path] || annotation && steersIdentity(key) || sectionWriters[s.section].Metadata && s.path == annotationsPath
}

// sectionWriters are the configuration sections whose field specs the
// label, annotation, image and replica transformers write, and the flag of
// the kustomization field each stands for. Every other section, a name
// reference, a namespace or a prefix among them, may write what no flag
// covers.
var sectionWriters = map[string]model.KustomizeWriters{
	"commonLabels": {Metadata: true}, "labels": {Metadata: true}, "templateLabels": {Metadata: true},
	"commonAnnotations": {Metadata: true}, "images": {Images: true}, "replicas": {Replicas: true},
}

// configuredWriters returns what a transformer configuration of a
// kustomization the render read may write in the objects of each kind, ""
// for every kind: what the flag of its section writes at its path when the
// flag covers it (specWriters), else Any. Kustomize merges every configuration into the transformers of
// the kustomizations above, so a configuration may write in any object of the
// render. Variable references count only when a kustomization declares
// variables.
func (r *Renderer) configuredWriters(reads []string, loadedDirs map[string][]string) map[string]model.KustomizeWriters {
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
			return map[string]model.KustomizeWriters{"": {Any: true}}
		}
		vars = vars || len(k.Vars) > 0 //nolint:staticcheck // legacy vars still render
		s, ok := r.configurationSpecs(kustomizationDirs(p, loadedDirs), k.Configurations)
		if !ok {
			return map[string]model.KustomizeWriters{"": {Any: true}}
		}
		specs = append(specs, s...)
	}
	writers := map[string]model.KustomizeWriters{}
	for _, s := range specs {
		if s.section == varReferenceSection && !vars {
			continue
		}
		flag, ok := sectionWriters[s.section]
		if ok {
			flag, ok = specWriters(flag, s.segments)
		}
		if !ok {
			flag = model.KustomizeWriters{Any: true}
		}
		writers[s.kind] = orWriters(writers[s.kind], flag)
	}
	return writers
}

// configuredFor is what the transformer configurations of the render may
// write in an object of kind: see configuredWriters.
func (g *loadGraph) configuredFor(kind string) model.KustomizeWriters {
	return orWriters(g.configured[""], g.configured[kind])
}

// orWriters returns the writers of a and b together.
func orWriters(a, b model.KustomizeWriters) model.KustomizeWriters {
	return model.KustomizeWriters{Any: a.Any || b.Any, Images: a.Images || b.Images, Replicas: a.Replicas || b.Replicas,
		Names: a.Names || b.Names, Namespaces: a.Namespaces || b.Namespaces, Metadata: a.Metadata || b.Metadata}
}
