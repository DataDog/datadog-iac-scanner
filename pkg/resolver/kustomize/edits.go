package kustomize

import (
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"

	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

// Edits are what an Argo CD Application or a Flux Kustomization changes in the
// kustomization of the directory it deploys before building it: both tools
// amend that kustomization (Argo CD with `kustomize edit set ...`, Flux's
// kustomize-controller by filling the fields of the one it builds) and build
// the result. Rendering a deployed directory is therefore rendering its
// kustomization with these edits applied, so a finding is about what is
// deployed, at the place of the source file that defines it.
type Edits struct {
	NamePrefix, NameSuffix, Namespace string
	CommonLabels, CommonAnnotations   map[string]string
	// LabelsWithoutSelector are labels added to the objects but not to the
	// selectors that point at them.
	LabelsWithoutSelector map[string]string
	// TemplateLabels are labels added to the objects and to the pod templates
	// they hold, but not to the selectors that point at them.
	TemplateLabels map[string]string
	// ObjectAnnotations are annotations added to the metadata of the objects
	// alone, where CommonAnnotations reaches the templates they hold too.
	ObjectAnnotations map[string]string
	Images            []types.Image
	Replicas          []types.Replica
	Patches           []types.Patch
	// StrategicMergePatches and JSON6902Patches are the legacy patch fields,
	// which the build applies in their own stages, apart from Patches.
	StrategicMergePatches []types.PatchStrategicMerge
	JSON6902Patches       []types.Patch
	Components            []string
	// ignoreMissingComponents says a component that is absent is left out
	// rather than failing the build; see withoutMissingComponents.
	ignoreMissingComponents bool
}

// IsZero reports whether the edits change nothing.
func (e *Edits) IsZero() bool {
	return e.NamePrefix == "" && e.NameSuffix == "" && e.Namespace == "" &&
		len(e.CommonLabels) == 0 && len(e.CommonAnnotations) == 0 && len(e.LabelsWithoutSelector) == 0 &&
		len(e.TemplateLabels) == 0 && len(e.ObjectAnnotations) == 0 &&
		len(e.Images) == 0 && len(e.Replicas) == 0 && len(e.Patches) == 0 &&
		len(e.StrategicMergePatches) == 0 && len(e.JSON6902Patches) == 0 &&
		len(e.Components) == 0
}

// Key identifies the edits, so two declarations that change a directory the
// same way render it once.
func (e *Edits) Key() string {
	b, err := yaml.Marshal(e)
	if err != nil {
		return ""
	}
	return string(b)
}

// apply returns k with the edits applied, leaving k itself untouched. A name
// prefix, suffix or namespace replaces the kustomization's own, as `kustomize
// edit set` does; labels and annotations merge, an image or replica count for
// a name already listed replaces that entry, and patches and components are
// appended, so they apply after the kustomization's own.
func (e *Edits) apply(k *types.Kustomization) *types.Kustomization {
	out := *k
	if e.NamePrefix != "" {
		out.NamePrefix = e.NamePrefix
	}
	if e.NameSuffix != "" {
		out.NameSuffix = e.NameSuffix
	}
	if e.Namespace != "" {
		out.Namespace = e.Namespace
	}
	out.CommonAnnotations = mergeMaps(k.CommonAnnotations, e.CommonAnnotations)
	// commonLabels is deprecated for labels that reach selectors.
	out.Labels = slices.Clone(k.Labels)
	if len(e.CommonLabels) > 0 {
		out.Labels = append(out.Labels, types.Label{Pairs: maps.Clone(e.CommonLabels), IncludeSelectors: true})
	}
	if len(e.LabelsWithoutSelector) > 0 {
		out.Labels = append(out.Labels, types.Label{Pairs: maps.Clone(e.LabelsWithoutSelector)})
	}
	if len(e.TemplateLabels) > 0 {
		out.Labels = append(out.Labels, types.Label{Pairs: maps.Clone(e.TemplateLabels), IncludeTemplates: true})
	}
	out.Images = mergeImages(k.Images, e.Images)
	out.Replicas = setByName(k.Replicas, e.Replicas, func(r types.Replica) string { return r.Name })
	out.Patches = append(slices.Clone(k.Patches), e.Patches...)
	//nolint:staticcheck // the legacy fields the build still reads
	out.PatchesStrategicMerge = append(slices.Clone(k.PatchesStrategicMerge), e.StrategicMergePatches...)
	//nolint:staticcheck // the legacy fields the build still reads
	out.PatchesJson6902 = append(slices.Clone(k.PatchesJson6902), e.JSON6902Patches...)
	out.Components = append(slices.Clone(k.Components), e.Components...)
	return &out
}

// mergeMaps returns base overlaid with over, never sharing base's storage.
func mergeMaps(base, over map[string]string) map[string]string {
	if len(base) == 0 && len(over) == 0 {
		return base
	}
	out := maps.Clone(base)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, over)
	return out
}

// setByName returns base with each entry of set replacing the one of the same
// name, or appended when there is none.
func setByName[T any](base, set []T, name func(T) string) []T {
	out := slices.Clone(base)
	for _, s := range set {
		if i := slices.IndexFunc(out, func(b T) bool { return name(b) == name(s) }); i >= 0 {
			out[i] = s
			continue
		}
		out = append(out, s)
	}
	return out
}

// annotateObjects adds the annotations that belong to the objects alone to
// each object of a finished build, as Flux does once it has built: no
// transformer of the build can add them to an object's metadata only.
func (e *Edits) annotateObjects(m resmap.ResMap) error {
	for _, rs := range m.Resources() {
		if err := rs.SetAnnotations(mergeMaps(rs.GetAnnotations(), e.ObjectAnnotations)); err != nil {
			return err
		}
	}
	return nil
}

// mergeImages returns base with each image of set applied to the entry of the
// same name, field by field as `kustomize edit set image` does: a new name, tag
// or digest replaces that field alone, and a tag and a digest exclude one
// another. An image no entry names is appended.
func mergeImages(base, set []types.Image) []types.Image {
	out := slices.Clone(base)
	for _, s := range set {
		i := slices.IndexFunc(out, func(b types.Image) bool { return b.Name == s.Name })
		if i < 0 {
			out = append(out, s)
			continue
		}
		merged := out[i]
		if s.NewName != "" {
			merged.NewName = s.NewName
		}
		if s.NewTag != "" {
			merged.NewTag, merged.Digest = s.NewTag, ""
		}
		if s.Digest != "" {
			merged.Digest, merged.NewTag = s.Digest, ""
		}
		out[i] = merged
	}
	return out
}

// withoutMissingComponents returns the edits without the components that are
// absent from dir when the declaration says to ignore them, as Argo CD and Flux
// do before they build. A component is absent when no kustomization file is
// there; a read that fails otherwise keeps it, and the build reports it.
func (e *Edits) withoutMissingComponents(dir string, read func(string) ([]byte, error)) Edits {
	out := *e
	if !e.ignoreMissingComponents || len(e.Components) == 0 {
		return out
	}
	var kept []string
	for _, c := range e.Components {
		if componentExists(filepath.Join(dir, filepath.FromSlash(c)), read) {
			kept = append(kept, c)
		}
	}
	out.Components = kept
	return out
}

func componentExists(dir string, read func(string) ([]byte, error)) bool {
	for _, n := range KustomizationFileNames {
		if _, err := read(filepath.Join(dir, n)); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// marshalKustomization serializes k as the kustomization file the render is
// served in place of the one on disk.
func marshalKustomization(k *types.Kustomization) []byte {
	b, err := yaml.Marshal(k)
	if err != nil {
		return nil
	}
	return b
}
