package kustomize

import (
	"encoding/json"
	"path/filepath"
	"reflect"

	fluxkustomize "github.com/fluxcd/pkg/kustomize"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// fluxBuild returns the kustomization Flux's kustomize-controller builds for a
// Kustomization whose path is dir, holding kustomization as name: the one its
// kustomization generator writes (fluxcd/pkg/kustomize Generator, which the
// controller runs before every build). The generator reads from disk; it runs
// on a work copy of what it reads: the kustomization, and the directories of
// the components the Kustomization names that exists finds in the artifact,
// whose existence decides whether ignoreMissingComponents leaves one out.
func fluxBuild(repo, dir, name string, kustomization []byte, doc map[string]interface{}, exists func(string) bool) ([]byte, error) {
	// The generator copies the object as Kubernetes holds it, numbers as
	// int64 or float64, so it is read the way the API server serves it.
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var object unstructured.Unstructured
	if err := object.UnmarshalJSON(raw); err != nil {
		return nil, err
	}
	w, err := newWorkCopy(repo, dir)
	if err != nil {
		return nil, err
	}
	defer w.close()
	if err := w.write(name, kustomization); err != nil {
		return nil, err
	}
	components, _, _ := unstructured.NestedStringSlice(object.Object, "spec", "components")
	for _, c := range components {
		if fluxkustomize.IsLocalRelativePath(c) && exists(filepath.Join(dir, c)) {
			// One outside the copy is refused, as Flux's secure filesystem does.
			if err := w.mkdir(c); err != nil {
				continue
			}
		}
	}
	manifest, _, _, err := fluxkustomize.NewGenerator(w.root, object).GenerateManifest(w.dir)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

// sameKustomization reports whether two kustomization files say the same.
func sameKustomization(a, b []byte) bool {
	ka, errA := decodeKustomization(a)
	kb, errB := decodeKustomization(b)
	if errA != nil || errB != nil {
		return false
	}
	ka.TypeMeta = kb.TypeMeta
	return reflect.DeepEqual(ka, kb)
}

// fluxCommonMetadata reads the labels and annotations a Flux Kustomization
// sets on every object it applies.
func fluxCommonMetadata(doc map[string]interface{}) (labels, annotations map[string]string, ok bool) {
	labels, _, errLabels := unstructured.NestedStringMap(doc, "spec", "commonMetadata", "labels")
	annotations, _, errAnnotations := unstructured.NestedStringMap(doc, "spec", "commonMetadata", "annotations")
	return labels, annotations, errLabels == nil && errAnnotations == nil
}
