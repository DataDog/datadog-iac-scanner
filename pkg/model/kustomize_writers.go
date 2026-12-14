package model

import (
	"slices"
	"strings"
)

// imageKey is the key of an image reference.
const imageKey = "image"

// specKey is the key of an object's spec.
const specKey = "spec"

// volumesKey is the key of a pod's volumes.
const volumesKey = "volumes"

// referenceKey is the key of an image volume's reference.
const referenceKey = "reference"

// metadataKey is the first step of a search key, which names the object.
const metadataKey = "metadata"

// KustomizeWriters records which fields of a rendered document the transformers
// above its source may have written, from the kustomizations between the render
// root and the file that loaded the source. It is deliberately coarse: it says
// what could have written a field, never what did, so that a written location
// is called exact only when nothing could have changed the field since.
type KustomizeWriters struct {
	// Any is set when a patch, replacement or component can write any field, or
	// when the chain is not proven.
	Any bool
	// Images, Replicas, Names, Namespaces and Metadata are set by the images,
	// replicas, name prefix and suffix, namespace and label or annotation
	// transformers, which write only the fields their name suggests. Names is
	// also set by a generator, whose hash suffix renames what refers to it.
	Images, Replicas, Names, Namespaces, Metadata bool
}

// MayWrite reports whether a transformer could have written the field at path.
func (w KustomizeWriters) MayWrite(path SourcePath) bool {
	if w.Any {
		return true
	}
	if w == (KustomizeWriters{}) {
		return false
	}
	last, metadata, annotated := pathFlags(path)
	switch {
	case w.Images && (last == imageKey || isImageReference(path)):
		return true
	case w.Replicas && last == "replicas":
		return true
	case w.Names && (isNameReference(last) || annotated):
		// Name references are rewritten wherever they appear, under any key
		// that holds a name, and annotations can name an object too.
		return true
	case w.Namespaces && (last == "namespace" || isObjectName(path)):
		return true
	}
	return w.Metadata && metadata
}

// The paths of the reference of an image volume the images transformer rewrites,
// of a pod and of a pod template.
var (
	podImageReference      = []string{specKey, volumesKey, imageKey, referenceKey}
	templateImageReference = []string{specKey, "template", specKey, volumesKey, imageKey, referenceKey}
)

// isImageReference reports whether path is the reference of an image volume of
// a pod or of a pod template, the two paths of it the images transformer
// rewrites as it does a container's image. A search key names the object in its
// first step, which is not a field.
func isImageReference(path SourcePath) bool {
	var keys []string
	for _, segment := range path {
		if !segment.IsIndex {
			keys = append(keys, segment.Key)
		}
	}
	// The name and the namespace of the object are two steps of a search key.
	for len(keys) > 0 && keys[0] == metadataKey {
		keys = keys[1:]
	}
	switch len(keys) {
	case len(podImageReference):
		return slices.Equal(keys, podImageReference)
	case len(templateImageReference):
		return slices.Equal(keys, templateImageReference)
	}
	return false
}

// isNameReference reports whether key holds the name of an object: name, and
// the fields Kustomize's name references rewrite, such as serviceAccountName,
// claimName, secretName and resourceNames, and the few whose key does not say
// so, such as a StorageClass's secretRef.
func isNameReference(key string) bool {
	key = strings.ToLower(key)
	switch key {
	case "secretref", "configmap", "service", "subjects":
		return true
	}
	return strings.HasSuffix(key, "name") || strings.HasSuffix(key, "names")
}

// isObjectName reports whether path is the name of the object itself, which
// the namespace transformer rewrites on a Namespace.
func isObjectName(path SourcePath) bool {
	return len(path) == 2 && path[0].Key == "metadata" && path[1].Key == "name"
}

// pathFlags returns the field a path ends in, and whether it runs through the
// labels or annotations of an object, or its selectors.
func pathFlags(path SourcePath) (last string, metadata, annotated bool) {
	for _, segment := range path {
		if segment.IsIndex {
			continue
		}
		last = segment.Key
		switch segment.Key {
		case "labels", "matchLabels", "selector":
			metadata = true
		case "annotations":
			metadata, annotated = true, true
		}
	}
	return last, metadata, annotated
}
