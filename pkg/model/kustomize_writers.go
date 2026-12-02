package model

import "strings"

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
	// ObjectMetadata and ObjectNamespace are set when the object's own labels
	// and annotations, or its namespace, are written once the build is done
	// (Flux's commonMetadata, Argo CD's destination namespace): those fields
	// alone, not the selectors or templates the transformers write.
	ObjectMetadata, ObjectNamespace bool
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
	case w.Images && last == "image":
		return true
	case w.Replicas && last == "replicas":
		return true
	case w.Names && (isNameReference(last) || annotated):
		// Name references are rewritten wherever they appear, under any key
		// that holds a name, and annotations can name an object too.
		return true
	case w.Namespaces && (last == namespaceKey || isObjectName(path)):
		return true
	}
	if w.writtenAfterBuild(path) {
		return true
	}
	return w.Metadata && metadata
}

// Keys of the object fields writers are told apart by.
const (
	metadataKey    = "metadata"
	namespaceKey   = "namespace"
	annotationsKey = "annotations"
	labelsKey      = "labels"
)

// writtenAfterBuild reports whether path is an object's own label, annotation
// or namespace that a write once the build is done may have set.
func (w KustomizeWriters) writtenAfterBuild(path SourcePath) bool {
	if len(path) < 2 || path[0].Key != metadataKey {
		return false
	}
	switch field := path[1].Key; {
	case w.ObjectMetadata && (field == labelsKey || field == annotationsKey):
		return true
	case w.ObjectNamespace && len(path) == 2 && field == namespaceKey:
		return true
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
	return len(path) == 2 && path[0].Key == metadataKey && path[1].Key == "name"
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
		case labelsKey, "matchLabels", "selector":
			metadata = true
		case annotationsKey:
			metadata, annotated = true, true
		}
	}
	return last, metadata, annotated
}
