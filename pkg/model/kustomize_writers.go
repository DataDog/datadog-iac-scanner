package model

import "strings"

// KustomizeImageFieldSpecs are the paths of the image references Kustomize's
// images transformer writes by default, in its field spec notation. It also
// writes the image of every element of a containers or initContainers list,
// wherever the list is.
var KustomizeImageFieldSpecs = []string{
	"spec/containers[]/image",
	"spec/initContainers[]/image",
	"spec/volumes[]/image/reference",
	"spec/template/spec/containers[]/image",
	"spec/template/spec/initContainers[]/image",
	"spec/template/spec/volumes[]/image/reference",
}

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
	// also set by a generator that may hash a name, which renames what refers
	// to it.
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
	case w.Images && (last == "image" || IsKustomizeImageField(path)):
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

// MayWriteValue reports whether a transformer could have written value at
// path: as MayWrite, except that a name reference holding a name no object of
// the render may have been renamed to was not rewritten by a rename.
func (w KustomizeWriters) MayWriteValue(path SourcePath, value string, objects *KustomizeObjects) bool {
	if w.Any || !w.Names {
		return w.MayWrite(path)
	}
	rest := w
	rest.Names = false
	if rest.MayWrite(path) {
		return true
	}
	last, _, annotated := pathFlags(path)
	switch {
	case annotated:
		// An annotation may name an object among other text.
		return true
	case !isNameReference(last):
		return false
	}
	return objects.MayBeRenamedTo(value)
}

// IsKustomizeImageField reports whether path, in its document, is one of
// KustomizeImageFieldSpecs. The positions in lists are not compared: a search
// key picks an element by what it holds.
func IsKustomizeImageField(path SourcePath) bool {
	keys := make([]string, 0, len(path))
	for _, segment := range path {
		if !segment.IsIndex {
			keys = append(keys, segment.Key)
		}
	}
	joined := strings.Join(keys, "/")
	for _, spec := range KustomizeImageFieldSpecs {
		if strings.ReplaceAll(spec, "[]", "") == joined {
			return true
		}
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
