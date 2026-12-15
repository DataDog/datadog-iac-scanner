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
	case w.Names && (annotated || isRenamed(path)):
		// Annotations can name an object too.
		return true
	case w.Namespaces && (last == "namespace" || isObjectName(path)):
		return true
	}
	return w.Metadata && metadata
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

// kustomizeNameReferences are the fields Kustomize's name reference
// transformer rewrites by default when the object they name is renamed, as
// the paths they end in, in its field spec notation without list markers:
// the same field under every pod template, and every kind, is one entry.
var kustomizeNameReferences = []string{
	"imagePullSecrets/name", "roleRef/name", "rules/resourceNames", "subjects",
	"azureFile/secretName", "backend/serviceName", "configSource/configMap",
	"env/valueFrom/configMapKeyRef/name", "env/valueFrom/secretKeyRef/name",
	"envFrom/configMapRef/name", "envFrom/secretRef/name",
	"defaultBackend/service/name", "paths/backend/service/name", "paths/backend/serviceName",
	"ingressClassName", "priorityClassName", "serviceAccountName", "storageClassName", "volumeName",
	"volumes/configMap/name", "volumes/secret/secretName", "persistentVolumeClaim/claimName",
	"projected/sources/configMap/name", "projected/sources/secret/name",
	"policyName", "scaleTargetRef/name", "spec/service/name", "spec/serviceName", "tls/secretName",
	"parameters/adminSecretName", "parameters/secretName", "parameters/secretRef", "parameters/userSecretName",
	"webhooks/clientConfig/service",
}

// isNameReference reports whether path is, or lies under, a field Kustomize's
// name references rewrite. Any field ending in one of them counts, whatever
// comes before it or the kind of the object: a selector such as a
// container's name, which no rename writes, does not.
func isNameReference(path SourcePath) bool {
	var joined string
	for _, segment := range path {
		if segment.IsIndex {
			continue
		}
		if joined != "" {
			joined += "/"
		}
		joined += segment.Key
		for _, ref := range kustomizeNameReferences {
			if joined == ref || strings.HasSuffix(joined, "/"+ref) {
				return true
			}
		}
	}
	return false
}

// isRenamed reports whether a rename may write path: the object's own name,
// or a field that refers to an object by name.
func isRenamed(path SourcePath) bool {
	return isObjectName(path) || isNameReference(path)
}

// isObjectName reports whether path is the name of the object itself, which
// the name prefix and suffix rewrite, and the namespace transformer on a
// Namespace.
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
