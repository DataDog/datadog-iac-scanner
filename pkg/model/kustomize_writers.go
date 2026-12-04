package model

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
	// transformers, which write only the fields their name suggests.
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
	last := ""
	metadata := false
	for _, segment := range path {
		if segment.IsIndex {
			continue
		}
		last = segment.Key
		switch segment.Key {
		case "labels", "annotations", "matchLabels", "selector":
			metadata = true
		}
	}
	switch {
	case w.Images && last == "image":
		return true
	case w.Replicas && last == "replicas":
		return true
	case w.Names && last == "name":
		// Name references are rewritten wherever they appear.
		return true
	case w.Namespaces && last == "namespace":
		return true
	}
	return w.Metadata && metadata
}
