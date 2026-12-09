package kustomize

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"sigs.k8s.io/kustomize/api/hasher"
	"sigs.k8s.io/kustomize/api/resource"
)

// hashSuffix is the content hash Kustomize appends to generated objects.
var hashSuffix = regexp.MustCompile(`-[2456789bcdfghkmt]{10}$`)

const (
	configMapGeneratorID = "ConfigMapGenerator"
	secretGeneratorID    = "SecretGenerator"
)

// assignResourceIDs uses the rendered Kubernetes identity for ordinary
// resources. The content hash of a generated object is removed when it is
// proven to be one, so the identity does not change when a literal does; see
// contentHashRemoved.
func (r *Renderer) assignResourceIDs(res *Result, resources []*resource.Resource, expired func() bool) error {
	hashing := r.generatorHashing(res.Reads)
	counts := make(map[string]int, len(resources))
	for i, rs := range resources {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		name := rs.GetName()
		// Whether the name carries a digest is proven from the object, not from
		// where Kustomize says it came from: a patch that rewrites its
		// annotations makes the patch its origin.
		if kind := hashingKind(rs); kind != "" {
			stripped := contentHashRemoved(rs, hashing[kind])
			d.Kustomize.Hashed = stripped != name
			if d.Kustomize.Generator != nil || d.Kustomize.Hashed {
				name = stripped
			}
		}
		if name == "" {
			d.Kustomize.ResourceID = sourceResourceID(res.Root, d.FileName, d.SourceDocumentIndex)
		} else {
			d.Kustomize.ResourceID = renderedResourceID(rs, name)
		}
		counts[d.Kustomize.ResourceID]++
	}
	for i := range res.Documents {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		if counts[d.Kustomize.ResourceID] > 1 {
			d.Kustomize.ResourceID = sourceResourceID(res.Root, d.FileName, d.SourceDocumentIndex)
		}
	}
	collisions := make(map[string][]int)
	for i := range res.Documents {
		collisions[res.Documents[i].Kustomize.ResourceID] = append(collisions[res.Documents[i].Kustomize.ResourceID], i)
	}
	for _, indexes := range collisions {
		if len(indexes) < 2 {
			continue
		}
		for rank, i := range indexes {
			if expired() {
				return &RenderError{Reason: ReasonTimeout}
			}
			res.Documents[i].Kustomize.ResourceID += "~" + strconv.Itoa(rank)
		}
	}
	return nil
}

// hashingKind returns the generator kind whose objects rs may be, or empty for
// a kind no generator produces.
func hashingKind(rs *resource.Resource) string {
	switch rs.GetKind() {
	case "ConfigMap":
		return configMapGeneratorID
	case "Secret":
		return secretGeneratorID
	}
	return ""
}

func renderedResourceID(rs *resource.Resource, name string) string {
	return url.PathEscape(rs.GetGvk().Group) + "/" + url.PathEscape(rs.GetKind()) + "|" +
		url.PathEscape(rs.GetNamespace()) + "|" + url.PathEscape(name)
}

// contentHashRemoved returns the name of a generated object without the
// content hash Kustomize appended to it, or its name as rendered when it
// carries none.
//
// Kustomize adds the hash last, to the finished object, as ten characters of the
// SHA-256 of its kind, its data (and, for a secret, its type). Recomputing it
// from the rendered object therefore proves that a suffix is a content hash,
// whatever the generator options, patches, replacements, components or merges
// did, and without looking at any other object of the render. A hash-disabled
// name that merely looks like a hash does not match, and is kept as written.
//
// Whether Kustomize appended a hash at all is known from the entries: if none of
// the kind hashes, no object of the kind carries one, whatever its name looks
// like or was patched to. Only a render that mixes hashed and hash-disabled
// entries of one kind cannot tell, for a name that equals the hash of its own
// data, a hash-disabled entry from a hashed one.
func contentHashRemoved(rs *resource.Resource, use hashUse) string {
	name := rs.GetName()
	if !use.on {
		return name
	}
	stripped := hashSuffix.ReplaceAllString(name, "")
	if stripped == "" || stripped == name {
		return name
	}
	probe := rs.DeepCopy()
	if err := probe.SetName(stripped); err != nil {
		return name
	}
	hash, err := (&hasher.Hasher{}).Hash(&probe.RNode)
	if err != nil || name != stripped+"-"+hash {
		return name
	}
	return stripped
}

// hashUse says whether the generator entries of a kind in a render hash their
// objects' names (on) and whether any disables it (off).
type hashUse struct{ on, off bool }

// generatorHashing reads, per generator kind, how the entries of every
// kustomization of the render hash their objects' names.
func (r *Renderer) generatorHashing(reads []string) map[string]hashUse {
	out := map[string]hashUse{}
	for _, path := range reads {
		k, ok := r.Kustomization(path)
		if !ok {
			continue
		}
		for _, kind := range [...]string{configMapGeneratorID, secretGeneratorID} {
			args := generatorArgs(k, kind)
			use := out[kind]
			for i := range args {
				if generatorHashDisabled(k, &args[i]) {
					use.off = true
				} else {
					use.on = true
				}
			}
			out[kind] = use
		}
	}
	return out
}

// GeneratorInputs returns the files the kustomizations among reads hand to a
// configMapGenerator or secretGenerator: their contents become data of a
// generated object, whatever the file holds. Entries are relative to the
// directory a kustomization was loaded from, not to where it really is.
func (r *Renderer) GeneratorInputs(reads []string, loadedDirs map[string][]string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, path := range reads {
		k, ok := r.Kustomization(path)
		if !ok {
			continue
		}
		for _, kind := range [...]string{configMapGeneratorID, secretGeneratorID} {
			args := generatorArgs(k, kind)
			for i := range args {
				for _, source := range args[i].FileSources {
					// An entry is "path" or "key=path".
					if _, file, found := strings.Cut(source, "="); found {
						source = file
					}
					dirs := loadedDirs[path]
					if len(dirs) == 0 {
						dirs = []string{filepath.Dir(path)}
					}
					for _, dir := range dirs {
						input := filepath.Join(dir, source)
						if canonical, ok := r.Canonical(input); ok {
							input = canonical
						}
						out[input] = struct{}{}
					}
				}
			}
		}
	}
	return out
}

func sourceResourceID(root, file string, document int) string {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		rel = filepath.Base(file)
	}
	index := ""
	if document >= 0 {
		index = strconv.Itoa(document)
	}
	return "source:" + url.PathEscape(filepath.ToSlash(rel)) + "#" + index
}
