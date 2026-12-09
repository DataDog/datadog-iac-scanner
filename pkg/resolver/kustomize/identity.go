package kustomize

import (
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"sigs.k8s.io/kustomize/api/resource"
)

const (
	configMapGeneratorID = "ConfigMapGenerator"
	secretGeneratorID    = "SecretGenerator"
)

// assignResourceIDs uses the rendered Kubernetes identity for ordinary
// resources. A generated object has no content hash in its name (see
// withoutNameDigests), so the identity does not change when a literal does.
func (r *Renderer) assignResourceIDs(res *Result, resources []*resource.Resource, expired func() bool) error {
	counts := make(map[string]int, len(resources))
	for i, rs := range resources {
		if expired() {
			return &RenderError{Reason: ReasonTimeout}
		}
		d := &res.Documents[i]
		name := rs.GetName()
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

func renderedResourceID(rs *resource.Resource, name string) string {
	return url.PathEscape(rs.GetGvk().Group) + "/" + url.PathEscape(rs.GetKind()) + "|" +
		url.PathEscape(rs.GetNamespace()) + "|" + url.PathEscape(name)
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
