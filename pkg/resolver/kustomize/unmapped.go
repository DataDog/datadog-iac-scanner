package kustomize

import (
	"bytes"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// allowKindChange names the patch option, and the annotation, under which a
// patch may change the kind of the object it patches.
var allowKindChange = []byte("allowKindChange")

// locateUnmapped places the objects mapped to no source document of a file
// that holds several, which the file's first line would put on another
// object. An object is placed at the only document of its kind when nothing
// of the render can change a kind, and no other object of the file claims
// that document. Any other is reported at the root kustomization's first line,
// as an object whose render cannot be followed is.
func (r *Renderer) locateUnmapped(res *Result, g *loadGraph) {
	claims := map[mappingKey]int{}
	placed := make([]int, len(res.Documents))
	kept := -1
	for i := range res.Documents {
		d := &res.Documents[i]
		placed[i] = -1
		switch {
		case d.Kustomize.Generator != nil || d.FileName == g.rootKust:
			continue
		case d.SourceDocumentIndex >= 0:
			claims[mappingKey{file: d.FileName, index: d.SourceDocumentIndex}]++
			continue
		case d.Kustomize.CallSite != nil || len(r.sourceDocuments(d.FileName)) < 2:
			// Reported elsewhere, or the file's first line is the object's.
			continue
		}
		if kept < 0 {
			kept = 0
			if r.keepsKinds(res.Reads) {
				kept = 1
			}
		}
		if kept == 1 && g.trusted(d.FileName) {
			placed[i] = r.onlyOfKind(d.FileName, d.Kustomize.Kind)
		}
		if placed[i] >= 0 {
			claims[mappingKey{file: d.FileName, index: placed[i]}]++
		}
	}
	for i := range res.Documents {
		d := &res.Documents[i]
		switch {
		case placed[i] >= 0 && claims[mappingKey{file: d.FileName, index: placed[i]}] == 1:
			d.Kustomize.ObjectDocument = placed[i] + 1
		case d.Kustomize.Generator == nil && d.FileName != g.rootKust && d.SourceDocumentIndex < 0 &&
			d.Kustomize.CallSite == nil && len(r.sourceDocuments(d.FileName)) > 1:
			d.Kustomize.CallSite = r.renderFallbackSite(g)
		}
	}
}

// onlyOfKind returns the index of the only document of kind in file, or -1:
// a file whose documents are not all known, or holding a collection, may hold
// another.
func (r *Renderer) onlyOfKind(file, kind string) int {
	docs := r.sourceDocuments(file)
	if kind == "" || holdsList(docs) {
		return -1
	}
	found := -1
	for i, d := range docs {
		switch {
		case d.kind == "":
			// A document that does not decode, or names no kind.
			return -1
		case d.kind != kind:
			continue
		case found >= 0:
			return -1
		}
		found = i
	}
	return found
}

// keepsKinds reports whether nothing the render read can change the kind of
// an object: no kustomization sets transformers, replacements or variables,
// which can write any field, a kind included, and no file it read names the
// patch option or annotation that lets a patch change one.
func (r *Renderer) keepsKinds(reads []string) bool {
	for _, p := range reads {
		if content, _ := r.Source(p); bytes.Contains(content, allowKindChange) {
			return false
		}
		r.cache.mu.Lock()
		_, decoded := r.cache.kusts[p]
		r.cache.mu.Unlock()
		if !decoded && !IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		k, ok := r.Kustomization(p)
		if !ok || len(k.Transformers) > 0 || len(k.Replacements) > 0 || len(k.Vars) > 0 {
			return false
		}
	}
	return true
}

// renderFallbackSite is the root kustomization's first line, under the name
// the render root knows it by; nil when it is not a repository file.
func (r *Renderer) renderFallbackSite(g *loadGraph) *model.SourceLocation {
	name, ok := r.repositoryName(g.rootReported)
	if !ok {
		return nil
	}
	return &model.SourceLocation{Filename: name, LineStart: 1, LineEnd: 1, ColumnStart: 1, ColumnEnd: 2}
}
