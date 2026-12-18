package kustomize

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	"sigs.k8s.io/yaml"
)

// allowKindChange names the patch option, and the annotation, under which a
// patch may change the kind of the object it patches.
var allowKindChange = []byte("allowKindChange")

// locateUnmapped places the objects mapped to no source document of a file
// that holds several, which the file's first line would put on another
// object. An object is placed at the only document of its kind when nothing
// of the render can change a kind, and no other object of the file claims
// that document. Any other is reported at the root kustomization's entry that
// loads its file, or its first line, as an object loaded through a base is.
func (r *Renderer) locateUnmapped(res *Result, g *loadGraph) {
	claims := map[mappingKey]int{}
	placed := make([]int, len(res.Documents))
	kept := sync.OnceValue(func() bool { return r.keepsKinds(res.Reads, res.LoadedDirs) })
	for i := range res.Documents {
		d := &res.Documents[i]
		placed[i] = -1
		switch {
		case d.SourceDocumentIndex >= 0:
			placed[i] = d.SourceDocumentIndex
		case r.unplaced(d, g) && kept() && g.trusted(d.FileName):
			placed[i] = r.onlyOfKind(d.FileName, d.Kustomize.Kind)
		}
		if placed[i] >= 0 {
			claims[mappingKey{file: d.FileName, index: placed[i]}]++
		}
	}
	for i := range res.Documents {
		d := &res.Documents[i]
		if !r.unplaced(d, g) {
			continue
		}
		if placed[i] >= 0 && claims[mappingKey{file: d.FileName, index: placed[i]}] == 1 {
			d.Kustomize.ObjectDocument = placed[i] + 1
			continue
		}
		d.Kustomize.CallSite, d.Kustomize.CallSiteIgnored = r.unmappedSite(g, d.FileName)
	}
}

// unplaced reports whether d is an object of a source file mapped to none of
// its documents, which the file's first line would not tell: the file holds
// several, and the object is not already reported elsewhere.
func (r *Renderer) unplaced(d *model.ResolvedHelm, g *loadGraph) bool {
	return d.SourceDocumentIndex < 0 && d.Kustomize.Generator == nil && d.FileName != g.rootKust &&
		d.Kustomize.CallSite == nil && len(r.sourceDocuments(d.FileName)) > 1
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
// an object: no kustomization sets replacements, variables or transformers
// beyond what transformersWriters proves, which can write any field, a kind
// included, no file it read names the patch
// option or annotation that lets a strategic merge patch change one, and no
// JSON patch, inline or read, writes a kind or a whole object.
func (r *Renderer) keepsKinds(reads []string, loadedDirs map[string][]string) bool {
	for _, p := range reads {
		content, _ := r.Source(p)
		if bytes.Contains(content, allowKindChange) || writesKind(content) {
			return false
		}
		r.cache.mu.Lock()
		_, decoded := r.cache.kusts[p]
		r.cache.mu.Unlock()
		if !decoded && !IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		k, ok := r.Kustomization(p)
		if !ok || len(k.Replacements) > 0 || len(k.Vars) > 0 { //nolint:staticcheck // legacy vars still render
			return false
		}
		if _, ok := r.transformersWriters(kustomizationDirs(p, loadedDirs), k); !ok {
			return false
		}
		for _, patch := range slices.Concat(k.Patches, k.PatchesJson6902) { //nolint:staticcheck // legacy JSON patches still render
			// Kustomize decodes the options as JSON: any case of the name sets it.
			if patch.Options != nil && patch.Options.AllowKindChange || writesKind([]byte(patch.Patch)) {
				return false
			}
		}
		if !r.configurationsKeepKinds(filepath.Dir(p), k.Configurations) {
			return false
		}
	}
	return true
}

// configurationsKeepKinds reports whether no transformer configuration file
// of a kustomization in dir names the kind as a field a transformer writes,
// which a prefix, a namespace or an image then rewrites. A file the render
// did not read, or that does not decode, may.
func (r *Renderer) configurationsKeepKinds(dir string, files []string) bool {
	for _, f := range files {
		content, ok := r.Source(filepath.Join(dir, f))
		var config any
		if !ok || yaml.Unmarshal(content, &config) != nil || namesKindField(config) {
			return false
		}
	}
	return true
}

// namesKindField reports whether a decoded configuration holds a field spec
// whose path is the kind of an object.
func namesKindField(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		if path, ok := v["path"].(string); ok && strings.Trim(path, "/") == kindField {
			return true
		}
		for _, child := range v {
			if namesKindField(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, namesKindField)
	}
	return false
}

// writesKind reports whether content is a JSON patch, decoded as Kustomize
// decodes one, with an operation on the kind of the object or the whole
// object, which Kustomize applies whatever the patch options say.
func writesKind(content []byte) bool {
	ops, err := jsonPatchFromBytes(string(content))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(ops, func(op jsonpatch.Operation) bool {
		path, err := op.Path()
		return err == nil && isKindPointer(path)
	})
}

// isKindPointer reports whether a JSON pointer path is the object or its kind.
func isKindPointer(path string) bool {
	tokens := pointerTokens(path)
	return len(tokens) == 0 || len(tokens) == 1 && tokens[0] == kindField
}

// unmappedSite is where an object of file placed at no document is reported:
// the only root entry that provably loads file, else the root
// kustomization's first line; nil when that is not a repository file.
func (r *Renderer) unmappedSite(g *loadGraph, file string) (*model.SourceLocation, bool) {
	fallback := r.renderFallbackSite(g)
	if fallback == nil || !g.trusted(file) {
		return fallback, false
	}
	return r.entrySite(g, file, fallback)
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
