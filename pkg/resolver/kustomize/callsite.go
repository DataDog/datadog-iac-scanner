package kustomize

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
)

// callSite returns where the findings on an object whose source is file are
// reported: nil when the root kustomization lists file itself or is file,
// otherwise the root entry the walk reaches file through, as a module finding
// is reported at its call. The entry is claimed only when it is the only one
// reaching file and the walk resolves entries as Kustomize does: the root
// kustomization is not linked from another directory, no entry names a path
// through a symlink, and no unproven kustomization lies on the way. Otherwise
// the root kustomization's first line stands for the render. entry tells
// which of the two the location is.
func (r *Renderer) callSite(g *loadGraph, file string) (loc *model.SourceLocation, entry bool) {
	if file == g.rootKust || g.rootListed[file] {
		return nil, false
	}
	name, ok := r.repositoryName(g.rootKust)
	if !ok {
		return nil, false
	}
	fallback := &model.SourceLocation{Filename: name, LineStart: 1, LineEnd: 1, ColumnStart: 1, ColumnEnd: 2}
	i, reached := g.entryOf[file]
	if g.rootLinked || g.linked || g.pastUnproven(file) || !reached || i < 0 {
		return fallback, false
	}
	at, known := g.entrySites[i]
	if !known {
		at = r.rootEntryPosition(g.rootKust, i)
		g.entrySites[i] = at
	}
	if at == nil {
		return fallback, false
	}
	located := *at
	located.Filename = name
	return &located, true
}

// rootEntryPosition returns where entry i of the root kustomization is written,
// nil when no single item holds it.
func (r *Renderer) rootEntryPosition(rootKust string, i int) *model.SourceLocation {
	k, ok := r.Kustomization(rootKust)
	src, served := r.Source(rootKust)
	if !ok || !served || i >= len(entries(k)) {
		return nil
	}
	at, _ := entryPosition(src, entries(k)[i])
	return at
}

// repositoryName returns path relative to the renderer's root, in slash form.
func (r *Renderer) repositoryName(path string) (string, bool) {
	rel, err := filepath.Rel(r.confine, path)
	if err != nil {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	return rel, model.IsRepositoryFile(rel)
}

// entryPositionKeys are the kustomization fields whose items entries come
// from: Kustomize decodes keys without regard to case and appends bases to
// resources.
var entryPositionKeys = map[string]bool{"resources": true, "bases": true, "components": true}

// entryPosition finds entry in the kustomization src as written, by value: the
// only scalar item equal to it among the sequences of the top-level keys
// entries come from, whatever their case. Matching values rather than
// re-deriving which key Kustomize kept leaves nothing to agree on: a duplicate
// key, or the entry under two keys, gives several items and no position, and
// so do a second document, a merge key and a sequence aliased from elsewhere.
func entryPosition(src []byte, entry string) (*model.SourceLocation, bool) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc, next yaml.Node
	if dec.Decode(&doc) != nil || !errors.Is(dec.Decode(&next), io.EOF) {
		return nil, false
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, false
	}
	var found []*yaml.Node
	m := doc.Content[0].Content
	for i := 0; i+1 < len(m); i += 2 {
		key, value := m[i], m[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" ||
			entryPositionKeys[strings.ToLower(key.Value)] && value.Kind == yaml.AliasNode {
			return nil, false
		}
		if entryPositionKeys[strings.ToLower(key.Value)] {
			found = append(found, itemsEqualTo(value, entry)...)
		}
	}
	if len(found) != 1 {
		return nil, false
	}
	return locationOf(found[0]), true
}

// itemsEqualTo returns the items of the sequence seq whose scalar value,
// aliases resolved, is entry. Any other node holds none.
func itemsEqualTo(seq *yaml.Node, entry string) []*yaml.Node {
	if seq.Kind != yaml.SequenceNode {
		return nil
	}
	var out []*yaml.Node
	for _, item := range seq.Content {
		n := item
		if n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		if n != nil && n.Kind == yaml.ScalarNode && n.Value == entry {
			out = append(out, item)
		}
	}
	return out
}

// locationOf is where found is written, on one line.
func locationOf(found *yaml.Node) *model.SourceLocation {
	return &model.SourceLocation{
		LineStart: found.Line, LineEnd: found.Line,
		ColumnStart: found.Column, ColumnEnd: found.Column + writtenWidth(found),
	}
}

// writtenWidth is the number of characters n takes on its line: its value,
// with the quotes of a quoted scalar, the anchor before it, or the star and
// name of an alias.
func writtenWidth(n *yaml.Node) int {
	if n.Kind == yaml.AliasNode {
		return 1 + utf8.RuneCountInString(n.Value)
	}
	width := utf8.RuneCountInString(n.Value)
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		width += 2
	}
	if n.Anchor != "" {
		width += 2 + utf8.RuneCountInString(n.Anchor)
	}
	return max(width, 1)
}
