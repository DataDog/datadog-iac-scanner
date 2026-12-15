package kustomize

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
)

// callSite returns where the findings on an object whose source is file are
// reported: nil when the root kustomization lists file itself or is file,
// otherwise the root entry the walk reaches file through, as a module finding
// is reported at its call. The entry is claimed only when it is the only one
// reaching file and the walk resolves entries as Kustomize does (trusted):
// the root kustomization is not linked from another directory, and no
// unproven kustomization, one entered through a symlinked directory say, lies
// on the way; without those, a file the root lists is not proven to be loaded
// by it either. Otherwise the root kustomization's first line stands for the
// render, under the name
// the render root knows it by: overlays linking one shared file stay apart.
// An entry is named in the file that holds it, which is the target when the
// root kustomization links a file of its own directory, since that is where
// its line is; a link from another directory falls back. ignored
// tells that the location is the entry and an ignore comment is written on it.
func (r *Renderer) callSite(g *loadGraph, file string) (loc *model.SourceLocation, ignored bool) {
	if file == g.rootKust {
		return nil, false
	}
	fallback := r.renderFallbackSite(g)
	if fallback == nil {
		return nil, false
	}
	// Where the walk may resolve entries otherwise than Kustomize, a path it
	// records, even one the root lists itself, does not tell how the object
	// was loaded.
	if !g.trusted(file) {
		return fallback, false
	}
	if g.rootLists(file) {
		return nil, false
	}
	return r.entrySite(g, file, fallback)
}

// entrySite returns the root entry the walk reaches file through, when it is
// the only one, or fallback.
func (r *Renderer) entrySite(g *loadGraph, file string, fallback *model.SourceLocation) (loc *model.SourceLocation, ignored bool) {
	ref, reached := g.entryOf[file]
	if !reached || ref.several {
		return fallback, false
	}
	if g.entrySites == nil {
		g.entrySites = r.rootEntrySites(g.rootKust)
	}
	at := g.entrySites[ref.entry]
	held, ok := r.repositoryName(g.rootKust)
	if at.location == nil || !ok {
		return fallback, false
	}
	located := *at.location
	located.Filename = held
	return &located, at.ignored
}

// rootEntrySites indexes where the entries of the root kustomization are
// written, read once per render; see entryPositions.
func (r *Renderer) rootEntrySites(rootKust string) map[string]entrySite {
	if src, served := r.Source(rootKust); served {
		return entryPositions(src)
	}
	return map[string]entrySite{}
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
// from: Kustomize appends bases to resources.
var entryPositionKeys = []string{"resources", "bases", "components"}

// isEntryKey reports whether key names one of entryPositionKeys as
// Kustomize's decoder, encoding/json, matches keys: with Unicode case folding,
// so the long s in reſources and the Kelvin sign match too.
func isEntryKey(key string) bool {
	return slices.ContainsFunc(entryPositionKeys, func(name string) bool { return strings.EqualFold(name, key) })
}

// entrySite is where an entry is written, and whether an ignore directive is
// written on its item: right above it or on its line. No other comment of the
// kustomization counts, whatever it covers: file-wide or key-wide directives
// do not reach the objects of its entries.
type entrySite struct {
	location *model.SourceLocation
	ignored  bool
}

// entryPositions maps each entry of the kustomization src to where it is
// written, by value: the only scalar item equal to it among the sequences of
// the top-level keys entries come from, whatever their case. Matching values
// rather than re-deriving which key Kustomize kept leaves nothing to agree
// on: a duplicate key, or the entry under two keys, gives several items and no
// position. A second document, a merge key or a sequence aliased from
// elsewhere gives no position to any entry.
func entryPositions(src []byte) map[string]entrySite {
	out := map[string]entrySite{}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc, next yaml.Node
	if dec.Decode(&doc) != nil || !errors.Is(dec.Decode(&next), io.EOF) {
		return out
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return out
	}
	found := map[string][]*yaml.Node{}
	m := doc.Content[0].Content
	for i := 0; i+1 < len(m); i += 2 {
		key, value := m[i], m[i+1]
		entryKey := isEntryKey(key.Value)
		if key.Kind != yaml.ScalarNode || key.Tag == mergeTag || entryKey && value.Kind == yaml.AliasNode {
			return out
		}
		if entryKey {
			for _, item := range scalarItems(value) {
				found[item.value] = append(found[item.value], item.node)
			}
		}
	}
	for entry, nodes := range found {
		if len(nodes) == 1 {
			out[entry] = entrySite{location: locationOf(nodes[0]), ignored: ignoredItem(nodes[0])}
		}
	}
	return out
}

// ignoredItem reports whether an ignore directive is written on the item n
// itself: on one of the lines of its head comment, right above it, or on its
// line, as yaml.v3 gives the scanner's YAML ignore logic its comments. A
// comment written under the previous item with no blank line before n is n's
// head comment there too.
func ignoredItem(n *yaml.Node) bool {
	for _, line := range strings.Split(n.HeadComment, "\n") {
		if model.IsIgnoreDirective(strings.TrimSpace(line)) {
			return true
		}
	}
	return model.IsIgnoreDirective(n.LineComment)
}

type scalarItem struct {
	value string
	node  *yaml.Node
}

// scalarItems returns the scalar items of the sequence seq, aliases resolved,
// each with the node written. Any other node holds none.
func scalarItems(seq *yaml.Node) []scalarItem {
	if seq.Kind != yaml.SequenceNode {
		return nil
	}
	var out []scalarItem
	for _, item := range seq.Content {
		n := item
		if n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		if n != nil && n.Kind == yaml.ScalarNode {
			out = append(out, scalarItem{value: n.Value, node: item})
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
