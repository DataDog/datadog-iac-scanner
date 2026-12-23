package helm

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template/parse"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	"helm.sh/helm/v3/pkg/releaseutil"
)

// A source map says which template line wrote each line of a rendered
// document. It is built by rendering the chart a second time with markers in
// its top-level templates: a marker before the first character of each run of
// text on a line and one before every action that prints. A rendered line
// comes from the last marker before its first non-blank character. The
// markers are invisible private-use runes, so they never change what an
// action computes, but an include of a whole top-level template carries that
// template's markers into a checksum. A template's map is kept only when its
// documents, once the markers are stripped, are those of the render that is
// scanned, byte for byte; otherwise it is rendered again with only the
// templates still unmapped instrumented, and has no map when that fails too.
const (
	markerOpen  = ''
	markerClose = ''
)

// writtenSources are the templates as written, before the deterministic
// rewrite: what findings are reported in. Keys are the chart files themselves,
// which stay the same objects while Helm renders and the resolver renames them.
type writtenSources map[*chart.File][]byte

// of returns the written source of file, or its data for a file that was not
// recorded, such as a CRD.
func (s writtenSources) of(file *chart.File) []byte {
	if data, ok := s[file]; ok {
		return data
	}
	return file.Data
}

// recordWritten records the templates of ch and its dependencies as they are.
func recordWritten(ch *chart.Chart, sources writtenSources) writtenSources {
	for _, t := range ch.Templates {
		sources[t] = t.Data
	}
	for _, dep := range ch.Dependencies() {
		recordWritten(dep, sources)
	}
	return sources
}

// renderSources are the sources of a render: its templates as written, and
// the source maps of their documents.
type renderSources struct {
	written writtenSources
	maps    sourceMaps
}

// mappedDocument is a rendered document of a template, with the origin of each
// of its lines.
type mappedDocument struct {
	content string
	origins model.HelmSourceMap
}

// sourceMaps holds the mapped documents of each template, by source key.
type sourceMaps map[string][]mappedDocument

// take returns the map of the first unclaimed document of key whose content
// is content, and claims it. Documents with the same content come from the
// same template in the order Helm wrote them, which its sort keeps for
// documents of one kind.
func (m sourceMaps) take(key, content string) (model.HelmSourceMap, bool) {
	docs := m[key]
	for i := range docs {
		if docs[i].origins != nil && docs[i].content == content {
			origins := docs[i].origins
			docs[i].origins = nil
			return origins, true
		}
	}
	return nil, false
}

// marker is one marker of an instrumented render: the file it was written in
// and where.
type marker struct {
	file   *chart.File
	origin model.HelmOrigin
}

// markerPoint is where a marker goes in a template's source.
type markerPoint struct {
	offset int
	origin model.HelmOrigin
}

// mapSources renders the chart with markers and returns the source maps of
// its templates' documents in manifest, the release scanned. client and vals
// are those of the render, which has processed ch's dependencies.
func mapSources(ch *chart.Chart, client *action.Install, vals map[string]interface{}, manifest string,
	written writtenSources) sourceMaps {
	if strings.ContainsRune(manifest, markerOpen) || strings.ContainsRune(manifest, markerClose) {
		return nil
	}
	want := releaseDocuments(manifest)
	files := renderedTemplates(ch)
	for _, f := range files {
		if strings.ContainsRune(string(f.Data), markerOpen) || strings.ContainsRune(string(f.Data), markerClose) {
			return nil
		}
	}
	caps := chartutil.DefaultCapabilities.Copy()
	if client.KubeVersion != nil {
		caps.KubeVersion = *client.KubeVersion
	}
	caps.APIVersions = append(caps.APIVersions, client.APIVersions...)
	options := chartutil.ReleaseOptions{Name: client.ReleaseName, Namespace: client.Namespace, Revision: 1, IsInstall: true}

	maps := sourceMaps{}
	unmapped := func(skip map[*chart.File]bool) map[*chart.File]bool {
		set := map[*chart.File]bool{}
		for key, f := range files {
			if _, mapped := maps[key]; !mapped && len(want[key]) > 0 && !skip[f] {
				set[f] = true
			}
		}
		return set
	}
	first := unmapped(includedTemplates(ch, files))
	renderMarked(ch, caps, options, vals, files, first, written, want, maps)
	if second := unmapped(nil); len(second) > 0 && !sameFiles(first, second) {
		renderMarked(ch, caps, options, vals, files, second, written, want, maps)
	}
	return maps
}

func sameFiles(a, b map[*chart.File]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for f := range a {
		if !b[f] {
			return false
		}
	}
	return true
}

// renderMarked renders the chart with markers in the files of marked and adds
// to maps the templates whose documents are those of want.
func renderMarked(ch *chart.Chart, caps *chartutil.Capabilities, options chartutil.ReleaseOptions,
	vals map[string]interface{}, files map[string]*chart.File, marked map[*chart.File]bool,
	written writtenSources, want map[string][]string, maps sourceMaps) {
	var markers []marker
	instrumented := map[*chart.File]bool{}
	restore := map[*chart.File][]byte{}
	defer func() {
		for f, data := range restore {
			f.Data = data
		}
	}()
	keys := mapKeys(files)
	sort.Strings(keys)
	for _, key := range keys {
		f := files[key]
		if !marked[f] || instrumented[f] {
			continue
		}
		data, added, ok := instrument(key, string(f.Data), string(written.of(f)), f, len(markers))
		if !ok {
			continue
		}
		markers = append(markers, added...)
		instrumented[f] = true
		restore[f] = f.Data
		f.Data = []byte(data)
	}
	if len(instrumented) == 0 {
		return
	}
	values, err := chartutil.ToRenderValuesWithSchemaValidation(ch, vals, options, caps, true)
	if err != nil {
		return
	}
	var e engine.Engine
	rendered, err := e.Render(ch, values)
	if err != nil {
		return
	}
	for key, f := range files {
		if !instrumented[f] || len(want[key]) == 0 {
			continue
		}
		if docs, ok := mapDocuments(rendered[key], f, markers, want[key]); ok {
			maps[chartSourceKey(key)] = docs
		}
	}
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// renderedTemplates returns the templates Helm renders on their own, by the
// name it renders them under: those of the chart and its dependencies, but
// not partials.
func renderedTemplates(ch *chart.Chart) map[string]*chart.File {
	files := map[string]*chart.File{}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
		for _, t := range c.Templates {
			if t == nil || strings.HasPrefix(path.Base(t.Name), "_") {
				continue
			}
			files[path.Join(c.ChartFullPath(), t.Name)] = t
		}
	}
	walk(ch)
	return files
}

// quotedName finds the template names a template may include whole, as in
// include (print $.Template.BasePath "/configmap.yaml") . or
// include "chart/templates/configmap.yaml" .
var quotedName = regexp.MustCompile(`"/?([^"\s]+)"`)

// includedTemplates returns the templates of ch that a template, partials
// included, names in a string: by the name Helm renders it under, or by its
// path below its chart's templates. An include of one may test its output,
// which its markers would change, so these are first mapped with the other
// templates unmarked.
func includedTemplates(ch *chart.Chart, files map[string]*chart.File) map[*chart.File]bool {
	included := map[*chart.File]bool{}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
		base := path.Join(c.ChartFullPath(), "templates")
		for _, t := range c.Templates {
			if t == nil {
				continue
			}
			for _, m := range quotedName.FindAllSubmatch(t.Data, -1) {
				name := string(m[1])
				if target, ok := files[name]; ok {
					included[target] = true
				}
				if target, ok := files[path.Join(base, name)]; ok {
					included[target] = true
				}
			}
		}
	}
	walk(ch)
	return included
}

// releaseDocuments returns the documents of each template in manifest, by the
// name Helm renders it under, with carriage returns removed as the resolver
// removes them.
func releaseDocuments(manifest string) map[string][]string {
	docs := map[string][]string{}
	for _, split := range splitHelmManifest(manifest) {
		split = strings.ReplaceAll(split, "\r", "")
		source, ok := parseManifestSource(split)
		if !ok {
			continue
		}
		content, ok := documentContent(split)
		if !ok {
			continue
		}
		docs[source] = append(docs[source], content)
	}
	return docs
}

// documentContent returns what follows the source header of a split: the
// document Helm rendered.
func documentContent(split string) (string, bool) {
	header := strings.Index(split, "# Source: ")
	if header < 0 {
		return "", false
	}
	rest := split[header:]
	end := strings.IndexByte(rest, '\n')
	if end < 0 {
		return "", true
	}
	return strings.TrimSuffix(rest[end+1:], "\n"), true
}

// instrument returns src with markers, and the markers it added numbered from
// first. written is the source the template was written as, of which src is
// the deterministic rewrite: it keeps every line, and the markers take their
// positions from written. A source that does not parse is not instrumented.
func instrument(name, src, written string, file *chart.File, first int) (string, []marker, bool) {
	points, ok := markerPoints(name, src)
	if !ok {
		return "", nil, false
	}
	if written != src {
		origins, ok := markerPoints(name, written)
		if !ok || len(origins) != len(points) {
			return "", nil, false
		}
		for i := range points {
			if origins[i].origin.Line != points[i].origin.Line || origins[i].origin.Action != points[i].origin.Action {
				return "", nil, false
			}
			points[i].origin = origins[i].origin
		}
	}
	var b strings.Builder
	b.Grow(len(src) + len(points)*8)
	markers := make([]marker, 0, len(points))
	end := 0
	for i, p := range points {
		b.WriteString(src[end:p.offset])
		b.WriteRune(markerOpen)
		b.WriteString(strconv.Itoa(first + i))
		b.WriteRune(markerClose)
		end = p.offset
		markers = append(markers, marker{file: file, origin: p.origin})
	}
	b.WriteString(src[end:])
	return b.String(), markers, true
}

// markerPoints returns where markers go in a top-level template, in source
// order: before the first non-blank character of the text on each line, and
// before each action that prints, or before the whitespace it trims. Nothing
// is marked inside a define, nor for a control action, an assignment or a
// comment, which print nothing.
func markerPoints(name, src string) ([]markerPoint, bool) {
	tree := parse.New(name)
	tree.Mode = parse.SkipFuncCheck
	if _, err := tree.Parse(src, "", "", map[string]*parse.Tree{}); err != nil || tree.Root == nil {
		return nil, false
	}
	lineStarts := []int{0}
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	w := pointWalk{src: src, ok: true, at: func(offset int, action bool) model.HelmOrigin {
		line := sort.Search(len(lineStarts), func(i int) bool { return lineStarts[i] > offset })
		return model.HelmOrigin{Line: line, Col: offset - lineStarts[line-1], Action: action}
	}}
	w.walk(tree.Root)
	if !w.ok {
		return nil, false
	}
	slices.SortStableFunc(w.points, func(a, b markerPoint) int { return a.offset - b.offset })
	return w.points, true
}

// pointWalk collects the marker points of a parsed template.
type pointWalk struct {
	src    string
	at     func(offset int, action bool) model.HelmOrigin
	points []markerPoint
	ok     bool
}

func (w *pointWalk) walk(list *parse.ListNode) {
	if list == nil {
		return
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.TextNode:
			start := int(n.Pos)
			if start+len(n.Text) > len(w.src) || w.src[start:start+len(n.Text)] != string(n.Text) {
				w.ok = false
				return
			}
			w.points = append(w.points, textPoints(n.Text, start, w.at)...)
		case *parse.ActionNode:
			if len(n.Pipe.Decl) == 0 {
				w.points, w.ok = appendActionPoint(w.points, w.src, int(n.Pos), w.at)
			}
		case *parse.TemplateNode:
			w.points, w.ok = appendActionPoint(w.points, w.src, int(n.Pos), w.at)
		case *parse.IfNode:
			w.walk(n.List)
			w.walk(n.ElseList)
		case *parse.RangeNode:
			w.walk(n.List)
			w.walk(n.ElseList)
		case *parse.WithNode:
			w.walk(n.List)
			w.walk(n.ElseList)
		}
		if !w.ok {
			return
		}
	}
}

// textPoints marks the first non-blank character of each line of a text node
// starting at offset start of the source.
func textPoints(text []byte, start int, at func(int, bool) model.HelmOrigin) []markerPoint {
	var points []markerPoint
	lineStart := true
	for i, c := range text {
		switch {
		case c == '\n':
			lineStart = true
		case lineStart && c != ' ' && c != '\t' && c != '\r':
			points = append(points, markerPoint{offset: start + i, origin: at(start+i, false)})
			lineStart = false
		}
	}
	return points
}

// appendActionPoint marks the action whose first token is at pos: at its
// opening delimiter, or before the whitespace a left trim marker removes, so
// the marker stays where the action's output starts.
func appendActionPoint(points []markerPoint, src string, pos int, at func(int, bool) model.HelmOrigin) ([]markerPoint, bool) {
	if pos > len(src) {
		return points, false
	}
	delim := strings.LastIndex(src[:pos], "{{")
	if delim < 0 {
		return points, false
	}
	offset := delim
	if trim := src[delim+2:]; len(trim) > 1 && trim[0] == '-' && isTemplateSpace(trim[1]) {
		for offset > 0 && isTemplateSpace(src[offset-1]) {
			offset--
		}
	}
	return append(points, markerPoint{offset: offset, origin: at(delim, true)}), true
}

// isTemplateSpace is the whitespace a template trim marker removes.
func isTemplateSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// mapDocuments strips the markers from a template's instrumented output and
// returns, with their maps, those of its documents that are in want: the
// ones it rendered as it did unmarked. Only the markers
// written in file count: the output of another top-level template it
// includes comes from the include.
func mapDocuments(output string, file *chart.File, markers []marker, want []string) ([]mappedDocument, bool) {
	stripped, at, ok := stripMarkers(output, file, markers)
	if !ok {
		return nil, false
	}
	pieces, ok := splitWithOffsets(stripped)
	if !ok {
		return nil, false
	}
	docs := make([]mappedDocument, 0, len(pieces))
	for _, p := range pieces {
		docs = append(docs, mappedDocument{
			content: strings.ReplaceAll(p.content, "\r", ""),
			origins: lineOrigins(p, at),
		})
	}
	// A scanned document is mapped when the marked render wrote it unchanged;
	// one it wrote otherwise, such as with another random value, is not.
	claimed := make([]bool, len(docs))
	var mapped []mappedDocument
	for _, w := range want {
		for i := range docs {
			if !claimed[i] && docs[i].content == w {
				claimed[i] = true
				mapped = append(mapped, docs[i])
				break
			}
		}
	}
	return mapped, len(mapped) > 0
}

// placedMarker is a marker left in stripped output: its offset there and its
// origin.
type placedMarker struct {
	offset int
	origin model.HelmOrigin
}

// stripMarkers removes every marker from output, and returns the offsets of
// those written in file.
func stripMarkers(output string, file *chart.File, markers []marker) (string, []placedMarker, bool) {
	var b strings.Builder
	b.Grow(len(output))
	var placed []placedMarker
	open, closing := string(markerOpen), string(markerClose)
	for {
		i := strings.Index(output, open)
		if i < 0 {
			if strings.Contains(output, closing) {
				return "", nil, false
			}
			b.WriteString(output)
			return b.String(), placed, true
		}
		b.WriteString(output[:i])
		output = output[i+len(open):]
		end := strings.Index(output, closing)
		if end < 0 {
			return "", nil, false
		}
		id, err := strconv.Atoi(output[:end])
		if err != nil || id < 0 || id >= len(markers) {
			return "", nil, false
		}
		output = output[end+len(closing):]
		if markers[id].file == file {
			placed = append(placed, placedMarker{offset: b.Len(), origin: markers[id].origin})
		}
	}
}

// piece is a document of a split template output and its offset there.
type piece struct {
	offset  int
	content string
}

// manifestSeparator is releaseutil's document separator.
var manifestSeparator = regexp.MustCompile(`(?:^|\s*\n)---\s*`)

// splitWithOffsets splits output into documents as releaseutil.SplitManifests
// does, keeping where each starts. It fails when the two disagree.
func splitWithOffsets(output string) ([]piece, bool) {
	trimmed := strings.TrimSpace(output)
	base := strings.Index(output, trimmed)
	if trimmed == "" {
		base = 0
	}
	var pieces []piece
	from := 0
	cut := func(end int) {
		d := trimmed[from:end]
		if d == "" {
			return
		}
		inner := strings.TrimSpace(d)
		lead := 0
		if inner != "" {
			lead = strings.Index(d, inner)
		}
		pieces = append(pieces, piece{offset: base + from + lead, content: inner})
	}
	for _, m := range manifestSeparator.FindAllStringIndex(trimmed, -1) {
		cut(m[0])
		from = m[1]
	}
	cut(len(trimmed))

	split := releaseutil.SplitManifests(output)
	keys := mapKeys(split)
	sort.Sort(releaseutil.BySplitManifestsOrder(keys))
	if len(keys) != len(pieces) {
		return nil, false
	}
	for i, key := range keys {
		if split[key] != pieces[i].content {
			return nil, false
		}
	}
	return pieces, true
}

// lineOrigins gives each line of a document the origin of the last marker at
// or before its first non-blank character.
func lineOrigins(p piece, at []placedMarker) model.HelmSourceMap {
	lines := strings.Split(p.content, "\n")
	origins := make(model.HelmSourceMap, len(lines))
	offset := p.offset
	for i, line := range lines {
		blank := strings.IndexFunc(line, func(r rune) bool { return r != ' ' && r != '\t' && r != '\r' })
		if blank >= 0 {
			first := offset + blank
			j := sort.Search(len(at), func(k int) bool { return at[k].offset > first })
			if j > 0 {
				origins[i] = at[j-1].origin
			}
		}
		offset += len(line) + 1
	}
	return origins
}
