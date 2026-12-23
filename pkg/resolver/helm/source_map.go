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
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/releaseutil"
	"sigs.k8s.io/yaml"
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
// scanned, byte for byte; otherwise it is rendered again with only its own
// markers, and has no map when that fails too.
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
	// splits is the release split as splitHelmManifest splits it, when
	// mapping it did.
	splits []string
	// unknown is set when the render holds values the repository does not
	// deploy (see unknowns).
	unknown bool
}

// releaseSplits returns the split of manifest, the release, that mapping
// made, or splits it.
func (s *renderSources) releaseSplits(manifest string) []string {
	if s.splits != nil {
		return s.splits
	}
	return splitHelmManifest(manifest)
}

// mapRelease splits manifest, the release ch rendered with vals, and maps
// the sources of its documents.
func (s *renderSources) mapRelease(ch *chart.Chart, client *action.Install, vals map[string]interface{}, manifest string,
	unknown *unknownValues) {
	s.splits = splitHelmManifest(manifest)
	s.maps = mapSources(ch, client, vals, s.splits, s.written, unknown)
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
// and where. When the render created values (see unknownValues), it also says
// whether what it marks reads them, and its point and ranges in the file,
// whose unknowns tell what may run between two markers.
type marker struct {
	file     *chart.File
	origin   model.HelmOrigin
	point    int
	unknown  bool
	ranges   []int
	unknowns *fileUnknowns
}

// markerPoint is where a marker goes in a template's source: whether it is
// under a test, or marks an action, that reads unknowns, and the ranges it is
// in.
type markerPoint struct {
	offset  int
	origin  model.HelmOrigin
	unknown bool
	ranges  []int
}

// mapSources renders the chart with markers and returns the source maps of
// its templates' documents in splits, the release scanned as splitHelmManifest
// splits it. client and vals
// are those of the render, which has processed ch's dependencies.
func mapSources(ch *chart.Chart, client *action.Install, vals map[string]interface{}, splits []string,
	written writtenSources, unknown *unknownValues) sourceMaps {
	for _, split := range splits {
		if strings.ContainsRune(split, markerOpen) || strings.ContainsRune(split, markerClose) {
			return nil
		}
	}
	want := releaseDocuments(splits)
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
	graph := includedTemplates(ch, files, vals)
	keys := mapKeys(files)
	sort.Strings(keys)
	pending := func() []*chart.File {
		var unmapped []*chart.File
		for _, key := range keys {
			if len(unmappedDocuments(want[key], maps[chartSourceKey(key)])) > 0 {
				unmapped = append(unmapped, files[key])
			}
		}
		return unmapped
	}
	// Every template is mapped in renders that mark no template together with
	// one it may include: their markers would reach what the include
	// computes. A template with documents still unmapped, as when a template
	// it includes in a way the graph misses was marked with it, is then
	// rendered again on its own.
	var single []*chart.File
	for _, marked := range independentSets(pending(), graph.included) {
		if len(marked) == 1 {
			for f := range marked {
				single = append(single, f)
			}
		}
		renderMarked(ch, caps, options, vals, files, marked, graph, written, want, maps, unknown)
	}
	for _, f := range pending() {
		if !slices.Contains(single, f) {
			renderMarked(ch, caps, options, vals, files, map[*chart.File]bool{f: true}, graph, written, want, maps, unknown)
		}
	}
	return maps
}

// independentSets splits files, in order, into sets none of which holds a
// file with one it may include.
func independentSets(files []*chart.File, includes map[*chart.File]map[*chart.File]bool) []map[*chart.File]bool {
	var sets []map[*chart.File]bool
	for _, f := range files {
		placed := false
		for _, set := range sets {
			conflict := false
			for g := range set {
				if includes[f][g] || includes[g][f] {
					conflict = true
					break
				}
			}
			if !conflict {
				set[f], placed = true, true
				break
			}
		}
		if !placed {
			sets = append(sets, map[*chart.File]bool{f: true})
		}
	}
	return sets
}

// unmappedDocuments returns the documents of want that docs does not map. A
// content is mapped for all of its documents or none.
func unmappedDocuments(want []string, docs []mappedDocument) []string {
	mapped := map[string]bool{}
	for _, d := range docs {
		mapped[d.content] = true
	}
	var rest []string
	for _, w := range want {
		if !mapped[w] {
			rest = append(rest, w)
		}
	}
	return rest
}

// renderMarked renders the chart with markers in the files of marked and adds
// to maps the documents of want they render unchanged.
func renderMarked(ch *chart.Chart, caps *chartutil.Capabilities, options chartutil.ReleaseOptions,
	vals map[string]interface{}, files map[string]*chart.File, marked map[*chart.File]bool, graph includeGraph,
	written writtenSources, want map[string][]string, maps sourceMaps, unknown *unknownValues) {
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
		data, added, ok := instrument(key, string(f.Data), string(written.of(f)), f, len(markers), unknown)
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
	// The templates no marked one may include are left out: their output is
	// not mapped. A template that holds a define stays, for what others call.
	// When that render fails or leaves a document unmapped, as when a template
	// includes one the graph misses or reads what one left out sets, the chart
	// is rendered whole.
	var e engine.Engine
	if left := unneededTemplates(files, marked, graph); len(left) > 0 {
		put := leaveOut(ch, left)
		rendered, err := e.Render(ch, values)
		put()
		if err == nil && addMapped(rendered, files, instrumented, markers, want, maps) {
			return
		}
	}
	if rendered, err := e.Render(ch, values); err == nil {
		addMapped(rendered, files, instrumented, markers, want, maps)
	}
}

// addMapped adds to maps the documents of want the instrumented files render
// unchanged, and returns whether all of theirs are mapped.
func addMapped(rendered map[string]string, files map[string]*chart.File, instrumented map[*chart.File]bool,
	markers []marker, want map[string][]string, maps sourceMaps) bool {
	all := true
	for key, f := range files {
		if !instrumented[f] {
			continue
		}
		source := chartSourceKey(key)
		if docs, ok := mapDocuments(rendered[key], f, markers, want[key], maps[source]); ok {
			maps[source] = append(maps[source], docs...)
		}
		all = all && len(unmappedDocuments(want[key], maps[source])) == 0
	}
	return all
}

// unneededTemplates returns the templates of files that hold no define and
// that no template of marked may include.
func unneededTemplates(files map[string]*chart.File, marked map[*chart.File]bool, graph includeGraph) map[*chart.File]bool {
	left := map[*chart.File]bool{}
	for _, f := range files {
		if marked[f] || graph.defining[f] {
			continue
		}
		included := false
		for g := range marked {
			included = included || graph.included[g][f]
		}
		if !included {
			left[f] = true
		}
	}
	return left
}

// leaveOut removes the templates of left from ch and its dependencies, and
// returns what puts them back.
func leaveOut(ch *chart.Chart, left map[*chart.File]bool) func() {
	kept := map[*chart.Chart][]*chart.File{}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
		kept[c] = c.Templates
		c.Templates = slices.DeleteFunc(slices.Clone(c.Templates), func(t *chart.File) bool { return left[t] })
	}
	walk(ch)
	return func() {
		for c, templates := range kept {
			c.Templates = templates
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

// releaseDocuments returns the documents of each template in splits, the
// release split as splitHelmManifest does, by the name Helm renders it under,
// with carriage returns removed as the resolver removes them.
func releaseDocuments(splits []string) map[string][]string {
	docs := map[string][]string{}
	for _, split := range splits {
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
// With unknown, the markers say what reads the values it holds.
func instrument(name, src, written string, file *chart.File, first int, unknown *unknownValues) (string, []marker, bool) {
	var eval *taintEval
	if unknown != nil {
		eval = &taintEval{u: unknown, scope: templateScope(name)}
	}
	points, unknowns, ok := markerPoints(name, src, eval)
	if !ok {
		return "", nil, false
	}
	if written != src {
		origins, _, ok := markerPoints(name, written, nil)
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
		markers = append(markers, marker{file: file, origin: p.origin, point: i, unknown: p.unknown, ranges: p.ranges,
			unknowns: unknowns})
	}
	b.WriteString(src[end:])
	return b.String(), markers, true
}

// markerPoints returns where markers go in a top-level template, in source
// order: before the first non-blank character of the text on each line, and
// before each action that prints, or before the whitespace it trims. Nothing
// is marked inside a define, nor for a control action, an assignment or a
// comment, which print nothing. With eval, the points say what reads
// unknowns, and the unknowns returned what may run between them.
func markerPoints(name, src string, eval *taintEval) ([]markerPoint, *fileUnknowns, bool) {
	tree := parse.New(name)
	tree.Mode = parse.SkipFuncCheck
	if _, err := tree.Parse(src, "", "", map[string]*parse.Tree{}); err != nil || tree.Root == nil {
		return nil, nil, false
	}
	if eval != nil {
		eval = eval.u.evaluator(eval.scope, tree.Root)
	}
	lineStarts := []int{0}
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	w := pointWalk{src: src, ok: true, eval: eval, at: func(offset int, action bool) model.HelmOrigin {
		line := sort.Search(len(lineStarts), func(i int) bool { return lineStarts[i] > offset })
		return model.HelmOrigin{Line: line, Col: offset - lineStarts[line-1], Action: action}
	}}
	w.walk(tree.Root, false)
	if !w.ok {
		return nil, nil, false
	}
	slices.SortStableFunc(w.points, func(a, b markerPoint) int { return a.offset - b.offset })
	if eval == nil {
		return w.points, nil, true
	}
	return w.points, newFileUnknowns(w.points, w.nodes), true
}

// pointWalk collects the marker points of a parsed template. With eval, it
// also tells which points and nodes read unknowns, and the ranges they are in.
type pointWalk struct {
	src    string
	at     func(offset int, action bool) model.HelmOrigin
	points []markerPoint
	ok     bool
	eval   *taintEval
	nodes  []unknownNode
	ranges []int
	nRange int
}

// walk walks list, under a test of unknowns when under is set.
func (w *pointWalk) walk(list *parse.ListNode, under bool) {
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
			from := len(w.points)
			w.points = append(w.points, textPoints(n.Text, start, w.at)...)
			w.mark(from, under)
		case *parse.ActionNode:
			if len(n.Pipe.Decl) == 0 {
				from := len(w.points)
				w.points, w.ok = appendActionPoint(w.points, w.src, int(n.Pos), w.at)
				w.mark(from, w.reads(int(n.Pos), func(e *taintEval) bool { return e.pipe(n.Pipe) }) || under)
			}
		case *parse.TemplateNode:
			from := len(w.points)
			w.points, w.ok = appendActionPoint(w.points, w.src, int(n.Pos), w.at)
			w.mark(from, w.reads(int(n.Pos), func(e *taintEval) bool { return e.template(n) }) || under)
		case *parse.IfNode:
			w.branch(&n.BranchNode, under, false)
		case *parse.RangeNode:
			w.branch(&n.BranchNode, under, true)
		case *parse.WithNode:
			w.branch(&n.BranchNode, under, false)
		}
		if !w.ok {
			return
		}
	}
}

func (w *pointWalk) branch(b *parse.BranchNode, under, isRange bool) {
	under = w.reads(int(b.Pos), func(e *taintEval) bool { return e.pipe(b.Pipe) }) || under
	if isRange && w.eval != nil {
		w.nRange++
		w.ranges = append(w.ranges, w.nRange)
		defer func() { w.ranges = w.ranges[:len(w.ranges)-1] }()
	}
	w.walk(b.List, under)
	w.walk(b.ElseList, under)
}

// reads reports whether the node at offset reads unknowns, and records it
// when it does.
func (w *pointWalk) reads(offset int, test func(*taintEval) bool) bool {
	if w.eval == nil || !test(w.eval) {
		return false
	}
	w.nodes = append(w.nodes, unknownNode{offset: offset, ranges: slices.Clone(w.ranges)})
	return true
}

// mark sets what the points from from on read and the ranges they are in.
func (w *pointWalk) mark(from int, unknown bool) {
	if w.eval == nil {
		return
	}
	for i := from; i < len(w.points); i++ {
		w.points[i].unknown = unknown
		w.points[i].ranges = slices.Clone(w.ranges)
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
// returns, with their maps, those of its documents that are in want, the
// template's documents in the render scanned, and not in mapped: the ones it
// rendered as it did unmarked. Only the markers written in file count: the
// output of another top-level template it includes comes from the include.
func mapDocuments(output string, file *chart.File, markers []marker, want []string,
	mapped []mappedDocument) ([]mappedDocument, bool) {
	stripped, at, ok := stripMarkers(output, file, markers)
	if !ok {
		return nil, false
	}
	pieces := splitWithOffsets(stripped)
	docs := make([]mappedDocument, 0, len(pieces))
	for _, p := range pieces {
		docs = append(docs, mappedDocument{
			content: strings.ReplaceAll(p.content, "\r", ""),
			origins: lineOrigins(p, at),
		})
	}
	if len(at) > 0 && at[0].marker.unknowns != nil {
		markUnknowns(pieces, docs, at)
	}
	// A scanned document is mapped when the marked render wrote it unchanged;
	// one it wrote otherwise, such as with another random value, is not. The
	// documents of one content are mapped, in order, only when the render
	// wrote as many as the scan has, and, when there are several, the
	// ordinary documents of their kind in the same order: Helm sorts the
	// manifest of a release by kind only, so otherwise which is which is
	// unknown. Hooks are left out of that order: the scan may drop them or
	// sort them apart, so several identical hooks are never mapped.
	wanted := map[string]int{}
	for _, w := range want {
		wanted[w]++
	}
	written := map[string]int{}
	contents := make([]string, 0, len(docs))
	for _, d := range docs {
		written[d.content]++
		contents = append(contents, d.content)
	}
	done := map[string]bool{}
	for _, d := range mapped {
		done[d.content] = true
	}
	var order *kindOrder
	var added []mappedDocument
	for _, d := range docs {
		n := wanted[d.content]
		if n == 0 || n != written[d.content] || done[d.content] {
			continue
		}
		if n > 1 {
			if order == nil {
				order = newKindOrder(contents, want)
			}
			if !order.same(d.content) {
				continue
			}
		}
		added = append(added, d)
	}
	return added, len(added) > 0
}

// documentHead is what Helm reads of a document to sort a release: its kind
// and whether it is a hook.
type documentHead struct {
	kind string
	hook bool
}

func readDocumentHead(content string) documentHead {
	var head releaseutil.SimpleHead
	if err := yaml.Unmarshal([]byte(content), &head); err != nil {
		return documentHead{}
	}
	h := documentHead{kind: head.Kind}
	if head.Metadata != nil {
		_, h.hook = head.Metadata.Annotations[release.HookAnnotation]
	}
	return h
}

// kindOrder compares, kind by kind, the order of the ordinary documents of a
// marked render and of the scan. Each document is read once.
type kindOrder struct {
	heads map[string]documentHead
	equal map[string]bool
}

func newKindOrder(rendered, scanned []string) *kindOrder {
	o := &kindOrder{heads: map[string]documentHead{}, equal: map[string]bool{}}
	byKind := func(docs []string) map[string][]string {
		groups := map[string][]string{}
		for _, d := range docs {
			h, ok := o.heads[d]
			if !ok {
				h = readDocumentHead(d)
				o.heads[d] = h
			}
			if !h.hook {
				groups[h.kind] = append(groups[h.kind], d)
			}
		}
		return groups
	}
	r, w := byKind(rendered), byKind(scanned)
	for kind, docs := range w {
		o.equal[kind] = slices.Equal(r[kind], docs)
	}
	return o
}

// same reports whether the repeated documents of content can be told apart:
// it is no hook, and the documents of its kind come in the same order.
func (o *kindOrder) same(content string) bool {
	h := o.heads[content]
	return !h.hook && o.equal[h.kind]
}

// placedMarker is a marker left in stripped output: its offset there and its
// origin.
type placedMarker struct {
	offset int
	origin model.HelmOrigin
	marker *marker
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
			placed = append(placed, placedMarker{offset: b.Len(), origin: markers[id].origin, marker: &markers[id]})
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
// does, with the same separator and trimming, keeping where each starts.
func splitWithOffsets(output string) []piece {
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
	return pieces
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

// markUnknowns sets, on each line of docs, the documents of pieces, whether it
// holds what reads unknowns, and whether what may run after it, before the
// next line, does. The markers from a line's marker to the next line's are
// those of what wrote it; between two of them ran what printed nothing.
func markUnknowns(pieces []piece, docs []mappedDocument, at []placedMarker) {
	unknowns := at[0].marker.unknowns
	between := func(k int) bool { // after at[k], before at[k+1]
		a, b := -1, unknowns.points
		var aRanges, bRanges []int
		if k >= 0 {
			a, aRanges = at[k].marker.point, at[k].marker.ranges
		}
		if k+1 < len(at) {
			b, bRanges = at[k+1].marker.point, at[k+1].marker.ranges
		}
		return unknowns.between(a, b, aRanges, bRanges)
	}
	type line struct {
		origin *model.HelmOrigin
		marker int
		first  bool
	}
	var lines []line
	for i, p := range pieces {
		markers := lineMarkers(p, at)
		first := true
		for j, m := range markers {
			if m < 0 {
				continue
			}
			lines = append(lines, line{origin: &docs[i].origins[j], marker: m, first: first})
			first = false
		}
	}
	previous := -1
	for i, l := range lines {
		next := len(at)
		if i+1 < len(lines) {
			next = lines[i+1].marker
		}
		l.origin.Unknown = at[l.marker].marker.unknown
		for k := l.marker; k < next; k++ {
			l.origin.Unknown = l.origin.Unknown || at[k].marker.unknown
			l.origin.UnknownOmission = l.origin.UnknownOmission || between(k)
		}
		if l.first {
			for k := previous; k < l.marker; k++ {
				l.origin.UnknownOmission = l.origin.UnknownOmission || between(k)
			}
		}
		previous = l.marker
	}
}

// lineMarkers returns, for each line of a document, the index in at of the
// marker its origin comes from, or -1 for a blank line or one with none.
func lineMarkers(p piece, at []placedMarker) []int {
	lines := strings.Split(p.content, "\n")
	markers := make([]int, len(lines))
	offset := p.offset
	for i, line := range lines {
		markers[i] = -1
		if blank := strings.IndexFunc(line, func(r rune) bool { return r != ' ' && r != '\t' && r != '\r' }); blank >= 0 {
			first := offset + blank
			markers[i] = sort.Search(len(at), func(k int) bool { return at[k].offset > first }) - 1
		}
		offset += len(line) + 1
	}
	return markers
}
