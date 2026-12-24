package detector

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/rs/zerolog"
	"gopkg.in/yaml.v3"
)

// detectKustomizeKey locates a finding a rule raised with a search key on a
// rendered object, in the source file the object was rendered from, as a scan
// of that file would: with the same text matcher, searching only the object's
// own document, under the name and namespace written there.
//
// The line is claimed only when no transformer above the source could have
// written the field, and only for what the key names: an element picked by
// index is resolved in the source document, and a key the source holds only in
// part is claimed for the part when what is missing is a field, which a scan
// reports on its parent. Otherwise, or when the source does not hold the field,
// the finding is reported at the start of the object's document: the right
// object, with no excerpt and no inline suppression, since that line is not the
// field. An object not mapped to a source document is reported at the start
// of the one it provably comes from, else on its file.
func (d *DetectLine) detectKustomizeKey(ctx context.Context, file *model.FileMetadata, searchKey string) model.VulnerabilityLines {
	d.source.mu.Lock()
	defer d.source.mu.Unlock()
	a := file.Kustomize
	index := file.SourceDocumentIndex
	if a == nil {
		return sourceFallback(file, 1)
	}
	documents, err := d.source.load(ctx, file)
	if err != nil {
		return sourceFallback(file, 1)
	}
	if index < 0 || index >= len(documents) {
		return sourceFallback(file, unmappedStart(file, documents))
	}
	start := documents[index].Line
	fallback := sourceFallback(file, start)
	if a.Writers.MayWrite(searchKeyFields(searchKey)) {
		return fallback
	}
	verdict, node := a.Patches.Locate(d.source.patchSteps(ctx, documents[index], a.Patches, searchKey))
	switch verdict {
	case model.PatchWritten:
		return d.patchedOr(file, node, &fallback)
	case model.PatchUnknown:
		return fallback
	}
	// Not written by a patch, unless only below it: the source holds it, else
	// the patch that merges into it.
	got, found := d.sourceKeyLines(ctx, file, documents, index, searchKey, verdict == model.PatchBelow)
	switch {
	case found:
		return got
	case got.Line < 0:
		return fallback
	}
	return d.patchedOr(file, node, &fallback)
}

// unmappedStart is the line a finding on an object not mapped to its source
// document is reported at: the start of the document the object provably
// comes from all the same, else the file's first line.
func unmappedStart(file *model.FileMetadata, documents []*yaml.Node) int {
	if n := file.Kustomize.ObjectDocument; n > 0 && n <= len(documents) {
		return documents[n-1].Line
	}
	return 1
}

// sourceKeyLines locates searchKey in the source document at index. found is
// false when the source does not hold it, whole when below, which a patch may
// hold instead; got.Line is negative when it cannot be told.
func (d *DetectLine) sourceKeyLines(ctx context.Context, file *model.FileMetadata, documents []*yaml.Node, index int,
	searchKey string, below bool) (got model.VulnerabilityLines, found bool) {
	unknown := model.VulnerabilityLines{Line: -1}
	if path, indexed, ok := searchKeyStructure(searchKey); indexed {
		// The text matcher cannot tell the elements of a list apart by index.
		if !ok {
			return unknown, false
		}
		line, err := d.source.writtenNodeLineStrict(ctx, documents[index], path)
		if err != nil {
			return model.VulnerabilityLines{}, false
		}
		got, err := sourceLines(file, line, d.outputLines)
		if err != nil {
			return unknown, false
		}
		return got, true
	}
	span, ok := documentSpan(file, documents, index)
	if !ok {
		return unknown, false
	}
	scoped := &model.FileMetadata{FilePath: file.FilePath, OriginalData: strings.Join(span, "\n"), Kind: file.Kind}
	scoped.LinesOriginalData = &span
	// A search that finds nothing is expected here, not a warning.
	quiet := zerolog.Nop().WithContext(ctx)
	got, unmatched := defaultDetectLine{}.detect(quiet, scoped, SourceSearchKey(file.Kustomize, searchKey), d.outputLines)
	// The parent the source holds of a field a patch merges in may not be
	// where the patch writes it.
	if got.Line < 1 || selectsElement(unmatched) || below && len(unmatched) > 0 {
		return model.VulnerabilityLines{}, false
	}
	shiftLines(&got, documents[index].Line-1)
	got.ResolvedFile = file.FilePath
	return got, true
}

// patchedOr returns the lines of a patch node, or fallback when there is none
// or its file is not reported.
func (d *DetectLine) patchedOr(file *model.FileMetadata, node *model.KustomizePatchNode,
	fallback *model.VulnerabilityLines) model.VulnerabilityLines {
	if node == nil {
		return *fallback
	}
	src := file.Kustomize.Patches.Sources[node.File]
	if src == nil || src.Path == "" || !src.Locates(node.Line) {
		return *fallback
	}
	lines := src.Lines
	patch := &model.FileMetadata{FilePath: src.Path, LinesOriginalData: &lines, Kind: file.Kind}
	got, err := sourceLines(patch, node.Line, d.outputLines)
	if err != nil {
		return *fallback
	}
	got.ReportedComments, got.KustomizeOverlayPatch = src.Comments, node.Overlay
	return got
}

// searchKeySteps reads a search key as a path in its object, for locating it
// among the nodes patches write: without the name and namespace that pick the
// object, an element selected by name picked by it, one selected otherwise
// unknown.
func searchKeySteps(searchKey string) []model.KustomizePatchStep {
	segments, values := splitLegacySearchKey(searchKey, splitLiteralDots)
	var steps []model.KustomizePatchStep
	for i := 0; i < len(segments); i++ {
		if picksObject(segments, i) {
			i++
			continue
		}
		key, value, selector := strings.Cut(segments[i], "=")
		key, indexes := splitIndexes(key)
		switch {
		case selector && key == "name" && i < len(segments)-1:
			name, ok := placeholderValue(value, values)
			if !ok {
				steps = append(steps, model.KustomizePatchStep{Kind: model.PatchAnyElement})
				break
			}
			steps = append(steps, model.KustomizePatchStep{Kind: model.PatchName, Key: name})
		case selector && i < len(segments)-1:
			// The field it selects by tells whether a patch may give its value
			// to another element.
			steps = append(steps, model.KustomizePatchStep{Kind: model.PatchAnyElement, Key: resolvePlaceholders(key, values)})
		default:
			// A last selector names the field it holds a value of.
			if literal := resolvePlaceholders(key, values); literal != key {
				steps = append(steps, model.KustomizePatchStep{Key: literal})
			} else {
				steps = append(steps, keyStep(key))
			}
		}
		for _, n := range indexes {
			steps = append(steps, model.KustomizePatchStep{Kind: model.PatchIndex, Index: n})
		}
	}
	return steps
}

// patchSteps reads searchKey as searchKeySteps does, but for a key ending in a
// name selector under a list (containers.name={{web}}), which picks the
// element and points at its name: a list of the source document, or one a
// patch writes that element of. Under a mapping (roleRef.name={{admin}}), the
// selector names the field it holds a value of.
func (cache *sourceDocumentCache) patchSteps(ctx context.Context, document *yaml.Node, patches *model.KustomizePatches,
	searchKey string,
) []model.KustomizePatchStep {
	steps := searchKeySteps(searchKey)
	name, ok := lastNameSelector(searchKey)
	if !ok || len(steps) == 0 {
		return steps
	}
	parent := steps[: len(steps)-1 : len(steps)-1]
	if !cache.holdsList(ctx, document, parent) && !patches.WritesElement(parent, name) {
		return steps
	}
	return append(parent, model.KustomizePatchStep{Kind: model.PatchName, Key: name}, model.KustomizePatchStep{Key: nameKey})
}

// nameKey is the key an element of a list is picked by.
const nameKey = "name"

// lastNameSelector returns the value of the name selector a search key ends
// in, when it ends in one whose value is known.
func lastNameSelector(searchKey string) (string, bool) {
	segments, values := splitLegacySearchKey(searchKey, splitLiteralDots)
	if len(segments) == 0 {
		return "", false
	}
	key, value, selector := strings.Cut(segments[len(segments)-1], "=")
	if !selector || key != nameKey {
		return "", false
	}
	if name, ok := placeholderValue(value, values); ok {
		return name, true
	}
	// A last value written without braces holds no dot.
	return value, !strings.Contains(value, "{{")
}

// holdsList reports whether the node steps reach from document, as written,
// is a list: every key is written, and every element picked by name or
// position is the only one.
func (cache *sourceDocumentCache) holdsList(ctx context.Context, document *yaml.Node, steps []model.KustomizePatchStep) bool {
	node := document
	for _, step := range steps {
		var err error
		switch step.Kind {
		case model.PatchName:
			node, err = cache.namedElement(ctx, node, step.Key)
		case model.PatchIndex:
			node, _, err = cache.writtenNodeChild(ctx, node, model.PathSegment{Index: step.Index, IsIndex: true})
		case model.PatchKey:
			node, _, err = cache.writtenNodeChild(ctx, node, model.PathSegment{Key: step.Key})
		default:
			return false
		}
		if err != nil || node == nil {
			return false
		}
	}
	return node.Kind == yaml.SequenceNode
}

// namedElement returns the only element of the list node whose name is name.
func (cache *sourceDocumentCache) namedElement(ctx context.Context, node *yaml.Node, name string) (*yaml.Node, error) {
	if node.Kind != yaml.SequenceNode {
		return nil, errors.New("not a list")
	}
	var found *yaml.Node
	for _, element := range node.Content {
		if element.Kind != yaml.MappingNode {
			continue
		}
		value, _, err := cache.writtenMappingChild(ctx, element, nameKey)
		if err != nil || value == nil || value.Kind != yaml.ScalarNode || value.Value != name {
			continue
		}
		if found != nil {
			return nil, errors.New("several elements of that name")
		}
		found = element
	}
	if found == nil {
		return nil, errors.New("no element of that name")
	}
	return found, nil
}

// placeholderValue returns the value a split search key holds in place of
// placeholder, as splitLegacySearchKey extracted it.
func placeholderValue(placeholder string, values [][]string) (string, bool) {
	inner, ok := strings.CutPrefix(placeholder, "{{")
	inner, closed := strings.CutSuffix(inner, "}}")
	n, err := strconv.Atoi(inner)
	if !ok || !closed || err != nil || n < 0 || n >= len(values) || len(values[n]) < 2 {
		return "", false
	}
	return values[n][1], true
}

// keyStep reads a search key segment: a number picks an element by position.
func keyStep(key string) model.KustomizePatchStep {
	if n, err := strconv.Atoi(key); err == nil {
		return model.KustomizePatchStep{Kind: model.PatchIndex, Index: n}
	}
	return model.KustomizePatchStep{Key: key}
}

// pathSteps reads a source path as steps.
func pathSteps(path model.SourcePath) []model.KustomizePatchStep {
	steps := make([]model.KustomizePatchStep, len(path))
	for i, segment := range path {
		if segment.IsIndex {
			steps[i] = model.KustomizePatchStep{Kind: model.PatchIndex, Index: segment.Index}
		} else {
			steps[i] = model.KustomizePatchStep{Key: segment.Key}
		}
	}
	return steps
}

// documentSpan returns the lines of the document at index, without the blank
// lines, comments and separator after it.
func documentSpan(file *model.FileMetadata, documents []*yaml.Node, index int) ([]string, bool) {
	lines := file.Lines()
	start, end := documents[index].Line, len(lines)
	if index+1 < len(documents) {
		end = documents[index+1].Line - 1
	}
	for end > start && isDocumentSeparator(lines[end-1]) {
		end--
	}
	if start < 1 || start > end || end > len(lines) {
		return nil, false
	}
	return append([]string(nil), lines[start-1:end]...), true
}

// selectsElement reports whether the segments of a search key a text match did
// not reach pick an element by what it holds (name={{web}}): the source has no
// such element, which is not the absence of a field.
func selectsElement(unmatched []string) bool {
	return slices.ContainsFunc(unmatched, func(segment string) bool { return strings.Contains(segment, "=") })
}

// SourceSearchKey rewrites the rendered metadata name and namespace of a's
// resource in searchKey to the ones written in its source file; other values
// that happen to equal them, such as a container name, are left alone. A
// namespace only the render has is dropped: the key already names the document.
func SourceSearchKey(a *model.KustomizeAttribution, searchKey string) string {
	if a.SourceName != "" && a.RenderedName != a.SourceName {
		searchKey = strings.ReplaceAll(searchKey, "metadata.name={{"+a.RenderedName+"}}", "metadata.name={{"+a.SourceName+"}}")
	}
	if a.RenderedNamespace == "" || a.RenderedNamespace == a.SourceNamespace {
		return searchKey
	}
	rendered := "metadata.namespace={{" + a.RenderedNamespace + "}}"
	if a.SourceNamespace != "" {
		return strings.ReplaceAll(searchKey, rendered, "metadata.namespace={{"+a.SourceNamespace+"}}")
	}
	searchKey = strings.ReplaceAll(searchKey, "."+rendered+".", ".")
	searchKey = strings.TrimSuffix(searchKey, "."+rendered)
	return strings.TrimPrefix(searchKey, rendered+".")
}

// searchKeyFields reads the field a search key points at as a path in its
// object's document, for asking whether a transformer could have written it:
// the name and namespace that pick the object, which the document is already,
// and the element selectors in the middle of the key (name={{web}}) are not
// fields.
func searchKeyFields(searchKey string) model.SourcePath {
	segments, _ := splitLegacySearchKey(searchKey, splitLiteralDots)
	var path model.SourcePath
	for i := 0; i < len(segments); i++ {
		if picksObject(segments, i) {
			i++
			continue
		}
		segment := segments[i]
		key, _, selector := strings.Cut(segment, "=")
		if selector && i < len(segments)-1 {
			continue
		}
		key, indexes := splitIndexes(key)
		if n, err := strconv.Atoi(key); err == nil {
			path = append(path, model.PathSegment{Index: n, IsIndex: true})
		} else if key != "" {
			path = append(path, model.PathSegment{Key: key})
		}
		for _, n := range indexes {
			path = append(path, model.PathSegment{Index: n, IsIndex: true})
		}
	}
	return path
}

// searchKeyStructure reads a search key as a path in its object's document:
// without the name and namespace that pick the object, which the document is
// already. indexed reports a key that picks an element by index, and ok that
// the path can be followed as it is: a key that also picks an element by what
// it holds cannot.
func searchKeyStructure(searchKey string) (path model.SourcePath, indexed, ok bool) {
	segments, _ := splitLegacySearchKey(searchKey, splitLiteralDots)
	ok = true
	for i := 0; i < len(segments); i++ {
		if picksObject(segments, i) {
			i++
			continue
		}
		key, _, selector := strings.Cut(segments[i], "=")
		key, indexes := splitIndexes(key)
		if selector && i < len(segments)-1 {
			ok = false
			continue
		}
		if n, err := strconv.Atoi(key); err == nil {
			path = append(path, model.PathSegment{Index: n, IsIndex: true})
			indexed = true
		} else if key != "" {
			path = append(path, model.PathSegment{Key: key})
		}
		for _, n := range indexes {
			path = append(path, model.PathSegment{Index: n, IsIndex: true})
			indexed = true
		}
	}
	return path, indexed, ok
}

// picksObject reports whether segments i and i+1 are the name or namespace
// picking the object a search key is on, which its document already is.
func picksObject(segments []string, i int) bool {
	return segments[i] == "metadata" && i+2 < len(segments) &&
		(strings.HasPrefix(segments[i+1], "name=") || strings.HasPrefix(segments[i+1], "namespace="))
}

// splitIndexes splits trailing [n] indexes off a key segment.
func splitIndexes(segment string) (key string, indexes []int) {
	for strings.HasSuffix(segment, "]") {
		open := strings.LastIndex(segment, "[")
		if open < 0 {
			break
		}
		n, err := strconv.Atoi(segment[open+1 : len(segment)-1])
		if err != nil {
			break
		}
		indexes = append([]int{n}, indexes...)
		segment = segment[:open]
	}
	return segment, indexes
}

// isDocumentSeparator reports whether a line ends a document's body: blank, a
// comment or a document separator, which belong to what follows.
func isDocumentSeparator(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "---")
}

// shiftLines moves the lines of a result found in a part of a file back to the
// lines of the whole file.
func shiftLines(v *model.VulnerabilityLines, by int) {
	v.Line += by
	if v.VulnLines != nil {
		shifted := make([]model.CodeLine, len(*v.VulnLines))
		copy(shifted, *v.VulnLines)
		for i := range shifted {
			shifted[i].Position += by
		}
		v.VulnLines = &shifted
	}
	for _, loc := range []*model.ResourceLocation{&v.VulnerablilityLocation, &v.RemediationLocation, &v.BlockLocation} {
		if loc.Start.Line > 0 {
			loc.Start.Line += by
		}
		if loc.End.Line > 0 {
			loc.End.Line += by
		}
	}
}

func generatorLine(ctx context.Context, file *model.FileMetadata, cache *sourceDocumentCache) model.VulnerabilityLines {
	line, text := generatorSourceLine(ctx, file, cache)
	loc := model.ResourceLocation{
		Start: model.ResourceLine{Line: line, Col: 1},
		End:   model.ResourceLine{Line: line, Col: len(text) + 1},
	}
	return model.VulnerabilityLines{
		Line:                   line,
		VulnLines:              &[]model.CodeLine{{Position: line, Line: text}},
		LineWithVulnerability:  text,
		ResolvedFile:           file.FilePath,
		VulnerablilityLocation: loc,
		RemediationLocation:    loc,
		BlockLocation:          loc,
		ResourceSource:         text,
		FileSource:             []string{text},
		SkipInlineSuppression:  text == "",
	}
}

func generatorSourceLine(ctx context.Context, file *model.FileMetadata, cache *sourceDocumentCache) (line int, text string) {
	attribution := file.Kustomize
	if attribution == nil || attribution.Generator == nil || attribution.Generator.Name == "" {
		return 1, ""
	}
	section := generatorSection(attribution.Generator.Kind)
	if section == "" {
		return 1, ""
	}
	documents, err := cache.load(ctx, file)
	if err != nil || len(documents) != 1 {
		return 1, ""
	}
	entries, _, err := cache.writtenMappingChild(ctx, documents[0], section)
	if err != nil || entries == nil || entries.Kind != yaml.SequenceNode {
		return 1, ""
	}

	matchLine, matched := generatorNameLine(ctx, cache, entries, attribution.Generator)
	lines := file.Lines()
	if !matched || matchLine < 1 || matchLine > len(lines) ||
		!safeGeneratorNameLine(lines[matchLine-1], attribution.Generator.Name) {
		return 1, ""
	}
	return matchLine, lines[matchLine-1]
}

// generatorNameLine returns the line of the name of the entry that made an
// object: the entry at its recorded position, else the only one of its name.
func generatorNameLine(ctx context.Context, cache *sourceDocumentCache, entries *yaml.Node,
	gen *model.KustomizeGenerator) (int, bool) {
	if gen.Entry < 1 || gen.Entry > len(entries.Content) {
		return uniqueGeneratorNameLine(ctx, cache, entries, gen.Name)
	}
	node, line, err := cache.writtenMappingChild(ctx, entries.Content[gen.Entry-1], "name")
	return line, err == nil && node != nil && node.Kind == yaml.ScalarNode && node.Value == gen.Name
}

func uniqueGeneratorNameLine(ctx context.Context, cache *sourceDocumentCache, entries *yaml.Node, name string) (int, bool) {
	var matchLine int
	matches := 0
	for _, entry := range entries.Content {
		if err := ctx.Err(); err != nil {
			return 0, false
		}
		node, line, err := cache.writtenMappingChild(ctx, entry, "name")
		if err == nil && node != nil && node.Kind == yaml.ScalarNode && node.Value == name {
			matchLine = line
			matches++
		}
	}
	return matchLine, matches == 1
}

func generatorSection(kind string) string {
	switch kind {
	case "ConfigMapGenerator":
		return "configMapGenerator"
	case "SecretGenerator":
		return "secretGenerator"
	case "HelmChart":
		return "helmCharts"
	default:
		return ""
	}
}

func safeGeneratorNameLine(line, name string) bool {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
	return line == "name: "+name || line == `name: "`+name+`"` || line == "name: '"+name+"'"
}
