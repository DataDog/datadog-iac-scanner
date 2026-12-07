package detector

import (
	"context"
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
// field. An object not mapped to a source document is reported on its file.
func (d *DetectLine) detectKustomizeKey(ctx context.Context, file *model.FileMetadata, searchKey string) model.VulnerabilityLines {
	d.source.mu.Lock()
	defer d.source.mu.Unlock()
	a := file.Kustomize
	index := file.SourceDocumentIndex
	if a == nil || index < 0 {
		return sourceFallback(file, 1)
	}
	documents, err := d.source.load(ctx, file)
	if err != nil || index >= len(documents) {
		return sourceFallback(file, 1)
	}
	start := documents[index].Line
	fallback := sourceFallback(file, start)
	if a.Writers.MayWrite(searchKeyFields(searchKey)) {
		return fallback
	}
	if path, indexed, ok := searchKeyStructure(searchKey); indexed {
		// The text matcher cannot tell the elements of a list apart by index.
		if !ok {
			return fallback
		}
		line, err := d.source.writtenNodeLineStrict(ctx, documents[index], path)
		if err != nil {
			return fallback
		}
		if got, err := sourceLines(file, line, d.outputLines); err == nil {
			return got
		}
		return fallback
	}
	span, ok := documentSpan(file, documents, index)
	if !ok {
		return fallback
	}
	scoped := &model.FileMetadata{FilePath: file.FilePath, OriginalData: strings.Join(span, "\n"), Kind: file.Kind}
	scoped.LinesOriginalData = &span
	// A search that finds nothing is expected here, not a warning.
	quiet := zerolog.Nop().WithContext(ctx)
	got, unmatched := defaultDetectLine{}.detect(quiet, scoped, SourceSearchKey(a, searchKey), d.outputLines)
	if got.Line < 1 || selectsElement(unmatched) {
		return fallback
	}
	shiftLines(&got, start-1)
	got.ResolvedFile = file.FilePath
	return got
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

// searchKeyFields reads the field a search key points at as a source path, for
// asking whether a transformer could have written it: the element selectors in
// the middle of the key (name={{web}}) pick an element and are not fields.
func searchKeyFields(searchKey string) model.SourcePath {
	segments, _ := splitLegacySearchKey(searchKey, splitLiteralDots)
	var path model.SourcePath
	for i, segment := range segments {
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
		if segments[i] == "metadata" && i+2 < len(segments) &&
			(strings.HasPrefix(segments[i+1], "name=") || strings.HasPrefix(segments[i+1], "namespace=")) {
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

	matchLine, matched := uniqueGeneratorNameLine(ctx, cache, entries, attribution.Generator.Name)
	lines := file.Lines()
	if !matched || matchLine < 1 || matchLine > len(lines) ||
		!safeGeneratorNameLine(lines[matchLine-1], attribution.Generator.Name) {
		return 1, ""
	}
	return matchLine, lines[matchLine-1]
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
	default:
		return ""
	}
}

func safeGeneratorNameLine(line, name string) bool {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
	return line == "name: "+name || line == `name: "`+name+`"` || line == "name: '"+name+"'"
}
