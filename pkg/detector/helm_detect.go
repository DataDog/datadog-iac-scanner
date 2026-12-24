package detector

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// detectHelmKey locates a finding on a document Helm rendered as a scan of
// that document would, then reports it at the template line its source map
// says wrote it: the text there, or the action whose output the line is, such
// as a value or an include. A line the map does not know, or a document with
// no map, is not located: no line is reported rather than a guessed one.
func (d *DetectLine) detectHelmKey(ctx context.Context, file *model.FileMetadata, searchKey string) model.VulnerabilityLines {
	// The file-level fallback such a finding gets is no line of the template:
	// an ignore comment there does not concern it.
	undetected := model.VulnerabilityLines{Line: undetectedVulnerabilityLine, VulnLines: &[]model.CodeLine{},
		ResolvedFile: file.FilePath, SkipInlineSuppression: true}
	a := file.HelmAttribution
	if a == nil || a.SourceMap == nil {
		return undetected
	}
	renderedLines := strings.Split(a.RenderedContent, "\n")
	kind := model.KindYAML
	if strings.EqualFold(filepath.Ext(file.FilePath), ".json") {
		kind = model.KindJSON
	}
	rendered := &model.FileMetadata{
		FilePath:         file.FilePath,
		OriginalData:     a.RenderedContent,
		Kind:             kind,
		LineInfoDocument: file.LineInfoDocument,
		HasYAMLAliases:   file.HasYAMLAliases,
		Platform:         file.Platform,
	}
	rendered.LinesOriginalData = &renderedLines
	var line int
	if rendered.LineInfoDocument != nil {
		line = renderedLine(renderedKeyPath(searchKey, rendered.LineInfoDocument), rendered)
	} else {
		line = defaultDetectLine{}.DetectLine(ctx, rendered, searchKey, d.outputLines).Line
	}
	origin, ok := a.SourceMap.At(line)
	lines := file.Lines()
	if !ok || origin.Line > len(lines) {
		return undetected
	}
	text := lines[origin.Line-1]
	written := text
	if !origin.Action {
		written = strings.Split(text, ": ")[0]
	}
	return model.VulnerabilityLines{
		Line:                  origin.Line,
		VulnLines:             GetAdjacentVulnLines(origin.Line-1, d.outputLines, lines),
		LineWithVulnerability: written,
		ResolvedFile:          file.FilePath,
		VulnerablilityLocation: model.ResourceLocation{
			Start: model.ResourceLine{Line: origin.Line, Col: origin.Col},
			End:   model.ResourceLine{Line: origin.Line, Col: len(text)},
		},
	}
}

// renderedKeyPath walks searchKey through the rendered document's line-info
// tree and returns the path of the deepest node it names that the document
// has: the key itself, or the parent a missing key would be added to. A value
// selector, such as name={{web}}, picks the first list element whose key has
// that value, or names the key it tests in a mapping; inside a list the braces
// may be left out (name=web). A key containing dots, such as an annotation, is
// matched whole.
func renderedKeyPath(searchKey string, doc map[string]interface{}) []string {
	comps, selectors := searchKeyComponents(searchKey)
	var path []string
	var node interface{} = doc
	for i := 0; i < len(comps); {
		if items, isList := node.([]interface{}); isList {
			key, value := listSelector(comps[i], selectors[i])
			if value != "" {
				index := selectedItem(items, key, value)
				if index < 0 {
					return path
				}
				path = append(path, fmt.Sprint(index))
				if i == len(comps)-1 {
					return append(path, key)
				}
				node = items[index]
				i++
				continue
			}
		}
		n, child, ok := longestChild(node, comps[i:])
		if !ok {
			return path
		}
		path = append(path, strings.Join(comps[i:i+n], "."))
		i += n
		if selector := selectors[i-1]; selector != "" {
			if !selects(child, selector) {
				return path[:len(path)-1]
			}
			if i == len(comps) {
				return path
			}
			// A mapping's selector names the resource: the key after it is
			// in an ancestor, such as spec after metadata.name.
			owner, found := yamlSelectorOwnerPath(doc, path[:len(path)-1], comps[i])
			if !found {
				return path[:len(path)-1]
			}
			path = owner
			node, _ = resolvePath(doc, path)
			continue
		}
		node = child
	}
	return path
}

// searchKeyComponents splits searchKey into its keys, each with the value its
// selector tests, or "" for none.
func searchKeyComponents(searchKey string) (comps, selectors []string) {
	segments, extracted := splitSearchKeySegments(searchKey)
	for i, segment := range segments {
		key, selector := legacySelectorKey(segment, i)
		parts := appendBracketSegment(nil, key, extracted, unquoteWrappedBracketKey)
		comps = append(comps, parts...)
		for range parts {
			selectors = append(selectors, "")
		}
		if selector && len(parts) > 0 {
			selectors[len(selectors)-1] = resolvePlaceholders(segment[len(key)+1:], extracted)
		}
	}
	return comps, selectors
}

// listSelector returns the key and value that select an element of a list.
// A list has no keys, so name=web selects an element even without braces.
func listSelector(comp, selector string) (key, value string) {
	if selector != "" {
		return comp, selector
	}
	if key, value, found := strings.Cut(comp, "="); found && key != "" {
		return key, value
	}
	return comp, ""
}

// renderedLine returns the line of the node at path in the rendered document,
// or -1 for none.
func renderedLine(path []string, rendered *model.FileMetadata) int {
	switch len(path) {
	case 0:
		// A finding on a top-level key the document lacks is on the document.
		return firstKeyLine(rendered.LineInfoDocument)
	case 1:
		// A top-level key has its line among the document's own markers.
		return lineAtPath(rendered.LineInfoDocument, []string{lineInfoKey, "_dd_" + path[0], "_dd_line"})
	}
	if _, err := strconv.Atoi(path[len(path)-1]); err == nil {
		// A list item, such as the container a missing key would be added to,
		// is at its first key, not at the list.
		if item, ok := resolvePath(rendered.LineInfoDocument, path); ok {
			if line := firstKeyLine(item); line > 0 {
				return line
			}
		}
	}
	return GetLineBySearchLine(path, rendered)
}

// firstKeyLine returns the first line of the keys of a mapping in the
// line-info tree, or -1 for none.
func firstKeyLine(node interface{}) int {
	info, _ := childAt(node, lineInfoKey)
	markers, _ := info.(map[string]*model.LineObject)
	first := -1
	for key, marker := range markers {
		if key != "_dd__default" && marker != nil && marker.Line > 0 && (first < 0 || marker.Line < first) {
			first = marker.Line
		}
	}
	return first
}

// longestChild returns the child of node named by the most leading comps
// joined with dots, and how many it took.
func longestChild(node interface{}, comps []string) (taken int, child interface{}, ok bool) {
	for n := len(comps); n > 0; n-- {
		if child, ok := childAt(node, strings.Join(comps[:n], ".")); ok {
			return n, child, true
		}
	}
	return 0, nil, false
}

// selectedItem returns the index of the first item whose key has value, or -1.
func selectedItem(items []interface{}, key, value string) int {
	for i, item := range items {
		if v, ok := childAt(item, key); ok && selects(v, value) {
			return i
		}
	}
	return -1
}

// selects reports whether a rule's selector value names value: a rule prints
// an empty YAML value, such as a name rendered from a missing value, as null.
func selects(value interface{}, selector string) bool {
	if value == nil {
		return selector == "null"
	}
	return fmt.Sprint(value) == selector
}
