/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package detector

import (
	"context"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

const (
	undetectedVulnerabilityLine = -1
	lineInfoKey                 = "_dd_lines"
	// resource, type, and name; the resource block's own header line is now
	// injected into the remapped plan document (see pkg/parser/json/tfplan.go),
	// so a bare resource-level searchKey can resolve structurally too.
	tfPlanMinAttributePathLen = 3
	// planResourcesSection is the plan section line detection roots plan search keys at.
	planResourcesSection = "resource"
	// planChangesSection is the plan's change list.
	planChangesSection = "resource_changes"
	// planDataSection is the plan's data source section.
	planDataSection = "data"
)

type defaultDetectLine struct {
}

// DetectLine searches vulnerability line if kindDetectLine is not in detectors
func (d defaultDetectLine) DetectLine(ctx context.Context, file *model.FileMetadata, searchKey string,
	outputLines int) model.VulnerabilityLines {
	result, _ := d.detect(ctx, file, searchKey, outputLines)
	return result
}

// detect is DetectLine that also returns the segments of the search key a text
// match did not reach: the line is then the last one matched, the parent of
// what the key names. It is nil when the key was matched whole or resolved
// structurally.
func (d defaultDetectLine) detect(ctx context.Context, file *model.FileMetadata, searchKey string,
	outputLines int) (result model.VulnerabilityLines, unmatched []string) {
	contextLogger := logger.FromContext(ctx)
	detector := &DefaultDetectLineResponse{
		CurrentLine:     0,
		IsBreak:         false,
		FoundAtLeastOne: false,
		ResolvedFile:    file.FilePath,
		ResolvedFiles:   d.prepareResolvedFiles(file.ResolvedFiles),
		File:            file,
	}

	// A native CI document can follow documents that conversion omitted.
	// Text fallback must begin at its recorded written root, not a prior job.
	lines := file.Lines()
	if file.Platform == platforms.CICD && file.YAMLTextLine > 0 && file.YAMLTextLine <= len(lines) {
		detector.CurrentLine = file.YAMLTextLine - 1
	}

	if result, ok := detectCloudFormationLoopLine(file, searchKey, outputLines); ok {
		return result, nil
	}

	if result := structuralLine(searchKey, file, detector.ResolvedFile, outputLines, lines); result != nil {
		return *result, nil
	}

	// YAML aliases have no descendant text at their use. Prefer the exact
	// structural location; a forward text search can reach an unrelated resource
	// and incorrectly inherit its suppression comment.
	if result := detectYAMLStructuralLine(file, searchKey, lines, outputLines); result != nil {
		return *result, nil
	}

	splitSanitized, extractedString := splitLegacySearchKey(searchKey, splitLiteralDots)

	// Numeric segments (e.g. "0" in "rules.0.apiGroups") have no literal text in the
	// source file, so the text-matcher cannot advance through them. handleArrayIndex
	// tries a structured gjson lookup first; on failure it strips numerics and falls
	// back to the text-matcher.
	if indexed, remaining := handleArrayIndex(
		splitSanitized,
		extractedString,
		file,
		detector.ResolvedFile,
		outputLines,
		lines,
		file.Kind == model.KindTerraformPlan,
	); indexed != nil {
		return *indexed, nil
	} else if remaining != nil {
		splitSanitized = remaining
	}

	start, end := model.ResourceLine{}, model.ResourceLine{}
	for i, key := range splitSanitized {
		substr1, substr2 := GenerateSubstrings(ctx, key, extractedString, lines, detector.CurrentLine)

		// BICEP-specific tweaks in order to make bicep files compatible with ARM queries
		if file.Kind == "BICEP" {
			substr1 = strings.ReplaceAll(substr1, "resources", "resource")
			substr1 = strings.ReplaceAll(substr1, "parameters", "param")
			substr1 = strings.ReplaceAll(substr1, "variables", "variable")
		}
		detector, start, end, lines = detector.DetectCurrentLine(substr1, substr2, 0, lines, file.Kind)

		if detector.IsBreak {
			unmatched = splitSanitized[i:]
			break
		}
	}

	if detector.FoundAtLeastOne {
		return model.VulnerabilityLines{
			Line:         detector.CurrentLine + 1,
			VulnLines:    GetAdjacentVulnLines(detector.CurrentLine, outputLines, lines),
			ResolvedFile: detector.ResolvedFile,
			VulnerablilityLocation: model.ResourceLocation{
				Start: start,
				End:   end,
			},
		}, unmatched
	}

	var filePathSplit = strings.Split(file.FilePath, "/")
	contextLogger.Warn().Msgf("Failed to detect line associated with identified result in file %s", filePathSplit[len(filePathSplit)-1])

	return model.VulnerabilityLines{
		Line:         undetectedVulnerabilityLine,
		VulnLines:    &[]model.CodeLine{},
		ResolvedFile: detector.ResolvedFile,
	}, unmatched
}

// structuralLine returns the lines of searchKey in file resolved from its line-info document, as a
// Terraform plan's resource paths and deep anchored keys are, without text matching: nil for a key
// the text matcher locates.
func structuralLine(searchKey string, file *model.FileMetadata, resolvedFile string, outputLines int,
	lines []string) *model.VulnerabilityLines {
	// Terraform plan JSON is remapped under a top-level "resource" key, so the
	// resource block has no source text to match. Resolve the searchKey path
	// structurally (mirroring the legacy searchLine) before any text matching.
	if file.Kind == model.KindTerraformPlan {
		if result := detectTerraformPlanLine(searchKey, file, resolvedFile, outputLines, lines); result != nil {
			return result
		}
	}
	// Deep anchored keys (e.g. Ansible's "name={{task}}.{{module}}.policy.Statement[0].Principal")
	// resolve structurally: the text matcher cannot advance through bracket indices.
	return detectAnchoredLine(searchKey, file, resolvedFile, outputLines, lines)
}

// DetectedColumns returns the columns line detection gives searchKey on line of file, whose line-info
// document it reads: none (0) for a key it resolves from that document, else, as for a line its
// text matcher matches, the line's indent and its length.
func DetectedColumns(file *model.FileMetadata, searchKey string, line int) (start, end int) {
	lines := file.Lines()
	if line < 1 || line > len(lines) || structuralLine(searchKey, file, file.FilePath, 0, lines) != nil {
		return 0, 0
	}
	text := lines[line-1]
	return strings.Index(text, strings.TrimSpace(text)), len(text)
}

// detectTerraformPlanLine resolves a plan searchKey (e.g. "type[name].attr")
// against the remapped "resource.type.name" document. Returns nil when the path
// cannot be resolved so the caller can fall back to text matching.
func detectTerraformPlanLine(
	searchKey string,
	file *model.FileMetadata,
	resolvedFile string,
	outputLines int,
	lines []string,
) *model.VulnerabilityLines {
	path, explicitResourcePath := terraformPlanPath(searchKey)
	if declaration, ok := terraformPlanDeclarationPath(searchKey, file.LineInfoDocument); ok {
		path, explicitResourcePath = declaration, true
	}
	if len(path) < tfPlanMinAttributePathLen && !explicitResourcePath {
		return nil
	}
	lineNr := GetLineBySearchLine(path, file)
	if lineNr <= 0 {
		// A path into a JSON-encoded attribute (a policy document, which rules
		// read decoded) ends on the line holding the encoded value.
		if encoded, ok := encodedAttributePath(path, file.LineInfoDocument); ok {
			lineNr = GetLineBySearchLine(encoded, file)
		}
	}
	// lineNr == 1 means _dd_lines were computed from minified (single-line) JSON;
	// the plan opening "{" sits on line 1 so that value is never a real attribute
	// line. Fall through to text matching, which runs on the pretty-printed content.
	if lineNr <= 1 || lineNr > len(lines) {
		return nil
	}
	return &model.VulnerabilityLines{
		Line:         lineNr,
		VulnLines:    GetAdjacentVulnLines(lineNr-1, outputLines, lines),
		ResolvedFile: resolvedFile,
		VulnerablilityLocation: model.ResourceLocation{
			Start: model.ResourceLine{Line: lineNr},
			End:   model.ResourceLine{Line: lineNr},
		},
	}
}

// LineInfoSections returns the sections of a file's line-info document, beyond
// the ones it always holds, that line detection reads to locate searchKey:
// for a Terraform plan, data sources or changes under an explicit path,
// and both sections for deep anchors, which search the document as a whole.
func LineInfoSections(kind model.FileKind, searchKey string) []string {
	if kind != model.KindTerraformPlan {
		return nil
	}
	// Classify the anchored syntax before expanding an explicit path:
	// expandSearchKeyPath drops the value anchor, so its key alone can look
	// like a section name even when the selected object lives elsewhere.
	segments, extracted := splitSearchKeySegments(searchKey)
	if _, rest, anchored := parseAnchoredPrefix(segments, extracted); anchored {
		if hasNumericIndex(expandKeyPath(rest, extracted)) {
			return []string{planDataSection, planChangesSection}
		}
		return nil
	}
	comps := expandSearchKeyPath(searchKey)
	if _, ok := changeListPath(comps); ok {
		return []string{planChangesSection}
	}
	if len(comps) > 0 && comps[0] == planDataSection {
		return []string{planDataSection}
	}
	return nil
}

// terraformPlanDeclarationPath returns the plan path of a searchKey on a
// declaration that only the plan's configuration holds: a path rooted at
// "configuration" as it is, and an HCL-style "output[name]" or
// "variable[name]" key as the path of the only module declaring it.
func terraformPlanDeclarationPath(searchKey string, doc map[string]interface{}) ([]string, bool) {
	comps := expandSearchKeyPath(searchKey)
	if len(comps) == 0 {
		return nil, false
	}
	if comps[0] == "configuration" {
		return comps, true
	}
	section, ok := map[string]string{"output": "outputs", "variable": "variables"}[comps[0]]
	if !ok || len(comps) < 2 {
		return nil, false
	}
	var declarations [][]string
	var walk func(module interface{}, path []string)
	walk = func(module interface{}, path []string) {
		if declared, ok := childAt(module, section); ok {
			if _, ok := childAt(declared, comps[1]); ok {
				declarations = append(declarations, append(append([]string{}, path...), section, comps[1]))
			}
		}
		calls, _ := childAt(module, "module_calls")
		callMap, _ := calls.(map[string]interface{})
		for name, call := range callMap {
			if child, ok := childAt(call, "module"); ok && name != lineInfoKey {
				walk(child, append(append([]string{}, path...), "module_calls", name, "module"))
			}
		}
	}
	if root, ok := resolvePath(doc, []string{"configuration", "root_module"}); ok {
		walk(root, []string{"configuration", "root_module"})
	}
	if len(declarations) != 1 {
		return nil, false
	}
	return append(declarations[0], comps[2:]...), true
}

// encodedAttributePath returns the prefix of a plan path ending at a string
// attribute when the path continues inside it: the attribute holds a JSON
// document the rule decoded, such as an IAM policy.
func encodedAttributePath(path []string, doc map[string]interface{}) ([]string, bool) {
	var node interface{} = doc
	for i, seg := range path {
		child, ok := childAt(node, seg)
		if !ok {
			return nil, false
		}
		if _, isString := child.(string); isString {
			return path[:i+1], i+1 < len(path)
		}
		node = child
	}
	return nil, false
}

// terraformPlanPath turns a plan searchKey into structural path components for
// GetLineBySearchLine, rooted at the plan's top-level "resource" key; see
// expandSearchKeyPath for the expansion rules. A key rooted at the change list
// (see changeListPath), or at the plan's "data" section, is a path from the
// plan's root instead.
func terraformPlanPath(searchKey string) ([]string, bool) {
	comps := expandSearchKeyPath(searchKey)
	if path, ok := changeListPath(comps); ok {
		return path, true
	}
	if len(comps) > 0 && comps[0] == planDataSection {
		return comps, true
	}
	explicitResourcePath := len(comps) > 0 && comps[0] == planResourcesSection
	if explicitResourcePath {
		comps = comps[1:]
	}
	return append([]string{planResourcesSection}, comps...), explicitResourcePath
}

// changeListPath returns the plan path of a key rooted at resource_changes,
// with or without the explicit "resource" root: one naming a change by its
// position, as a finding on a deposed object or on a resource only the change
// list holds does.
func changeListPath(comps []string) ([]string, bool) {
	if len(comps) > 1 && comps[0] == planResourcesSection && comps[1] == planChangesSection {
		comps = comps[1:]
	}
	return comps, len(comps) > 0 && comps[0] == planChangesSection
}

// handleArrayIndex handles paths that contain numeric segments. It first attempts a
// structured gjson lookup (precise, handles array indices and numeric map keys). On
// failure it strips numerics and returns the remainder for the text-matcher fallback.
// Returns (nil, nil) when no numeric segment is present.
func handleArrayIndex(
	splitSanitized []string,
	extractedString [][]string,
	file *model.FileMetadata,
	resolvedFile string,
	outputLines int,
	lines []string,
	skipStructuredLookup bool,
) (result *model.VulnerabilityLines, remaining []string) {
	hasNumeric := false
	for _, seg := range splitSanitized {
		if _, err := strconv.Atoi(seg); err == nil {
			hasNumeric = true
			break
		}
	}
	if !hasNumeric {
		return nil, nil
	}

	if !skipStructuredLookup {
		// Strip value anchors (key=value → key) so gjson receives a pure key path.
		// Paths with mid-path anchors (e.g. "meta.name={{pod}}.spec...") resolve to a
		// nonexistent gjson path and return -1, falling through to the text-matcher.
		structPath := extractStructuralPath(splitSanitized, extractedString)
		if lineNr := GetLineBySearchLine(structPath, file); lineNr > 0 && lineNr <= len(lines) {
			result := model.VulnerabilityLines{
				Line:         lineNr,
				VulnLines:    GetAdjacentVulnLines(lineNr-1, outputLines, lines),
				ResolvedFile: resolvedFile,
				VulnerablilityLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: lineNr},
					End:   model.ResourceLine{Line: lineNr},
				},
			}
			return &result, nil
		}
	}

	filtered := splitSanitized[:0]
	for _, s := range splitSanitized {
		if _, err := strconv.Atoi(s); err != nil {
			filtered = append(filtered, s)
		}
	}
	return nil, filtered
}

// extractStructuralPath converts a sanitized segment list into a plain key path for
// GetLineBySearchLine: resolves {{N}} placeholders, strips value anchors (key=value →
// key), and preserves numeric indices.
func extractStructuralPath(segments []string, extracted [][]string) []string {
	result := make([]string, 0, len(segments))
	for _, seg := range segments {
		seg = resolvePlaceholders(seg, extracted)
		if idx := strings.Index(seg, "="); idx >= 0 {
			seg = seg[:idx]
		}
		if seg != "" {
			result = append(result, seg)
		}
	}
	return result
}

func (d defaultDetectLine) prepareResolvedFiles(resFiles map[string]model.ResolvedFile) map[string]model.ResolvedFileSplit {
	resolvedFiles := make(map[string]model.ResolvedFileSplit)
	for f, res := range resFiles {
		resolvedFiles[f] = model.ResolvedFileSplit{
			Path:  res.Path,
			Lines: *res.LinesContent,
		}
	}
	return resolvedFiles
}

func detectYAMLStructuralLine(file *model.FileMetadata, searchKey string, lines []string, outputLines int) *model.VulnerabilityLines {
	if (file.Kind == model.KindYAML || file.Kind == model.KindYML) && file.LineInfoDocument != nil {
		path, anchored := LegacyPathComponents(searchKey)
		selectorAlias := anchored && yamlAliasLineByPath(path, file) > 0
		if anchored {
			path = yamlAliasSearchPath(searchKey, file.LineInfoDocument)
			if len(path) == 0 {
				return nil
			}
		}
		line := yamlAliasLineByPath(path, file)
		if line <= 0 && selectorAlias {
			// The selector prefix was aliased, but its target can be a written sibling.
			// Do not let forward text matching stop at the selector's alias instead.
			line = GetLineBySearchLine(path, file)
		}
		if line > 0 && line <= len(lines) {
			return &model.VulnerabilityLines{Line: line, VulnLines: GetAdjacentVulnLines(line-1, outputLines, lines),
				ResolvedFile: file.FilePath, VulnerablilityLocation: model.ResourceLocation{
					Start: model.ResourceLine{Line: line}, End: model.ResourceLine{Line: line}}}
		}
	}
	return nil
}

// Follow values and array markers together. Only scanner-owned, non-serialized
// alias provenance opts a path into use-site attribution; inline locations keep
// the existing detector behavior, including its legacy value selectors.
func yamlAliasLineByPath(path []string, file *model.FileMetadata) int {
	var current interface{} = file.LineInfoDocument
	var markers map[string]*model.LineObject
	var arrayMarkers []map[string]*model.LineObject
	for _, segment := range path {
		if _, ok := current.([]interface{}); ok {
			markers = yamlAliasElementMarkers(arrayMarkers, segment)
		} else if info, ok := childAt(current, lineInfoKey); ok {
			markers, _ = info.(map[string]*model.LineObject)
		}
		marker := markers["_dd_"+segment]
		if marker != nil && marker.Alias {
			return marker.Line
		}
		next, ok := childAt(current, segment)
		if !ok {
			return yamlAliasDefaultLine(markers)
		}
		if marker != nil {
			arrayMarkers = marker.Arr
		} else {
			arrayMarkers = nil
		}
		if _, ok := current.([]interface{}); !ok {
			markers = nil
		}
		current = next
	}
	return yamlAliasDefaultLine(markers)
}

func yamlAliasDefaultLine(markers map[string]*model.LineObject) int {
	if marker := markers["_dd__default"]; marker != nil && marker.Alias {
		return marker.Line
	}
	return -1
}

func yamlAliasElementMarkers(markers []map[string]*model.LineObject, segment string) map[string]*model.LineObject {
	index, err := strconv.Atoi(segment)
	if err != nil || index < 0 || index >= len(markers) {
		return nil
	}
	return markers[index]
}
