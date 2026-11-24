package detector

import (
	"context"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
)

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
