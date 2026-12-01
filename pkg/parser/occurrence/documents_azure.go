/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2026 Datadog, Inc.
 */

package occurrence

import (
	"fmt"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"gopkg.in/yaml.v3"
)

const (
	azureJobs       = "jobs"
	azureStages     = "stages"
	azureStage      = "stage"
	azureJob        = "job"
	azureDeployment = "deployment"
)

// azureOccurrences lists direct written declarations, not effective pipeline
// instances. It never expands aliases, templates, conditionals or matrices.
func (e *documentEnumerator) azureOccurrences(f *model.FileMetadata, index int) []model.ResourceOccurrence {
	root, doc, found := e.documentNode(f, index)
	if !found || !azureNode(root, yaml.MappingNode, "!!map") {
		return nil
	}
	fields := azureFields(root)
	forms := 0
	for _, key := range []string{azureStages, azureJobs, "steps", "extends"} {
		if _, ok := fields[key]; ok {
			forms++
		}
	}
	if forms != 1 {
		return nil
	}
	var rows []model.ResourceOccurrence
	lines := e.yamlFile(f).lines
	for _, collection := range []string{azureStages, azureJobs} {
		at, ok := fields[collection]
		if !ok || at < 0 {
			continue
		}
		bound := childSpan(root, at, doc.end, lines).end
		rows = azureSequence(rows, f, root.Content[at+1], collection, model.SourcePath{{Key: collection}}, bound, lines)
	}
	return rows
}

func azureSequence(rows []model.ResourceOccurrence, f *model.FileMetadata, sequence *yaml.Node,
	collection string, base model.SourcePath, bound int, lines []string) []model.ResourceOccurrence {
	if !azureNode(sequence, yaml.SequenceNode, "!!seq") {
		return rows
	}
	spans := itemSpans(sequence, bound, lines)
	for i, node := range sequence.Content {
		fields, kind, name := azureDeclaration(node, collection)
		if kind == "" {
			continue
		}
		path := append(append(model.SourcePath(nil), base...), model.PathSegment{Index: i, IsIndex: true})
		resourcePath := fmt.Sprintf("%s[%d]", collection, i)
		if len(base) > 1 {
			resourcePath = fmt.Sprintf("stages[%d].jobs[%d]", base[1].Index, i)
		}
		location := lineSource(spans[i].start, spans[i].end)
		row := model.ResourceOccurrence{
			File: f.FilePath, Platform: platforms.CICD, ResourceType: "azure_pipelines_" + kind,
			ResourceName: name, ResourcePath: resourcePath, StructuralPath: path, Source: location, LegacySource: location,
		}
		if kind == azureStage {
			if at, ok := fields[azureJobs]; ok && at >= 0 {
				jobsBound := childSpan(node, at, spans[i].end, lines).end
				jobsPath := append(append(model.SourcePath(nil), path...), model.PathSegment{Key: azureJobs})
				rows = azureSequence(rows, f, node.Content[at+1], azureJobs, jobsPath, jobsBound, lines)
			}
		}
		// Existing occurrence matching selects the first structural prefix.
		// Emit children before their stage so child findings retain ownership.
		rows = append(rows, row)
	}
	return rows
}

func azureDeclaration(node *yaml.Node, collection string) (fields map[string]int, kind, name string) {
	if !azureNode(node, yaml.MappingNode, "!!map") || len(node.Content) < 2 {
		return nil, "", ""
	}
	key, value := node.Content[0], node.Content[1]
	if !azureNode(key, yaml.ScalarNode, "!!str") || !azureNode(value, yaml.ScalarNode, "!!str") || value.Value == "" {
		return nil, "", ""
	}
	kind = key.Value
	if !azureDeclarationKind(collection, kind) {
		return nil, "", ""
	}
	fields = azureFields(node)
	discriminators := 0
	for _, name := range []string{azureStage, azureJob, azureDeployment} {
		if _, ok := fields[name]; ok {
			discriminators++
		}
	}
	if discriminators != 1 || fields[kind] != 0 {
		return nil, "", ""
	}
	if kind == azureDeployment {
		kind = "deployment_job"
	}
	return fields, kind, value.Value
}

// Only structural keys are indexed, once per mapping. -1 marks an ambiguous
// or unsupported key, so duplicate collections never select an arbitrary value.
func azureFields(node *yaml.Node) map[string]int {
	fields := make(map[string]int)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		switch key.Value {
		case azureStages, azureJobs, "steps", "extends", azureStage, azureJob, azureDeployment:
			if _, exists := fields[key.Value]; exists || !azureNode(key, yaml.ScalarNode, "!!str") {
				fields[key.Value] = -1
			} else {
				fields[key.Value] = i
			}
		}
	}
	return fields
}

func azureNode(node *yaml.Node, kind yaml.Kind, tag string) bool {
	return node != nil && node.Kind == kind && node.ShortTag() == tag && node.Anchor == "" && node.Style&yaml.TaggedStyle == 0
}

func azureDeclarationKind(collection, kind string) bool {
	switch collection {
	case azureStages:
		return kind == azureStage
	case azureJobs:
		return kind == azureJob || kind == azureDeployment
	}
	return false
}
