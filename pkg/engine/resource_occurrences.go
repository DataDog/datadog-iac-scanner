/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package engine

import (
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
)

func (q *QueryContext) occurrencesFor(documentID string) []*model.ResourceOccurrence {
	if q.findings == nil || q.findings.routing == nil {
		return nil
	}
	return q.findings.routing.Occurrences(documentID)
}

// resolveResourceOccurrences is the inventory side of finding decoding. Use
// the rule's document and path, since the location can explain the result
// with source written in a different file.
func resolveResourceOccurrences(
	platform string, occurrences []*model.ResourceOccurrence, path model.SourcePath, searchKey string, line int,
	override model.TerraformBlock,
) []*model.ResourceOccurrence {
	if len(occurrences) == 0 {
		return nil
	}
	if platform == platforms.Terraform {
		if override.Kind != "" {
			return terraformBlockOccurrences(occurrences, override)
		}
		return terraformOccurrences(occurrences, path, searchKey)
	}
	if path != nil {
		return structuredDocumentOccurrence(platform, occurrences, path)
	}
	return legacyDocumentOccurrence(platform, occurrences, searchKey, line)
}

func structuredDocumentOccurrence(
	platform string, occurrences []*model.ResourceOccurrence, path model.SourcePath,
) []*model.ResourceOccurrence {
	if platform == platforms.Ansible && len(path) > 0 && path[0].IsIndex {
		path = append(model.SourcePath{{Key: "playbooks"}}, path...)
	}
	for _, o := range occurrences {
		if len(path) >= len(o.StructuralPath) && slices.Equal(path[:len(o.StructuralPath)], o.StructuralPath) {
			return []*model.ResourceOccurrence{o}
		}
	}
	return nil
}

func legacyDocumentOccurrence(
	platform string, occurrences []*model.ResourceOccurrence, searchKey string, line int,
) []*model.ResourceOccurrence {
	if line > 0 {
		if o := dottedLegacyOccurrence(occurrences, searchKey, line); o != nil && legacySourceOccurrence(occurrences, line) == o {
			return []*model.ResourceOccurrence{o}
		}
	}
	parts, anchored := detector.LegacyPathComponents(searchKey)
	for _, o := range occurrences {
		if matchesLegacyPath(parts, o.StructuralPath) {
			return []*model.ResourceOccurrence{o}
		}
	}
	if o := dottedLegacyOccurrence(occurrences, searchKey, 0); o != nil {
		return []*model.ResourceOccurrence{o}
	}
	if len(parts) == 0 || anchored ||
		(platform == platforms.CloudFormation && slices.Equal(parts, []string{"Resources"})) {
		if platform == platforms.CloudFormation {
			return cloudFormationCollectionOccurrence(occurrences, line)
		}
		if o := legacySourceOccurrence(occurrences, line); o != nil {
			return []*model.ResourceOccurrence{o}
		}
	}
	return nil
}

// dottedLegacyOccurrence recovers a literal keyed entry from an unescaped
// legacy path. Prefer the longest entry whose written span holds line.
// A zero line permits any matching entry when the path has no structural match.
func dottedLegacyOccurrence(occurrences []*model.ResourceOccurrence, searchKey string, line int) *model.ResourceOccurrence {
	collection, rest, _ := strings.Cut(searchKey, ".")
	if !strings.Contains(rest, ".") {
		return nil
	}
	var best *model.ResourceOccurrence
	longest := 0
	for _, o := range occurrences {
		path := o.StructuralPath
		if len(path) != 2 || path[0].Key != collection || path[1].IsIndex {
			continue
		}
		name := path[1].Key
		if len(name) <= longest || !strings.Contains(name, ".") {
			continue
		}
		if line > 0 && !legacySpanContains(o, line) {
			continue
		}
		tail, ok := strings.CutPrefix(rest, name)
		if ok && (tail == "" || tail[0] == '.' || tail[0] == '[') {
			best, longest = o, len(name)
		}
	}
	return best
}

func matchesLegacyPath(parts []string, path model.SourcePath) bool {
	if len(parts) < len(path) {
		return false
	}
	for i, segment := range path {
		key := segment.Key
		if segment.IsIndex {
			key = strconv.Itoa(segment.Index)
		}
		if parts[i] != key {
			return false
		}
	}
	return true
}

// legacySourceOccurrence selects an occurrence with unambiguous written
// provenance.
func legacySourceOccurrence(occurrences []*model.ResourceOccurrence, line int) *model.ResourceOccurrence {
	if line < 1 {
		return nil
	}
	var match *model.ResourceOccurrence
	for _, o := range occurrences {
		if !legacySpanContains(o, line) {
			continue
		}
		if match == nil || strictOccurrenceChild(o, match) {
			match = o
		}
	}
	// A child is unambiguous only when every other containing declaration is
	// its structural ancestor. Overlapping siblings remain ambiguous.
	for _, o := range occurrences {
		if o != match && legacySpanContains(o, line) && !strictOccurrenceChild(match, o) {
			return nil
		}
	}

	return match
}

func strictOccurrenceChild(child, parent *model.ResourceOccurrence) bool {
	return len(child.StructuralPath) > len(parent.StructuralPath) &&
		slices.Equal(child.StructuralPath[:len(parent.StructuralPath)], parent.StructuralPath) &&
		child.LegacySource.Start.Line >= parent.LegacySource.Start.Line &&
		child.LegacySource.End.Line <= parent.LegacySource.End.Line
}

func legacySpanContains(o *model.ResourceOccurrence, line int) bool {
	start := o.LegacySource.Start.Line
	return start > 0 && line >= start && line <= o.LegacySource.End.Line
}

// Generated CloudFormation IDs share the collection's compatibility line.
// Prefer the first logical ID there as the inventory did before loop spans.
func cloudFormationCollectionOccurrence(occurrences []*model.ResourceOccurrence, line int) []*model.ResourceOccurrence {
	if line < 1 {
		return nil
	}
	for _, o := range occurrences {
		if o.LegacyCollectionLine == line || (o.LegacySource.Start.Line == line && o.LegacySource.End.Line == line) {
			return []*model.ResourceOccurrence{o}
		}
	}
	if o := legacySourceOccurrence(occurrences, line); o != nil {
		return []*model.ResourceOccurrence{o}
	}
	return nil
}

// TerraformOccurrences resolves resource occurrences for a Terraform finding.
func TerraformOccurrences(occurrences []*model.ResourceOccurrence, path model.SourcePath, key string) []*model.ResourceOccurrence {
	return terraformOccurrences(occurrences, path, key)
}

// TerraformBlockOccurrences resolves resource occurrences matching block.
func TerraformBlockOccurrences(occurrences []*model.ResourceOccurrence, block model.TerraformBlock) []*model.ResourceOccurrence {
	return terraformBlockOccurrences(occurrences, block)
}

func terraformOccurrences(occurrences []*model.ResourceOccurrence, path model.SourcePath, key string) []*model.ResourceOccurrence {
	block, _ := OverrideFindingPath(path, key)
	if block.Type == "" || block.Name == "" {
		return nil
	}
	matched := terraformBlockOccurrences(occurrences, block)
	if len(matched) == 0 && block.Kind == "" {
		block.Kind = dataRoot
		matched = terraformBlockOccurrences(occurrences, block)
	}
	return matched
}

func terraformBlockOccurrences(occurrences []*model.ResourceOccurrence, block model.TerraformBlock) []*model.ResourceOccurrence {
	kind := block.Kind
	if kind == "" {
		kind = terraformResourceBlock
	}
	if index := strings.IndexByte(block.Name, '['); index > 0 && strings.HasSuffix(block.Name, "]") {
		if instances := terraformInstanceOccurrences(occurrences, kind, block.Type, block.Name[:index], block.Name); len(instances) > 0 {
			return instances
		}
		block.Name = block.Name[:index]
	}
	return terraformDeclaredOccurrences(occurrences, kind, block.Type, block.Name)
}

func terraformInstanceOccurrences(
	occurrences []*model.ResourceOccurrence, kind, typ, baseName, instanceName string,
) []*model.ResourceOccurrence {
	// Root projection keys retain the evaluated suffix while inventory paths use
	// the written label. Match kind and type before the address to exclude a
	// same-named data source from a managed-resource result (and vice versa).
	addressSuffix := typ + "." + instanceName
	if kind == dataRoot {
		addressSuffix = "data." + addressSuffix
	}
	var instances []*model.ResourceOccurrence
	for _, occurrence := range occurrences {
		path := occurrence.StructuralPath
		if len(path) < 3 || path[0].Key != kind || path[1].Key != typ || path[2].Key != baseName || occurrence.Terraform == nil {
			continue
		}
		if strings.HasSuffix(occurrence.Terraform.Address, addressSuffix) {
			instances = append(instances, occurrence)
		}
	}
	return instances
}

func terraformDeclaredOccurrences(
	occurrences []*model.ResourceOccurrence, kind, typ, name string,
) []*model.ResourceOccurrence {
	var matched []*model.ResourceOccurrence
	for _, o := range occurrences {
		path := o.StructuralPath
		if len(path) >= 3 && path[0].Key == kind && path[1].Key == typ && path[2].Key == name {
			matched = append(matched, o)
		}
	}
	return matched
}

// callerOccurrences rebinds a finding on a shared rule document to the
// declaration instances of the caller whose document was deduplicated.
func CallerOccurrences(source, caller []*model.ResourceOccurrence) []*model.ResourceOccurrence {
	var matched []*model.ResourceOccurrence
	for _, occurrence := range source {
		for _, candidate := range caller {
			if slices.Equal(occurrence.StructuralPath, candidate.StructuralPath) {
				matched = append(matched, candidate)
			}
		}
	}
	return matched
}
