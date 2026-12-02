/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"errors"
	pathpkg "path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

const (
	terraformResourceBlock  = "resource"
	terraformDataBlock      = "data"
	dataRoot                = "data"
	terraformDataTypePrefix = "data."
	terraformLifecycleBlock = "lifecycle"
)

func asStringMap(v interface{}) (map[string]interface{}, bool) {
	switch m := v.(type) {
	case map[string]interface{}:
		return m, true
	case model.Document:
		return m, true
	}
	return nil, false
}

// CloneModuleAttribution returns a shallow copy of attr with its ModulePath
// slice copied so callers can mutate locations without aliasing.
func CloneModuleAttribution(attr *model.ModuleAttribution) *model.ModuleAttribution {
	if attr == nil {
		return nil
	}
	clone := *attr
	if len(attr.ModulePath) > 0 {
		clone.ModulePath = append([]model.ModulePathHop(nil), attr.ModulePath...)
	}
	return &clone
}

// ModuleAttributionForResource returns the attribution of the resource the
// finding was raised on, with the control of the flagged line, its call site
// narrowed to the argument setting that line when one does, and its code
// location narrowed to the flagged region inside the module.
func ModuleAttributionForResource(
	attrs map[model.TerraformBlock]*model.ModuleAttribution, v *model.Vulnerability,
) *model.ModuleAttribution {
	if len(attrs) == 0 {
		return nil
	}
	key := v.TerraformBlock
	attr := attrs[key]
	if key.Kind == "" && key.Name != "" {
		// Legacy keys may omit resource/data. Prefer an explicitly reported
		// data type, then the resource, then a data-only declaration.
		key.Kind = terraformResourceBlock
		if strings.HasPrefix(v.ResourceType, terraformDataTypePrefix) {
			key.Kind = terraformDataBlock
		}
		attr = attrs[key]
		if attr == nil && key.Kind == terraformResourceBlock {
			key.Kind = terraformDataBlock
			attr = attrs[key]
		}
	}
	if attr == nil {
		// An attribute path such as tags.Name can look like a resource key.
		// Retain the exact, unique declaration match when the key misses.
		attr = moduleAttributionAtDeclaration(attrs, v)
	}
	clone := CloneModuleAttribution(attr)
	if clone == nil {
		return nil
	}
	if arg := moduleArgumentAt(clone.Arguments, v.FileName, v.Line); arg != nil {
		clone.ArgumentControl = arg.Control
		if arg.Control == model.ArgumentControlCaller {
			clone.CallSite = arg.CallSite
		}
	}
	clone.Arguments = nil
	if override := v.TerraformOverride; override != nil && override.SourceFileID != "" {
		clone.ModuleCodeLocation.Filename = pathpkg.Join(pathpkg.Dir(clone.ModuleCodeLocation.Filename), filepath.Base(v.FileName))
	}
	NarrowCodeLocation(&clone.ModuleCodeLocation, v)
	return clone
}

func moduleAttributionAtDeclaration(
	attrs map[model.TerraformBlock]*model.ModuleAttribution, v *model.Vulnerability,
) *model.ModuleAttribution {
	start := v.BlockLocation.Start
	if override := v.TerraformOverride; override != nil {
		start = override.DeclarationStart
	}
	if start.Line < 1 {
		return nil
	}
	var match *model.ModuleAttribution
	for block, attr := range attrs {
		if attr == nil || (block.Type != v.ResourceType && terraformDataTypePrefix+block.Type != v.ResourceType) {
			continue
		}
		location := attr.ModuleCodeLocation
		if location.LineStart != start.Line || location.ColumnStart != start.Col {
			continue
		}
		if match != nil {
			return nil
		}
		match = attr
	}
	return match
}

func moduleArgumentAt(args []model.ModuleArgument, filename string, line int) *model.ModuleArgument {
	var narrowest *model.ModuleArgument
	for i := range args {
		arg := &args[i]
		if line < arg.LineStart || line > arg.LineEnd ||
			(arg.Filename != "" && filepath.Base(arg.Filename) != filepath.Base(filename)) {
			continue
		}
		if narrowest == nil || arg.LineEnd-arg.LineStart < narrowest.LineEnd-narrowest.LineStart {
			narrowest = arg
		}
	}
	return narrowest
}

// NarrowCodeLocation narrows the module code location to the region reports
// highlight for the finding: the remediation location when it lies within the
// vulnerable region, the vulnerable region otherwise, with a non-empty column
// range like the SARIF primary location. It is left as is when the finding
// carries no region.
func NarrowCodeLocation(location *model.SourceLocation, v *model.Vulnerability) {
	region := v.VulnerabilityLocation
	if region.Start.Line < 1 {
		return
	}
	if remediation := v.RemediationLocation; remediation.Start.Line >= region.Start.Line &&
		remediation.End.Line <= region.End.Line {
		region = remediation
	}
	location.LineStart = region.Start.Line
	location.LineEnd = max(region.End.Line, region.Start.Line)
	location.ColumnStart = max(region.Start.Col, 1)
	location.ColumnEnd = region.End.Col
	if location.LineEnd == location.LineStart && location.ColumnEnd <= location.ColumnStart {
		location.ColumnEnd = location.ColumnStart + 1
	}
}

// TerraformFindingSource selects the source file for a finding on an effective
// block and returns the declaration key for inventory association.
func TerraformFindingSource(
	file *model.FileMetadata, path model.SourcePath, searchKey string,
) (*model.TerraformOverrideFinding, model.TerraformBlock) {
	return terraformFindingSource(file, path, searchKey)
}

func terraformFindingSource(
	file *model.FileMetadata, path model.SourcePath, searchKey string,
) (*model.TerraformOverrideFinding, model.TerraformBlock) {
	if len(file.TerraformOverrides) == 0 {
		return nil, model.TerraformBlock{}
	}
	key, field := OverrideFindingPath(path, searchKey)
	source := file.TerraformOverrides[key]
	if key.Kind == "" {
		if source != nil {
			key.Kind = terraformDataBlock
		} else {
			key.Kind = terraformResourceBlock
			source = file.TerraformOverrides[key]
		}
	}
	if source == nil {
		return nil, model.TerraformBlock{}
	}
	sourceID := source.Fields[field]
	return &model.TerraformOverrideFinding{
		SourceFileID: sourceID, DeclarationStart: source.DeclarationStart,
	}, key
}

// OverrideFindingPath decodes the block key and top-level property name from a
// structured source path or legacy search key.
func OverrideFindingPath(path model.SourcePath, searchKey string) (block model.TerraformBlock, property string) {
	if len(path) >= 3 && !path[0].IsIndex && !path[1].IsIndex && !path[2].IsIndex {
		key := model.TerraformBlock{Kind: path[0].Key, Type: path[1].Key, Name: path[2].Key}
		if len(path) > 3 && !path[3].IsIndex {
			field := path[3].Key
			if field == terraformLifecycleBlock && len(path) > 4 && !path[4].IsIndex {
				field += "." + path[4].Key
			}
			return key, field
		}
		return key, ""
	}
	return legacyOverrideFindingPath(searchKey)
}

func legacyOverrideFindingPath(searchKey string) (block model.TerraformBlock, property string) {
	key, kind := searchKey, ""
	if rest, explicit := strings.CutPrefix(key, "resource."); explicit {
		kind, key = terraformResourceBlock, rest
	} else if rest, explicit := strings.CutPrefix(key, "data."); explicit {
		kind, key = terraformDataBlock, rest
	}
	typ, name, tail := legacyTerraformBlockPath(key)
	tail = strings.TrimLeft(tail, "./")
	field := tail
	if end := strings.IndexAny(tail, "[./"); end >= 0 {
		field = tail[:end]
		if field == terraformLifecycleBlock {
			if next := strings.IndexAny(tail[end:], "./"); next >= 0 {
				member := tail[end+next+1:]
				if stop := strings.IndexAny(member, "[./"); stop >= 0 {
					member = member[:stop]
				}
				field += "." + member
			}
		}
	}
	return model.TerraformBlock{Kind: kind, Type: typ, Name: name}, field
}

func legacyTerraformBlockPath(key string) (typ, name, tail string) {
	end := strings.IndexAny(key, "[./")
	if end < 0 {
		return key, "", ""
	}
	typ, label := key[:end], key[end+1:]
	if key[end] == '[' {
		name, tail, _ = strings.Cut(label, "]")
	} else if split := strings.IndexAny(label, "[./"); split >= 0 {
		name, tail = label[:split], label[split:]
	} else {
		name = label
	}
	name = strings.Trim(name, `"'`)
	name = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(name, "{{"), "}}"), `"'`)
	return typ, name, tail
}

func (q *QueryContext) findingSourceFile(file *model.FileMetadata, override *model.TerraformOverrideFinding) *model.FileMetadata {
	if override != nil && override.SourceFileID != "" {
		if written := q.Files[override.SourceFileID]; written != nil {
			return written
		}
	}
	return file
}

func isJSONTerraformConfig(filePath string) bool {
	lower := strings.ToLower(filePath)
	return strings.HasSuffix(lower, ".tf.json") || strings.HasSuffix(lower, ".tofu.json")
}

func (q *QueryContext) locateStructuredFinding(
	ctx context.Context, file *model.FileMetadata, override *model.TerraformOverrideFinding, path model.SourcePath, d *detector.DetectLine,
) (model.VulnerabilityLines, error) {
	if override == nil || override.SourceFileID == "" || !isJSONTerraformConfig(file.FilePath) {
		return q.locateWrittenSource(ctx, file, path, d)
	}
	key := terraformLegacyPath(path)
	if key == "" {
		return model.VulnerabilityLines{}, errors.New("incomplete Terraform block path")
	}
	lines := d.DetectLine(ctx, file, key)
	if lines.Line < 1 {
		return lines, errors.New("no written location in the Terraform JSON override")
	}
	return lines, nil
}

// TerraformLegacyPath formats a structured Terraform SourcePath as a legacy search key.
func TerraformLegacyPath(path model.SourcePath) string {
	return terraformLegacyPath(path)
}

func terraformLegacyPath(path model.SourcePath) string {
	if len(path) < 3 {
		return ""
	}
	var key strings.Builder
	if path[0].Key == terraformDataBlock {
		key.WriteString(terraformDataTypePrefix)
	}
	key.WriteString(path[1].Key)
	key.WriteString("[{{" + path[2].Key + "}}]")
	for _, part := range path[3:] {
		if part.IsIndex {
			key.WriteString("[" + strconv.Itoa(part.Index) + "]")
			continue
		}
		key.WriteByte('.')
		key.WriteString(part.Key)
	}
	return key.String()
}
