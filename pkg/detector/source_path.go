/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package detector

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"gopkg.in/yaml.v3"
)

const sourceReferenceKey = "$ref"

type pathDetector interface {
	DetectPath(context.Context, *model.FileMetadata, model.SourcePath, int) (model.VulnerabilityLines, error)
}

// sourceDocumentCache retains the current written-source snapshot for structured
// paths and generator entries. Legacy marker trees are not source authority.
type sourceDocumentCache struct {
	mu              sync.Mutex
	kind            model.FileKind
	lines           []string
	originalSource  string
	documents       []*yaml.Node
	byLine          map[int]int
	textCoordinates bool
	jsonDocuments   []*jsonSourceNode
	mappings        map[*yaml.Node]*sourceMapping
}

type sourceMember struct {
	value *yaml.Node
	line  int
}
type sourceMapping struct {
	members              map[string]sourceMember
	transformed, complex bool
}

// DetectPath resolves written syntax without interpreting legacy search keys or
// reading markers from a resolved/transformed document.
func (d *DetectLine) DetectPath(ctx context.Context, file *model.FileMetadata, path model.SourcePath) (model.VulnerabilityLines, error) {
	if err := ctx.Err(); err != nil {
		return model.VulnerabilityLines{}, err
	}
	if impl, ok := d.detectors[file.Kind].(pathDetector); ok {
		return impl.DetectPath(ctx, file, path, d.outputLines)
	}
	if file.Kind == model.KindKUSTOMIZE {
		return d.detectKustomizePath(ctx, file, path)
	}
	if file.Kind != model.KindYAML && file.Kind != model.KindJSON {
		return model.VulnerabilityLines{}, fmt.Errorf("structured source paths unsupported for %s", file.Kind)
	}
	d.source.mu.Lock()
	defer d.source.mu.Unlock()
	if file.Kind == model.KindJSON {
		line, err := d.source.jsonLine(ctx, file, path)
		if err != nil {
			return model.VulnerabilityLines{}, err
		}
		return sourceLines(file, line, d.outputLines)
	}
	documents, err := d.source.load(ctx, file)
	if err != nil {
		return model.VulnerabilityLines{}, err
	}
	index := file.SourceDocumentIndex
	if file.Platform == platforms.CICD && file.YAMLSourceLine > 0 {
		var found bool
		index, found = d.source.byLine[file.YAMLSourceLine]
		if !found {
			return model.VulnerabilityLines{}, fmt.Errorf("source document line unavailable")
		}
	}
	if index < 0 || index >= len(documents) {
		return model.VulnerabilityLines{}, fmt.Errorf("source document index unavailable")
	}
	line, err := d.source.writtenNodeLine(ctx, documents[index], path)
	if err != nil {
		return model.VulnerabilityLines{}, err
	}
	return sourceLines(file, line, d.outputLines)
}

func (cache *sourceDocumentCache) matchesYAMLSource(file *model.FileMetadata, lines []string) bool {
	nativeCI := file.Platform == platforms.CICD
	return cache.documents != nil && cache.kind == file.Kind &&
		cache.textCoordinates == nativeCI && (!nativeCI || cache.originalSource == file.OriginalData) &&
		sameSourceLines(lines, cache.lines)
}

func (d *DetectLine) detectKustomizePath(
	ctx context.Context, file *model.FileMetadata, path model.SourcePath,
) (model.VulnerabilityLines, error) {
	d.source.mu.Lock()
	defer d.source.mu.Unlock()
	if file.Kustomize != nil && file.Kustomize.Generator != nil {
		result := generatorLine(ctx, file, &d.source)
		if err := ctx.Err(); err != nil {
			return model.VulnerabilityLines{}, err
		}
		return result, nil
	}
	documents, err := d.source.load(ctx, file)
	if err != nil {
		return kustomizePathFallback(ctx, file, 1)
	}
	return d.kustomizeWrittenPath(ctx, file, path, documents)
}

func (d *DetectLine) kustomizeWrittenPath(ctx context.Context, file *model.FileMetadata, path model.SourcePath,
	documents []*yaml.Node) (model.VulnerabilityLines, error) {
	index := file.SourceDocumentIndex
	if file.Kustomize != nil && (index < 0 || index >= len(documents)) {
		return sourceFallback(file, unmappedStart(file, documents)), nil
	}
	if index < 0 || index >= len(documents) {
		return sourceFallback(file, 1), nil
	}
	// A location is exact only when nothing above the document could have
	// written the field: a patched value is not what the source says.
	if file.Kustomize != nil && file.Kustomize.Writers.MayWrite(path) {
		return kustomizePathFallback(ctx, file, documents[index].Line)
	}
	var verdict model.KustomizePatchVerdict
	var node *model.KustomizePatchNode
	if file.Kustomize != nil {
		verdict, node = file.Kustomize.Patches.Locate(pathSteps(path))
	}
	patched := func() (model.VulnerabilityLines, error) {
		fallback, err := kustomizePathFallback(ctx, file, documents[index].Line)
		if err != nil {
			return fallback, err
		}
		return d.patchedOr(file, node, &fallback), nil
	}
	switch verdict {
	case model.PatchWritten:
		return patched()
	case model.PatchUnknown:
		return kustomizePathFallback(ctx, file, documents[index].Line)
	}
	line, err := d.source.writtenNodeLineStrict(ctx, documents[index], path)
	if err != nil {
		return patched()
	}
	return sourceLines(file, line, d.outputLines)
}

func kustomizePathFallback(ctx context.Context, file *model.FileMetadata, line int) (model.VulnerabilityLines, error) {
	if err := ctx.Err(); err != nil {
		return model.VulnerabilityLines{}, err
	}
	return sourceFallback(file, line), nil
}

func (cache *sourceDocumentCache) load(ctx context.Context, file *model.FileMetadata) ([]*yaml.Node, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nativeCI := file.Platform == platforms.CICD
	if nativeCI && file.OriginalData == "" {
		return nil, fmt.Errorf("original CI source unavailable for structured location lookup")
	}
	lines := file.Lines()
	// Native CI provenance refers to the original YAML coordinates. Display
	// lines strip CR and cannot identify or reconstruct that source snapshot.
	if cache.matchesYAMLSource(file, lines) {
		cache.lines = lines
		return cache.documents, nil
	}
	source := file.OriginalData
	if !nativeCI {
		source = strings.Join(lines, "\n")
	}
	documents, err := decodeWrittenYAML(ctx, source, file.Kind == model.KindKUSTOMIZE)
	if err != nil {
		return nil, err
	}
	cache.kind, cache.lines, cache.documents, cache.mappings = file.Kind, lines, documents, nil
	cache.jsonDocuments = nil
	cache.textCoordinates = nativeCI
	cache.originalSource = ""
	if nativeCI {
		cache.originalSource = file.OriginalData
	}
	cache.byLine = make(map[int]int, len(documents))
	for i, node := range documents {
		cache.byLine[node.Line] = i
	}
	if file.Platform == platforms.CICD {
		textLines := utils.NewYAMLTextLines(source)
		for _, node := range documents {
			textLines.Apply(node)
		}
	}
	return documents, nil
}

// decodeWrittenYAML decodes the documents of a written source that have an index.
// Empty and null documents and scalars never do. An empty mapping does not in
// a rendered Kustomize source, where Kustomize drops it; every other source
// keeps it, since its platform may fill it in before the parser indexes it
// (a Compose file merged with an override), so emptyMappingSkipped is false.
func decodeWrittenYAML(ctx context.Context, source string, emptyMappingSkipped bool) ([]*yaml.Node, error) {
	decoder := yaml.NewDecoder(strings.NewReader(source))
	var documents []*yaml.Node
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var document yaml.Node
		err := decoder.Decode(&document)
		if err == io.EOF {
			break
		}
		if err != nil {
			// Match parseNodes: a malformed later document does not invalidate
			// the completed documents already accepted from this YAML stream.
			if len(documents) > 0 {
				break
			}
			return nil, err
		}
		if yamlparser.IsSkippedDocument(&document, emptyMappingSkipped) {
			continue
		}
		documents = append(documents, document.Content[0])
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return documents, nil
}

func (cache *sourceDocumentCache) writtenNodeLine(ctx context.Context, node *yaml.Node, path model.SourcePath) (int, error) {
	return cache.writtenNodeLineMode(ctx, node, path, true)
}

func (cache *sourceDocumentCache) writtenNodeLineStrict(ctx context.Context, node *yaml.Node, path model.SourcePath) (int, error) {
	return cache.writtenNodeLineMode(ctx, node, path, false)
}

func (cache *sourceDocumentCache) writtenNodeLineMode(
	ctx context.Context, node *yaml.Node, path model.SourcePath, allowMissingLeaf bool,
) (int, error) {
	line := node.Line
	for index, segment := range path {
		next, position, err := cache.writtenNodeChild(ctx, node, segment)
		if err != nil {
			return 0, err
		}
		if next == nil {
			if index != len(path)-1 || !allowMissingLeaf {
				return 0, fmt.Errorf("missing intermediate source property")
			}
			return line, nil
		}
		node, line = next, position
	}
	return line, nil
}

func (cache *sourceDocumentCache) writtenNodeChild(
	ctx context.Context, node *yaml.Node, segment model.PathSegment,
) (*yaml.Node, int, error) {
	switch node.Kind {
	case yaml.MappingNode:
		if segment.IsIndex {
			return nil, 0, fmt.Errorf("array index applied to object")
		}
		return cache.writtenMappingChild(ctx, node, segment.Key)
	case yaml.SequenceNode:
		if !segment.IsIndex {
			return nil, 0, fmt.Errorf("object key applied to array")
		}
		if segment.Index < 0 || segment.Index >= len(node.Content) {
			return nil, 0, fmt.Errorf("array index out of bounds")
		}
		child := node.Content[segment.Index]
		return child, child.Line, nil
	default:
		return nil, 0, fmt.Errorf("source traversal through scalar, alias or generated structure unsupported")
	}
}

// Index only mapping nodes actually visited by a finding. Values and keys are
// borrowed from the syntax tree; no second document/value tree is constructed.
func (cache *sourceDocumentCache) writtenMappingChild(ctx context.Context, node *yaml.Node, key string) (*yaml.Node, int, error) {
	index := cache.mappings[node]
	if index == nil {
		var err error
		index, err = indexWrittenMapping(ctx, node)
		if err != nil {
			return nil, 0, err
		}
		if cache.mappings == nil {
			cache.mappings = make(map[*yaml.Node]*sourceMapping)
		}
		cache.mappings[node] = index
	}
	if member, found := index.members[key]; found {
		return member.value, member.line, nil
	}
	if index.complex {
		return nil, 0, fmt.Errorf("complex source keys unsupported")
	}
	if index.transformed {
		return nil, 0, fmt.Errorf("inherited or resolved source property unavailable")
	}
	return nil, 0, nil
}

func indexWrittenMapping(ctx context.Context, node *yaml.Node) (*sourceMapping, error) {
	index := &sourceMapping{members: make(map[string]sourceMember, len(node.Content)/2)}
	// Source parsers retain the last property for duplicate mapping keys.
	for position := 0; position < len(node.Content); position += 2 {
		if position%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		name, value := node.Content[position], node.Content[position+1]
		if name.Kind != yaml.ScalarNode {
			index.complex = true
			continue
		}
		index.members[name.Value] = sourceMember{value: value, line: name.Line}
		if name.Tag == "!!merge" || name.Value == sourceReferenceKey {
			index.transformed = true
		}
	}
	return index, nil
}

func sourceLines(file *model.FileMetadata, line, output int) (model.VulnerabilityLines, error) {
	lines := file.Lines()
	if line < 1 || line > len(lines) {
		return model.VulnerabilityLines{}, fmt.Errorf("source location unavailable")
	}
	loc := model.ResourceLocation{
		Start: model.ResourceLine{Line: line, Col: 1}, End: model.ResourceLine{Line: line, Col: len(lines[line-1]) + 1},
	}
	return model.VulnerabilityLines{
		Line: line, ResolvedFile: file.FilePath, VulnLines: GetAdjacentVulnLines(line-1, output, lines),
		LineWithVulnerability: lines[line-1], VulnerablilityLocation: loc, BlockLocation: loc,
	}, nil
}

// sourceFallback preserves a structured finding when a rendered Kustomize path
// cannot be mapped exactly to the source. It deliberately includes no source
// text because that text may belong to a different document or generated value.
func sourceFallback(file *model.FileMetadata, line int) model.VulnerabilityLines {
	if line < 1 {
		line = 1
	}
	loc := model.ResourceLocation{Start: model.ResourceLine{Line: line, Col: 1}, End: model.ResourceLine{Line: line, Col: 1}}
	return model.VulnerabilityLines{
		Line: line, ResolvedFile: file.FilePath,
		VulnLines:              &[]model.CodeLine{{Position: line}},
		VulnerablilityLocation: loc, RemediationLocation: loc, BlockLocation: loc,
		SkipInlineSuppression: true,
	}
}

func sameSourceLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0] || slices.Equal(a, b)
}
