/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"iter"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"gopkg.in/yaml.v3"
)

// YAMLParseMetadata carries scanner-only facts; it never enters rule input.
type YAMLParseMetadata struct {
	documents   map[uintptr]yamlDocumentMetadata
	HasAliases  bool
	Diagnostics []ParseDiagnostic
}
type yamlDocumentMetadata struct {
	document   Document // retain the map while its identity is used as a key
	aliases    bool
	sourceLine int
	textLine   int
}

// DocumentHasAliases returns the node-derived fact for this document. Platform
// rewrites that replace its root retain the conservative parse-wide fact.
func (m *YAMLParseMetadata) DocumentHasAliases(document Document) bool {
	if metadata, ok := m.documents[reflect.ValueOf(document).Pointer()]; ok {
		return metadata.aliases
	}
	return m.HasAliases
}

// DocumentSourceLine identifies the written root that produced this document.
// Zero means the parser did not retain source provenance for this root.
func (m *YAMLParseMetadata) DocumentSourceLine(document Document) int {
	return m.documents[reflect.ValueOf(document).Pointer()].sourceLine
}

// DocumentTextLine is the converted root's line in scanner text coordinates.
func (m *YAMLParseMetadata) DocumentTextLine(document Document) int {
	return m.documents[reflect.ValueOf(document).Pointer()].textLine
}

// WithYAMLTextLines translates emitted locations without changing source syntax.
func WithYAMLTextLines(ctx context.Context, lines utils.YAMLTextLines) context.Context {
	return context.WithValue(ctx, yamlTextLinesKey{}, lines)
}

type yamlTextLinesKey struct{}

type yamlParseMetadataKey struct{}

// WithYAMLParseMetadata collects facts while the existing parser contract runs.
func WithYAMLParseMetadata(ctx context.Context, metadata *YAMLParseMetadata) context.Context {
	return context.WithValue(ctx, yamlParseMetadataKey{}, metadata)
}

// ParseDiagnostic records a source that could not be analyzed completely.
type ParseDiagnostic struct {
	FilePath string `json:"file"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
}

// cfnShortFormTags maps CloudFormation short-form intrinsic tags to long-form keys.
var cfnShortFormTags = map[string]string{
	"!Ref":          "Ref",
	"!Sub":          "Fn::Sub",
	"!GetAtt":       "Fn::GetAtt",
	"!Join":         "Fn::Join",
	"!Select":       "Fn::Select",
	"!Split":        "Fn::Split",
	"!FindInMap":    "Fn::FindInMap",
	"!ImportValue":  "Fn::ImportValue",
	"!Base64":       "Fn::Base64",
	"!Cidr":         "Fn::Cidr",
	"!GetAZs":       "Fn::GetAZs",
	"!If":           "Fn::If",
	"!And":          "Fn::And",
	"!Or":           "Fn::Or",
	"!Not":          "Fn::Not",
	"!Equals":       "Fn::Equals",
	"!Condition":    "Condition",
	"!Transform":    "Fn::Transform",
	"!Length":       "Fn::Length",
	"!ToJsonString": "Fn::ToJsonString",
}

type yamlFilePathContextKey struct{}

// WithYAMLFilePath adds the source file path to YAML parsing diagnostics.
func WithYAMLFilePath(ctx context.Context, filePath string) context.Context {
	return context.WithValue(ctx, yamlFilePathContextKey{}, filePath)
}

type (
	lazyLineInfoContextKey struct{}
	lineInfoOnlyContextKey struct{}
	noFileReferencesKey    struct{}
)

// WithLazyLineInfo marks a parse whose documents' line markers are never read
// (line info is rebuilt on demand when needed), so parsers may omit _dd_lines.
func WithLazyLineInfo(ctx context.Context) context.Context {
	return context.WithValue(ctx, lazyLineInfoContextKey{}, true)
}

// IsLazyLineInfo reports whether ctx was marked with WithLazyLineInfo.
func IsLazyLineInfo(ctx context.Context) bool {
	v, _ := ctx.Value(lazyLineInfoContextKey{}).(bool)
	return v
}

type skipLegacyDocumentKey struct{}

// WithSkipLegacyDocument marks a parse whose legacy document map will never be
// read by any rule (for example, Terraform files scanned only by scoped rules).
func WithSkipLegacyDocument(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipLegacyDocumentKey{}, true)
}

// IsSkipLegacyDocument reports whether ctx was marked with WithSkipLegacyDocument.
func IsSkipLegacyDocument(ctx context.Context) bool {
	v, _ := ctx.Value(skipLegacyDocumentKey{}).(bool)
	return v
}

// WithoutFileReferences marks a parse of content that must be read as written:
// scalars naming a file are values, never references to read and inline.
// Rendered Kustomize output is parsed this way, as it is the only input whose
// reads are confined to the render.
func WithoutFileReferences(ctx context.Context) context.Context {
	return context.WithValue(ctx, noFileReferencesKey{}, true)
}

// HasNoFileReferences reports whether ctx was marked with WithoutFileReferences.
func HasNoFileReferences(ctx context.Context) bool {
	v, _ := ctx.Value(noFileReferencesKey{}).(bool)
	return v
}

// WithLineInfoOnly marks a reparse that only needs the document's line markers,
// so parsers may skip enrichment that only rules consume.
func WithLineInfoOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, lineInfoOnlyContextKey{}, true)
}

// IsLineInfoOnly reports whether ctx was marked with WithLineInfoOnly.
func IsLineInfoOnly(ctx context.Context) bool {
	v, _ := ctx.Value(lineInfoOnlyContextKey{}).(bool)
	return v
}

// cfnContextKey marks a parsing context as belonging to a CloudFormation
// template, gating short-form intrinsic rewriting to that platform only.
type cfnContextKey struct{}

func withCloudFormation(ctx context.Context, isCFN bool) context.Context {
	return context.WithValue(ctx, cfnContextKey{}, isCFN)
}

func isCloudFormationContext(ctx context.Context) bool {
	isCFN, _ := ctx.Value(cfnContextKey{}).(bool)
	return isCFN
}

// isCloudFormationDocument reports whether the root YAML mapping node looks like
// a CloudFormation template. Short-form intrinsic tags (!Ref, !Sub, ...) are
// CloudFormation-specific, so rewriting must never run on Kubernetes, Ansible,
// or other YAML that happens to use a custom tag.
func isCloudFormationDocument(value *yaml.Node) bool {
	if value == nil || value.Kind != yaml.MappingNode {
		return false
	}
	hasResources := false
	for i := 0; i+1 < len(value.Content); i += 2 {
		switch value.Content[i].Value {
		case "AWSTemplateFormatVersion", "Transform":
			return true
		case "Resources":
			hasResources = true
		}
	}
	return hasResources
}

// GetIgnoreLines recomputes YAML ignore comments from OriginalData after reference resolution shifted line numbers.
func GetIgnoreLines(file *FileMetadata) []int {
	ignoreLines := file.LinesIgnore
	if !slices.Contains([]string{".yml", ".yaml"}, filepath.Ext(file.FilePath)) {
		return ignoreLines
	}

	ignore := &Ignore{}
	dec := yaml.NewDecoder(bytes.NewReader([]byte(file.OriginalData)))
	found := false
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			break
		}
		walkIgnoreCommentsYAML(&node, ignore, make(map[*yaml.Node]bool), true)
		found = true
	}
	if found {
		return ignore.GetLines()
	}
	return ignoreLines
}

func walkIgnoreCommentsYAML(node *yaml.Node, ignore *Ignore, visited map[*yaml.Node]bool, root bool) {
	if node == nil {
		return
	}
	if visited[node] {
		return
	}
	visited[node] = true

	// A leading block directive on the first root key retains its documented
	// whole-document meaning. Nested first keys retain the legacy mapping scope.
	if root && node.Kind == yaml.MappingNode && len(node.Content) > 0 {
		first := node.Content[0]
		if (*comment)(&first.HeadComment).value() == IgnoreBlock {
			whole := *node
			whole.HeadComment = first.HeadComment
			ignore.ignoreCommentsYAML(&whole)
		}
	}
	ignore.ignoreCommentsYAML(node)
	switch node.Kind {
	case yaml.DocumentNode, yaml.MappingNode, yaml.SequenceNode:
		for _, child := range node.Content {
			walkIgnoreCommentsYAML(child, ignore, visited, node.Kind == yaml.DocumentNode)
		}
	case yaml.AliasNode:
		if node.Alias != nil {
			walkIgnoreCommentsYAML(node.Alias, ignore, visited, false)
		}
	}
}

// UnmarshalYAML is a custom yaml parser that places line information in the payload
func (m *Document) UnmarshalYAML(ctx context.Context, value *yaml.Node, ignore *Ignore) error {
	return m.unmarshalYAML(ctx, value, nil, ignore)
}

// UnmarshalSharedYAML is UnmarshalYAML for a document whose file references
// were resolved, where a node can be reached through several parents (see
// file.Resolver.ResolveYAML, which states what sharing implies for callers).
// Such a node is converted once, and its value is shared by every parent.
// Ignore comments are not read: the shared nodes hold the comments of the
// referenced files.
func (m *Document) UnmarshalSharedYAML(ctx context.Context, value *yaml.Node) error {
	return m.unmarshalYAML(ctx, value, newSharedNodes(), nil)
}

func (m *Document) unmarshalYAML(ctx context.Context, value *yaml.Node, shared *sharedNodes, ignore *Ignore) error {
	if shared == nil {
		shared = &sharedNodes{fields: make(map[*yaml.Node][]yamlField)}
	}
	shared.textLines, _ = ctx.Value(yamlTextLinesKey{}).(utils.YAMLTextLines)
	if ignore != nil {
		walkIgnoreCommentsYAML(value, ignore, make(map[*yaml.Node]bool), true)
	}
	sourceLine := 0
	if value != nil {
		sourceLine = value.Line
	}
	textLine := shared.textLine(sourceLine)
	value = prepareYAMLAliases(value, shared)
	ignore = nil // comments belong to the source graph, not expanded uses
	ctx = withCloudFormation(ctx, isCloudFormationDocument(value))
	skipLines := IsLazyLineInfo(ctx)
	dpc := unmarshal(ctx, value, shared, ignore, skipLines)
	if mapDcp, ok := dpc.(map[string]interface{}); ok {
		if isCloudFormationContext(ctx) {
			expandCloudFormationForEach(mapDcp)
		}
		if !skipLines {
			// set line information for root level objects
			mapDcp["_dd_lines"] = getLines(value, 0, shared)
		}

		// mapDcp is freshly built and exclusively owned: assign it directly instead of
		// deep-copying via a JSON round-trip (the dominant YAML parse cost);
		// scalarNodeResolver already normalizes types the way json.Marshal did.
		*m = mapDcp
		if metadata, ok := ctx.Value(yamlParseMetadataKey{}).(*YAMLParseMetadata); ok {
			aliases := shared.sourceNormalized
			metadata.HasAliases = metadata.HasAliases || aliases
			if metadata.documents == nil {
				metadata.documents = make(map[uintptr]yamlDocumentMetadata)
			}
			metadata.documents[reflect.ValueOf(mapDcp).Pointer()] = yamlDocumentMetadata{
				document: Document(mapDcp), aliases: aliases, sourceLine: sourceLine, textLine: textLine,
			}
			sourcePath, _ := ctx.Value(yamlFilePathContextKey{}).(string)
			for _, line := range shared.omittedAliases {
				metadata.Diagnostics = append(metadata.Diagnostics, ParseDiagnostic{
					FilePath: sourcePath, Line: shared.textLine(line),
					Message: "YAML alias expansion exceeds yaml.v3's alias ratio; this alias was left unexpanded and analysis is incomplete",
				})
			}
		}
		return nil
	}
	return errors.New("failed to parse yaml content")
}

/*
	YAML Node TYPES

	SequenceNode -> array
	ScalarNode -> generic (except for arrays, objects and maps)
	MappingNode -> map

*/
// unmarshal is the function that will parse the yaml elements and call the functions needed
// to place their line information in the payload
func unmarshal(ctx context.Context, val *yaml.Node, shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	return unmarshalWithDepth(ctx, val, make(map[*yaml.Node]bool), shared, ignore, skipLines)
}

// unmarshalWithDepth handles recursive unmarshaling with circular reference detection
func unmarshalWithDepth(ctx context.Context, val *yaml.Node, visited map[*yaml.Node]bool, //nolint:gocyclo
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	if val == nil {
		return nil
	}
	if shared != nil && shared.values != nil {
		if value, ok := shared.values[val]; ok {
			return value
		}
	}
	if visited[val] {
		return nil
	}
	visited[val] = true
	defer func() { delete(visited, val) }()
	if ignore != nil {
		ignore.ignoreCommentsYAML(val)
	}

	if val.Kind == yaml.AliasNode {
		return unmarshalWithDepth(yamlAliasContext(ctx, val.Line), val.Alias, visited, shared.forAlias(), ignore, skipLines)
	}

	// Preserve the legacy representation of sequence documents and nested
	// sequence elements. Mapping fields use arrays in unmarshalYAMLField.
	if val.Kind == yaml.SequenceNode {
		contentArray := make([]interface{}, 0, len(val.Content))
		for _, contentEntry := range val.Content {
			contentArray = append(contentArray, unmarshalWithDepth(ctx, contentEntry, visited, shared, ignore, skipLines))
		}
		tmp := map[string]interface{}{"playbooks": contentArray}
		if shared != nil && shared.values != nil {
			shared.values[val] = tmp
		}
		return tmp
	}
	if val.Kind == yaml.ScalarNode {
		return internedScalarNodeResolver(ctx, val)
	}

	tmp := make(map[string]interface{}, len(val.Content)/2+1)
	// One alias use owns one conversion scope. Ordinary references inside it
	// remain shared; a different alias use gets independent mutable values.
	var aliasScopes yamlAliasScopes
	for field := range shared.mappingFields(val) {
		fieldCtx, fieldShared := ctx, aliasScopes.forField(shared, field.alias)
		if field.alias != nil {
			fieldCtx = yamlAliasContext(ctx, field.line)
		}
		tmp[internYAMLScalar(field.name)] = unmarshalYAMLField(fieldCtx, field.value, field.line, visited, fieldShared, ignore, skipLines)
	}
	if shared != nil && shared.values != nil {
		shared.values[val] = tmp
	}
	return tmp
}

// Field aliases must use the same representation as an inline field value.
// In particular, sequences here are arrays, not top-level Ansible documents.
func unmarshalYAMLField(ctx context.Context, node *yaml.Node, def int, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	if node == nil || visited[node] {
		return nil
	}
	if node.Kind == yaml.AliasNode {
		visited[node] = true
		defer delete(visited, node)
		return unmarshalYAMLField(yamlAliasContext(ctx, node.Line), node.Alias, def, visited, shared.forAlias(), ignore, skipLines)
	}
	if shared != nil && shared.values != nil && (node.Kind == yaml.SequenceNode || cfnShortFormTags[node.Tag] != "") {
		if shared.fieldValues == nil {
			shared.fieldValues = make(map[*yaml.Node]interface{})
		}
		return memoYAMLProjection(shared.fieldValues, node, func() interface{} {
			return decodeYAMLField(ctx, node, def, visited, shared, ignore, skipLines)
		})
	}
	return decodeYAMLField(ctx, node, def, visited, shared, ignore, skipLines)
}

func decodeYAMLField(ctx context.Context, node *yaml.Node, def int, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	if rewritten, ok := rewriteCFNShortFormIntrinsic(ctx, node, visited, shared, ignore, skipLines); ok {
		if mapping, ok := rewritten.(map[string]interface{}); ok && !skipLines {
			mapping["_dd_lines"] = yamlFieldLines(ctx, node, def, shared, visited)
		}
		return rewritten
	}
	if node.Kind == yaml.ScalarNode {
		if ignore != nil {
			ignore.ignoreCommentsYAML(node)
		}
		return internedScalarNodeResolver(ctx, node)
	}
	if node.Kind == yaml.SequenceNode {
		return unmarshalYAMLFieldSequence(ctx, node, visited, shared, ignore, skipLines)
	}

	value := unmarshalWithDepth(ctx, node, visited, shared, ignore, skipLines)
	if mapping, ok := value.(map[string]interface{}); ok && !skipLines {
		mapping["_dd_lines"] = yamlFieldLines(ctx, node, def, shared, visited)
	}
	return value
}

func unmarshalYAMLFieldSequence(ctx context.Context, node *yaml.Node, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	visited[node] = true
	defer delete(visited, node)
	items := make([]interface{}, 0, len(node.Content))
	for _, child := range node.Content {
		items = append(items, unmarshalWithDepth(ctx, child, visited, shared, ignore, skipLines))
	}
	return items
}

// Memoize only ordinary edges in one alias scope; real aliases get fresh memos.
func memoYAMLProjection(cache map[*yaml.Node]interface{}, node *yaml.Node, decode func() interface{}) interface{} {
	if value, ok := cache[node]; ok {
		return value
	}
	value := decode()
	cache[node] = value
	return value
}

// getLines creates the map containing the line information for the yaml Node
// def is the line to be used as "_dd__default"
func getLines(val *yaml.Node, def int, shared *sharedNodes) map[string]*LineObject {
	return getYAMLLines(val, def, shared, make(map[*yaml.Node]bool), 0)
}

func getYAMLLines(val *yaml.Node, def int, shared *sharedNodes, visited map[*yaml.Node]bool, origin int) map[string]*LineObject {
	if origin > 0 {
		def = origin
	}
	lineMap := map[string]*LineObject{
		"_dd__default": {Line: shared.textLine(def), Arr: []map[string]*LineObject{}, Alias: origin > 0},
	}
	if val == nil || visited[val] {
		return lineMap
	}
	visited[val] = true
	defer delete(visited, val)
	if val.Kind == yaml.AliasNode {
		if origin == 0 {
			origin = val.Line
		}
		return getYAMLLines(val.Alias, def, shared.forAlias(), visited, origin)
	}
	key := linesKey{node: val, def: def, origin: origin}
	if shared != nil && shared.lines != nil {
		if lines, ok := shared.lines[key]; ok {
			return lines
		}
	}
	if val.Kind == yaml.SequenceNode {
		lineMap["_dd__default"].Arr = yamlSequenceLines(val, shared, visited, origin, false)
	} else {
		yamlMappingLines(val, def, shared, visited, lineMap, origin)
	}
	if shared != nil && shared.lines != nil {
		shared.lines[key] = lineMap
	}
	return lineMap
}

func yamlSequenceLines(node *yaml.Node, shared *sharedNodes, visited map[*yaml.Node]bool,
	origin int, fieldSequence bool) []map[string]*LineObject {
	key := sequenceLinesKey{node: node, origin: origin, fieldSequence: fieldSequence}
	if shared != nil && shared.lines != nil {
		if lines, ok := shared.sequenceLines[key]; ok {
			return lines
		}
	}

	array := make([]map[string]*LineObject, 0, len(node.Content))
	for _, child := range node.Content {
		def := child.Line
		if fieldSequence && child.Kind == yaml.MappingNode && len(child.Content) > 0 &&
			(shared == nil || !shared.sourceNormalized || def == 0) {
			def = child.Content[0].Line
		}
		array = append(array, getYAMLLines(child, def, shared, visited, origin))
	}
	if shared != nil && shared.lines != nil {
		if shared.sequenceLines == nil {
			shared.sequenceLines = make(map[sequenceLinesKey][]map[string]*LineObject)
		}
		shared.sequenceLines[key] = array
	}

	return array
}

// yamlScalarInterner canonicalizes YAML scalar strings so repeated values
// across a corpus share one backing array.
var (
	yamlScalarInternerMu sync.RWMutex
	yamlScalarInterner   = make(map[string]string)
)

// ClearYAMLScalarInterner drops the intern lookup after prepare. Live
// documents still share the interned strings; the table is not retained
// across scans in a long-lived process.
func ClearYAMLScalarInterner() {
	yamlScalarInternerMu.Lock()
	yamlScalarInterner = make(map[string]string)
	yamlScalarInternerMu.Unlock()
}

func internYAMLScalar(s string) string {
	if s == "" {
		return s
	}
	yamlScalarInternerMu.RLock()
	canonical, ok := yamlScalarInterner[s]
	yamlScalarInternerMu.RUnlock()
	if ok {
		return canonical
	}

	yamlScalarInternerMu.Lock()
	if existing, ok := yamlScalarInterner[s]; ok {
		yamlScalarInternerMu.Unlock()
		return existing
	}
	yamlScalarInterner[s] = s
	yamlScalarInternerMu.Unlock()
	return s
}

// internedScalarNodeResolver is scalarNodeResolver with interning; string-tagged
// scalars skip the per-scalar decoder construction (Decode returns the node's
// own string, so the fast path is equivalent).
func internedScalarNodeResolver(ctx context.Context, val *yaml.Node) interface{} {
	if val.Tag == "!!str" {
		return internYAMLScalar(val.Value)
	}
	resolved := scalarNodeResolver(ctx, val)
	if s, ok := resolved.(string); ok {
		return internYAMLScalar(s)
	}
	return resolved
}

// scalarNodeResolver transforms a ScalarNode value in its correct type
func scalarNodeResolver(ctx context.Context, val *yaml.Node) interface{} {
	if rewritten, ok := rewriteCFNShortFormIntrinsic(ctx, val, nil, nil, nil, IsLazyLineInfo(ctx)); ok {
		return rewritten
	}
	var resolved interface{}
	if err := val.Decode(&resolved); err != nil {
		filePath, _ := ctx.Value(yamlFilePathContextKey{}).(string)
		utils.WarnUnlessFixture(ctx, filePath).Msgf("failed to decode scalar in yaml parser for %s: %q", filePath, val.Value)
		return val.Value
	}
	return normalizeScalar(resolved)
}

// normalizeScalar maps a decoded scalar to what the old JSON round-trip produced:
// float64 numbers, RFC3339 timestamp strings, base64 []byte.
func normalizeScalar(resolved interface{}) interface{} {
	switch v := resolved.(type) {
	case time.Time:
		return v.Format(time.RFC3339Nano)
	case []byte:
		// json.Marshal encodes []byte as a base64 string; the JSON round-trip
		// this replaces fed that string to json.Unmarshal, so downstream saw
		// (and rules expect) the base64 text, not the raw bytes.
		return base64.StdEncoding.EncodeToString(v)
	case int:
		return float64(v)
	case int8:
		return float64(v)
	case int16:
		return float64(v)
	case int32:
		return float64(v)
	case int64:
		return float64(v)
	case uint:
		return float64(v)
	case uint8:
		return float64(v)
	case uint16:
		return float64(v)
	case uint32:
		return float64(v)
	case uint64:
		return float64(v)
	case float32:
		return float64(v)
	case float64:
		return v
	default:
		return resolved
	}
}

// rewriteCFNShortFormIntrinsic converts a short-form CFN intrinsic to its long-form map.
// It is a no-op for documents that are not CloudFormation templates.
func rewriteCFNShortFormIntrinsic(ctx context.Context, val *yaml.Node, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) (interface{}, bool) {
	if val == nil || !isCloudFormationContext(ctx) {
		return nil, false
	}
	longForm, ok := cfnShortFormTags[val.Tag]
	if !ok {
		return nil, false
	}

	switch val.Kind {
	case yaml.ScalarNode:
		var payload interface{} = val.Value
		if longForm == "Fn::GetAtt" {
			parts := strings.SplitN(val.Value, ".", 2)
			converted := make([]interface{}, 0, len(parts))
			for _, p := range parts {
				converted = append(converted, p)
			}
			payload = converted
		}
		return map[string]interface{}{longForm: payload}, true
	case yaml.SequenceNode:
		seq := make([]interface{}, 0, len(val.Content))
		for _, child := range val.Content {
			seq = append(seq, decodeIntrinsicChild(ctx, child, visited, shared, ignore, skipLines))
		}
		return map[string]interface{}{longForm: seq}, true
	case yaml.MappingNode:
		v := visited
		if v == nil {
			v = make(map[*yaml.Node]bool)
		}
		return map[string]interface{}{longForm: unmarshalWithDepth(ctx, val, v, shared, ignore, skipLines)}, true
	}
	return nil, false
}

func decodeIntrinsicChild(ctx context.Context, val *yaml.Node, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	if val == nil {
		return nil
	}
	if val.Kind == yaml.AliasNode {
		if visited == nil {
			visited = make(map[*yaml.Node]bool)
		}
		if visited[val] {
			return nil
		}
		visited[val] = true
		defer delete(visited, val)
		return decodeIntrinsicChild(yamlAliasContext(ctx, val.Line), val.Alias, visited, shared.forAlias(), ignore, skipLines)
	}
	if shared != nil && shared.values != nil && val.Kind == yaml.SequenceNode {
		if shared.intrinsicValues == nil {
			shared.intrinsicValues = make(map[*yaml.Node]interface{})
		}
		return memoYAMLProjection(shared.intrinsicValues, val, func() interface{} {
			return decodeIntrinsicValue(ctx, val, visited, shared, ignore, skipLines)
		})
	}
	return decodeIntrinsicValue(ctx, val, visited, shared, ignore, skipLines)
}

func decodeIntrinsicValue(ctx context.Context, val *yaml.Node, visited map[*yaml.Node]bool,
	shared *sharedNodes, ignore *Ignore, skipLines bool) interface{} {
	if rewritten, ok := rewriteCFNShortFormIntrinsic(ctx, val, visited, shared, ignore, skipLines); ok {
		return rewritten
	}
	v := visited
	if v == nil {
		v = make(map[*yaml.Node]bool)
	}
	switch val.Kind {
	case yaml.ScalarNode:
		return internedScalarNodeResolver(ctx, val)
	case yaml.MappingNode:
		return unmarshalWithDepth(ctx, val, v, shared, ignore, skipLines)
	case yaml.SequenceNode:
		seq := make([]interface{}, 0, len(val.Content))
		for _, child := range val.Content {
			seq = append(seq, decodeIntrinsicChild(ctx, child, v, shared, ignore, skipLines))
		}
		return seq
	}
	return nil
}

type yamlAliasLineContextKey struct{}

// Alias locations belong to the use, including descendants and merged fields.
func yamlAliasContext(ctx context.Context, line int) context.Context {
	if origin, _ := ctx.Value(yamlAliasLineContextKey{}).(int); origin > 0 {
		return ctx
	}
	return context.WithValue(ctx, yamlAliasLineContextKey{}, line)
}

func yamlFieldLines(ctx context.Context, node *yaml.Node, def int, shared *sharedNodes,
	visited map[*yaml.Node]bool) map[string]*LineObject {
	origin, _ := ctx.Value(yamlAliasLineContextKey{}).(int)
	return getYAMLLines(node, def, shared, visited, origin)
}

// sharedNodes memoizes the value and the line information built for each node
// of a document whose file references were resolved: the content of a file
// referenced from several places is shared between its references, so its
// nodes are reached through several parents. Converting them once and sharing
// the result keeps the document as small as the files it is made of, where
// converting them on every path made it grow exponentially with the nesting
// depth of the references. Ordinary documents memoize only effective fields;
// their converted values and location maps remain independently owned.
type sharedNodes struct {
	textLines         utils.YAMLTextLines
	values            map[*yaml.Node]interface{}
	fieldValues       map[*yaml.Node]interface{}
	intrinsicValues   map[*yaml.Node]interface{}
	sequenceLines     map[sequenceLinesKey][]map[string]*LineObject
	lines             map[linesKey]map[string]*LineObject
	fields            map[*yaml.Node][]yamlField
	omittedAliases    []int
	omittedMergeLines map[*yaml.Node]int
	sourceNormalized  bool
}

type sequenceLinesKey struct {
	node          *yaml.Node
	origin        int
	fieldSequence bool
}

// yamlAliasScopes keeps ordinary references shared within one real merge use.
// Separate uses own separate mutable value and location projections.
type yamlAliasScopes map[*yaml.Node]*sharedNodes

func (scopes *yamlAliasScopes) forField(shared *sharedNodes, alias *yaml.Node) *sharedNodes {
	if alias == nil {
		return shared
	}
	if *scopes == nil {
		*scopes = make(yamlAliasScopes)
	}
	if scope, ok := (*scopes)[alias]; ok {
		return scope
	}
	scope := shared.forAlias()
	(*scopes)[alias] = scope
	return scope
}

type linesKey struct {
	node   *yaml.Node
	def    int
	origin int
}

func newSharedNodes() *sharedNodes {
	return &sharedNodes{
		fields: make(map[*yaml.Node][]yamlField),
		values: make(map[*yaml.Node]interface{}),
		lines:  make(map[linesKey]map[string]*LineObject),
	}
}

// forAlias returns the memo to convert the target of an alias with: each alias
// gets its own copy of the target, which its parent then modifies.
func (s *sharedNodes) forAlias() *sharedNodes {
	if s == nil {
		return nil
	}
	out := &sharedNodes{
		fields: s.fields, sourceNormalized: s.sourceNormalized, omittedMergeLines: s.omittedMergeLines, textLines: s.textLines,
	}
	if s.values != nil {
		out.values = make(map[*yaml.Node]interface{})
	}
	if s.lines != nil {
		out.lines = make(map[linesKey]map[string]*LineObject)
	}
	return out
}

func (s *sharedNodes) mappingFields(n *yaml.Node) iter.Seq[yamlField] {
	return func(yield func(yamlField) bool) {
		if s != nil {
			if fields, ok := s.fields[n]; ok {
				for _, field := range fields {
					if !yield(field) {
						return
					}
				}
				return
			}
		}
		hasMerge := false
		for i := 0; i+1 < len(n.Content); i += 2 {
			if isYAMLMergeKey(n.Content[i]) {
				hasMerge = true
				break
			}
		}
		if !hasMerge {
			// Ordinary mappings need neither a field slice nor a memo entry.
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := yamlAliasTarget(n.Content[i])
				if key == nil || key.Kind != yaml.ScalarNode {
					continue
				}
				if !yield(yamlField{name: key.Value, value: n.Content[i+1], line: n.Content[i].Line}) {
					return
				}
			}
			return
		}
		memo := make(map[*yaml.Node][]yamlField)
		if s != nil {
			memo = s.fields
		}
		fields, _ := yamlFields(n, memo, make(map[*yaml.Node]bool))
		for _, field := range fields {
			if !yield(field) {
				return
			}
		}
	}
}

func yamlMappingLines(val *yaml.Node, _ int, shared *sharedNodes, visited map[*yaml.Node]bool,
	lineMap map[string]*LineObject, origin int) {
	if shared != nil && origin == 0 {
		if line := shared.omittedMergeLines[val]; line > 0 {
			lineMap["_dd__default"].Line = shared.textLine(line)
			lineMap["_dd__default"].Alias = true
		}
	}

	var aliasScopes yamlAliasScopes

	for field := range shared.mappingFields(val) {
		fieldOrigin := origin
		if fieldOrigin == 0 && field.alias != nil {
			fieldOrigin = field.line
		}
		array := []map[string]*LineObject{}
		if target := yamlAliasTarget(field.value); target != nil && target.Kind == yaml.SequenceNode && !visited[target] {
			sequence := field.value
			sequenceOrigin := fieldOrigin
			if sequence.Kind == yaml.AliasNode && sequenceOrigin == 0 {
				sequenceOrigin = sequence.Line
			}
			// Mark the sequence before its elements, just as value conversion does.
			visited[target] = true
			sequenceShared := aliasScopes.forField(shared, field.alias)
			if sequence.Kind == yaml.AliasNode {
				sequenceShared = sequenceShared.forAlias()
			}
			array = yamlSequenceLines(target, sequenceShared, visited, sequenceOrigin, true)
			delete(visited, target)
		}
		line, alias := yamlAliasFieldLine(field, origin)
		lineMap["_dd_"+field.name] = &LineObject{Line: shared.textLine(line), Arr: array, Alias: alias}
		if field.alias != nil {
			lineMap["_dd__default"].Alias = true
		}
	}
}

func yamlAliasFieldLine(field yamlField, origin int) (int, bool) {
	if origin > 0 {
		return origin, true
	}
	if field.alias != nil {
		return field.line, true
	}
	if field.value.Kind == yaml.AliasNode {
		return field.value.Line, true
	}
	return field.line, false
}

func (s *sharedNodes) textLine(line int) int {
	if s == nil {
		return line
	}
	return s.textLines.Line(line)
}
