/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2026 Datadog, Inc.
 */

// Package gitlab provides source declaration views, without compiling pipelines.
package gitlab

import (
	"iter"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"gopkg.in/yaml.v3"
)

const (
	yamlStringTag = "!!str"
	scriptKey     = "script"
	beforeScript  = "before_script"
	afterScript   = "after_script"
)

// Kind describes a written context, not whether it executes.
type Kind string

const (
	Job      Kind = "job"
	Template Kind = "template"
	Default  Kind = "default"
	Global   Kind = "global"
)

// Declaration borrows immutable source nodes for the duration of a source walk.
// Index is the original key's offset in the root mapping, for source attribution.
type Declaration struct {
	Name  string
	Kind  Kind
	Index int
	Key   *yaml.Node
	Value *yaml.Node
}

// Declarations retains source order and does not synthesize inherited jobs.
func Declarations(root *yaml.Node) iter.Seq[Declaration] {
	return func(yield func(Declaration) bool) {
		if root == nil || root.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(root.Content); i += 2 {
			key, value := root.Content[i], root.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Tag != yamlStringTag {
				continue
			}
			kind := Job
			switch {
			case strings.HasPrefix(key.Value, "."):
				kind = Template
			case key.Value == string(Default):
				kind = Default
			case globalKeyword(key.Value):
				kind = Global
			}
			if !yield(Declaration{Name: key.Value, Kind: kind, Index: i, Key: key, Value: value}) {
				return
			}
		}
	}
}

// Mapping resolves a direct YAML alias only. It does not expand merge keys,
// includes, extends or GitLab !reference tags.
func (d Declaration) Mapping() *yaml.Node {
	node := d.Value
	if node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	return node
}

// ScriptBlock identifies a written field within a document-owned ScriptView.
// Root indexes ScriptView.Sources. Path and Use retain this field's context.
type ScriptBlock struct {
	Field string
	Path  model.SourcePath
	Root  int
	Use   *yaml.Node
}

// ScriptEdge preserves structural order and alias-use provenance. Index is
// meaningful for sequence edges; alias edges retain their written alias node.
type ScriptEdge struct {
	From, To int
	Index    int
	IsIndex  bool
	Use      *yaml.Node
}

type Issue struct {
	Use    *yaml.Node
	Source int
	Node   *yaml.Node
	Reason string
}

// DeclarationIssue represents a declaration-level condition separately from
// script graph issues, which always identify an actual graph source.
type DeclarationIssue struct {
	Declaration Declaration
	Use         *yaml.Node
	Node        *yaml.Node
	Reason      string
}

// ScriptView is an immutable completed view of all written script fields in a
// document. Nodes and edges are shared across declarations and fields.
type ScriptView struct {
	Sources           []*yaml.Node
	Edges             []ScriptEdge
	Issues            []Issue
	Outgoing          [][]ScriptEdge
	SourceIssues      [][]Issue
	Blocks            []ScriptBlock
	DeclarationIssues []DeclarationIssue
}

// ScriptIssues returns the issues attached to one graph source without scanning
// all document issues.
func (v *ScriptView) ScriptIssues(source int) []Issue {
	if v == nil || source < 0 || source >= len(v.SourceIssues) {
		return nil
	}
	return v.SourceIssues[source]
}

// Scripts extracts the document graph once, preserving source order and every
// alias-use edge. Call once per YAML document and share the returned view.
// The view borrows immutable YAML nodes and must not outlive or mutate them.
// Only script, before_script and after_script fields are included; hooks such
// as pre_get_sources_script are excluded. Defaults, inheritance, includes,
// extends, references and interpolation are not composed, so this is not an
// execution view of the effective pipeline.
func Scripts(root *yaml.Node) *ScriptView {
	b := scriptBuilder{
		view: &ScriptView{}, indices: make(map[*yaml.Node]int),
		active: make(map[*yaml.Node]bool), selection: make(map[*yaml.Node][]fieldSelection),
	}
	for d := range Declarations(root) {
		b.declaration(d)
	}
	return b.view
}

type scriptBuilder struct {
	view      *ScriptView
	indices   map[*yaml.Node]int
	active    map[*yaml.Node]bool
	selection map[*yaml.Node][]fieldSelection
}

func (b *scriptBuilder) visit(node, use *yaml.Node, parent, edgeIndex int, sequenceEdge bool) int {
	if node == nil {
		if parent >= 0 {
			addIssue(b.view, Issue{Use: use, Source: parent, Reason: "missing alias target"})
		}
		return -1
	}
	if idx, ok := b.indices[node]; ok {
		if parent >= 0 {
			addEdge(b.view, ScriptEdge{From: parent, To: idx, Index: edgeIndex, IsIndex: sequenceEdge, Use: use})
		}
		if b.active[node] {
			addIssue(b.view, Issue{Use: use, Source: parent, Node: node, Reason: "cyclic script alias"})
		}
		return idx
	}
	idx := len(b.view.Sources)
	b.indices[node] = idx
	b.active[node] = true
	b.view.Sources = append(b.view.Sources, node)
	b.view.Outgoing = append(b.view.Outgoing, nil)
	b.view.SourceIssues = append(b.view.SourceIssues, nil)
	if parent >= 0 {
		addEdge(b.view, ScriptEdge{From: parent, To: idx, Index: edgeIndex, IsIndex: sequenceEdge, Use: use})
	}
	switch {
	case node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str":
	case node.Kind == yaml.SequenceNode && node.ShortTag() == "!!seq":
		for i, child := range node.Content {
			b.visit(child, nil, idx, i, true)
		}
	case node.Kind == yaml.AliasNode:
		b.visit(node.Alias, node, idx, 0, false)
	default:
		addIssue(b.view, Issue{Source: idx, Node: node, Reason: "unsupported script value"})
	}
	delete(b.active, node)
	return idx
}

func (b *scriptBuilder) declaration(d Declaration) {
	if d.Kind == Global {
		if d.Name == beforeScript || d.Name == afterScript {
			b.block(d.Name, model.SourcePath{{Key: d.Name}}, d.Value, nil)
		}
		return
	}
	mapping := d.Mapping()
	if mapping == nil {
		return
	}
	if mapping.ShortTag() != "!!map" {
		b.view.DeclarationIssues = append(b.view.DeclarationIssues, DeclarationIssue{
			Declaration: d, Use: aliasUse(d.Value), Node: mapping, Reason: "unsupported tagged declaration mapping",
		})
		return
	}
	for _, field := range b.fields(mapping) {
		if d.Kind == Default && field.name == scriptKey {
			continue
		}
		b.block(field.name, model.SourcePath{{Key: d.Name}, {Key: field.name}}, field.node, aliasUse(d.Value))
	}
}

func (b *scriptBuilder) block(field string, path model.SourcePath, node, use *yaml.Node) {
	root := b.visit(node, nil, -1, 0, false)
	b.view.Blocks = append(b.view.Blocks, ScriptBlock{Field: field, Path: path, Root: root, Use: use})
}

func (b *scriptBuilder) fields(mapping *yaml.Node) []fieldSelection {
	if fields, ok := b.selection[mapping]; ok {
		return fields
	}
	var fields []fieldSelection
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key, node := mapping.Content[i], mapping.Content[i+1]
		if key.Kind == yaml.ScalarNode && key.Tag == yamlStringTag && scriptField(key.Value) {
			fields = append(fields, fieldSelection{key.Value, node})
		}
	}
	b.selection[mapping] = fields
	return fields
}

func addEdge(v *ScriptView, edge ScriptEdge) {
	v.Edges = append(v.Edges, edge)
	v.Outgoing[edge.From] = append(v.Outgoing[edge.From], edge)
}

func addIssue(v *ScriptView, issue Issue) {
	v.Issues = append(v.Issues, issue)
	if issue.Source >= 0 && issue.Source < len(v.SourceIssues) {
		v.SourceIssues[issue.Source] = append(v.SourceIssues[issue.Source], issue)
	}
}

type fieldSelection struct {
	name string
	node *yaml.Node
}

func aliasUse(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node
	}
	return nil
}
func scriptField(field string) bool {
	return field == scriptKey || field == beforeScript || field == afterScript
}
func globalKeyword(key string) bool {
	switch key {
	case "include", "stages", "variables", "workflow", "spec", "image", "services", "cache", "before_script", "after_script", "types":
		return true
	}
	return false
}
