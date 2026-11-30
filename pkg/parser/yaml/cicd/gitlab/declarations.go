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

// ScriptBlock records a written script-like field as a compact source graph.
// Sources[0] is the written value except for declaration-level issues, which
// have no source graph. The graph follows supported sequences and ordinary
// aliases; unsupported values stay opaque in their source node and issue.
// Sources and edges are unique; edge order is depth first and each parent's
// edges retain child order. Edges retain exact YAML alias-use nodes. Path is
// the field's written context; source Node pointers retain definition locations.
// Issue.Source indexes a source node, or is -1 for a declaration-level issue.
// Only script, before_script and after_script are collected. Hooks including
// pre_get_sources_script are excluded. Pipeline composition (defaults,
// inheritance, includes, extends, references, and interpolation) is not done.
type ScriptBlock struct {
	Field string
	Path  model.SourcePath
	Node  *yaml.Node
	// Use is the declaration-level alias when the job itself is an alias.
	Use     *yaml.Node
	Sources []ScriptSource
	Edges   []ScriptEdge
	Issues  []Issue
}

type ScriptSource struct {
	Node *yaml.Node
}

// ScriptEdge preserves structural order and alias-use provenance. Index is
// meaningful for sequence edges; alias edges retain their written alias node.
type ScriptEdge struct {
	From    int
	To      int
	Index   int
	IsIndex bool
	Use     *yaml.Node
}

type Issue struct {
	Use    *yaml.Node
	Source int
	Node   *yaml.Node
	Reason string
}

// Scripts returns source graphs for explicitly written script fields. Absence
// here is not evidence of absence from the effective pipeline. A tagged mapping
// returns a declaration-level issue block with Field set to "declaration".
func (d Declaration) Scripts() []ScriptBlock {
	mapping := d.Mapping()
	if d.Kind == Global {
		if d.Name != beforeScript && d.Name != afterScript {
			return nil
		}
		block := ScriptBlock{Field: d.Name, Path: model.SourcePath{{Key: d.Name}}, Node: d.Value}
		buildGraph(&block, d.Value)
		return []ScriptBlock{block}
	}
	if mapping == nil {
		return nil
	}
	if mapping.ShortTag() != "!!map" {
		path := model.SourcePath{{Key: d.Name}}
		use := aliasUse(d.Value)
		issue := Issue{Use: use, Source: -1, Node: mapping, Reason: "unsupported tagged declaration mapping"}
		return []ScriptBlock{{Field: "declaration", Path: path, Node: mapping, Use: use, Issues: []Issue{issue}}}
	}
	var blocks []ScriptBlock
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key, node := mapping.Content[i], mapping.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != yamlStringTag {
			continue
		}
		if !scriptField(key.Value) {
			continue
		}
		if d.Kind == Default && key.Value == scriptKey {
			continue
		}
		path := model.SourcePath{{Key: d.Name}, {Key: key.Value}}
		block := ScriptBlock{Field: key.Value, Path: path, Node: node, Use: aliasUse(d.Value)}
		buildGraph(&block, node)
		blocks = append(blocks, block)
	}
	return blocks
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

func buildGraph(block *ScriptBlock, root *yaml.Node) {
	indices := map[*yaml.Node]int{}
	active := map[*yaml.Node]bool{}
	var visit func(*yaml.Node, *yaml.Node, int, int, bool)
	visit = func(node *yaml.Node, use *yaml.Node, parent int, edgeIndex int, sequenceEdge bool) {
		if node == nil {
			block.Issues = append(block.Issues, Issue{Use: use, Source: parent, Reason: "missing alias target"})
			return
		}
		if idx, ok := indices[node]; ok {
			if parent >= 0 {
				block.Edges = append(block.Edges, ScriptEdge{From: parent, To: idx, Index: edgeIndex, IsIndex: sequenceEdge, Use: use})
			}
			if active[node] {
				block.Issues = append(block.Issues, Issue{Use: use, Source: parent, Node: node, Reason: "cyclic script alias"})
			}
			return
		}
		idx := len(block.Sources)
		indices[node] = idx
		active[node] = true
		block.Sources = append(block.Sources, ScriptSource{Node: node})
		if parent >= 0 {
			block.Edges = append(block.Edges, ScriptEdge{From: parent, To: idx, Index: edgeIndex, IsIndex: sequenceEdge, Use: use})
		}
		switch {
		case node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str":
		case node.Kind == yaml.SequenceNode && node.ShortTag() == "!!seq":
			for i, child := range node.Content {
				visit(child, nil, idx, i, true)
			}
		case node.Kind == yaml.AliasNode:
			visit(node.Alias, node, idx, 0, false)
		default:
			block.Issues = append(block.Issues, Issue{Use: use, Source: idx, Node: node, Reason: "unsupported script value"})
		}
		delete(active, node)
	}
	visit(root, nil, -1, 0, false)
}

func globalKeyword(key string) bool {
	switch key {
	case "include", "stages", "variables", "workflow", "spec", "image", "services", "cache", "before_script", "after_script", "types":
		return true
	}
	return false
}
