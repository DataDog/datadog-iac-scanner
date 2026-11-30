/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package model

import (
	"math/big"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"
)

// prepareYAMLAliases cuts cycles and resolves merge fields once without
// expanding the source graph. Validation counts the projected expansion instead
// of decoding values (which is quadratic in mapping width in yaml.v3).
func prepareYAMLAliases(root *yaml.Node, shared *sharedNodes) *yaml.Node {
	if !yamlSourceHasAliases(root, shared.values != nil) {
		return root
	}
	prepared := copyYAMLGraph(root)
	shared.sourceNormalized = true
	normalized := make(map[*yaml.Node]bool)
	var normalize func(*yaml.Node)
	normalize = func(n *yaml.Node) {
		if n == nil || normalized[n] {
			return
		}
		normalized[n] = true
		if n.Kind == yaml.MappingNode {
			fields := slices.Collect(shared.mappingFields(n))
			n.Content = make([]*yaml.Node, 0, 2*len(fields))
			for _, field := range fields {
				key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.name, Line: field.line}
				n.Content = append(n.Content, key, field.value)
			}
		}
		for _, child := range n.Content {
			normalize(child)
		}
		normalize(n.Alias)
	}
	normalize(prepared)
	validator := yamlAliasValidator{
		shared: shared, targets: make(map[yamlProjectionKey]*yaml.Node),
		merges: make(map[yamlValidationScope]*yaml.Node), origins: make(map[*yaml.Node]*yaml.Node),
	}
	validator.cfn = isCloudFormationDocument(prepared)
	projected := validator.target(prepared, yamlGenericProjection)
	omitted := validator.excessiveAliases(projected)
	for alias := range omitted {
		shared.omittedAliases = append(shared.omittedAliases, alias.Line)
		// Retain the use node so missing-descendant findings keep its provenance.
		alias.Alias = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Line: alias.Line}
	}
	// Merge fields were selected before validation. Drop only fields contributed
	// by an omitted use; explicit and inline fields keep their values and locations.
	for owner, fields := range shared.fields {
		for _, field := range fields {
			if omitted[field.alias] {
				if shared.omittedMergeLines == nil {
					shared.omittedMergeLines = make(map[*yaml.Node]int)
				}
				shared.omittedMergeLines[owner] = field.line
			}
		}
		shared.fields[owner] = slices.DeleteFunc(fields, func(field yamlField) bool { return omitted[field.alias] })
	}
	sort.Ints(shared.omittedAliases)
	shared.omittedAliases = slices.Compact(shared.omittedAliases)
	return prepared
}

// Validation preserves real alias scopes while pruning repeated ordinary
// reference edges within each scope. Merge aliases removed from Content during
// normalization are reconstructed from selected-field provenance. This keeps
// resolved DAGs compact without hiding amplification through nested merges.
type yamlValidationScope struct{ owner, alias *yaml.Node }
type yamlProjection uint8

const (
	yamlGenericProjection yamlProjection = iota
	yamlFieldProjection
	yamlIntrinsicProjection
)

type yamlProjectionKey struct {
	node *yaml.Node
	mode yamlProjection
}

type yamlAliasValidator struct {
	shared  *sharedNodes
	targets map[yamlProjectionKey]*yaml.Node
	cfn     bool
	merges  map[yamlValidationScope]*yaml.Node
	origins map[*yaml.Node]*yaml.Node
}

func (v *yamlAliasValidator) target(n *yaml.Node, mode yamlProjection) *yaml.Node {
	key := yamlProjectionKey{node: n, mode: mode}
	if projected, ok := v.targets[key]; ok {
		return projected
	}
	projected := v.project(n, mode, make(map[yamlProjectionKey]bool))
	v.targets[key] = projected
	return projected
}

func (v *yamlAliasValidator) project(n *yaml.Node, mode yamlProjection, seen map[yamlProjectionKey]bool) *yaml.Node {
	if n == nil || n.Kind == yaml.ScalarNode {
		return n
	}
	out := *n
	if n.Kind == yaml.AliasNode {
		out.Alias = v.target(n.Alias, mode)
		v.origins[&out] = n
		return &out
	}
	// Maps use the same generic conversion underneath fields and intrinsics.
	if n.Kind == yaml.MappingNode {
		mode = yamlGenericProjection
	}
	key := yamlProjectionKey{node: n, mode: mode}
	if seen[key] {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
	}
	seen[key] = true
	if n.Kind == yaml.MappingNode {
		out.Content = v.mapping(n, seen)
	} else {
		out.Content = make([]*yaml.Node, len(n.Content))
		childMode := yamlGenericProjection
		if mode == yamlIntrinsicProjection || (mode == yamlFieldProjection && v.cfn && cfnShortFormTags[n.Tag] != "") {
			childMode = yamlIntrinsicProjection
		}
		for i, child := range n.Content {
			out.Content[i] = v.project(child, childMode, seen)
		}
	}
	return &out
}

func (v *yamlAliasValidator) mapping(n *yaml.Node, seen map[yamlProjectionKey]bool) []*yaml.Node {
	fields := slices.Collect(v.shared.mappingFields(n))
	groups := make(map[*yaml.Node][]yamlField)
	for _, field := range fields {
		if field.alias != nil {
			groups[field.alias] = append(groups[field.alias], field)
		}
	}
	content := make([]*yaml.Node, 0, 2*len(fields))
	for _, field := range fields {
		value := field.value
		if field.alias == nil {
			value = v.project(value, yamlFieldProjection, seen)
		} else {
			group := groups[field.alias]
			if len(group) == 0 {
				continue
			}
			delete(groups, field.alias)
			value = &yaml.Node{Kind: yaml.AliasNode, Alias: v.merge(n, field.alias, group)}
			v.origins[value] = field.alias
		}
		// The first selected field names the validation-only alias group. Selected
		// keys are disjoint, so this cannot collide with another field or group.
		content = append(content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.name}, value)
	}
	return content
}

func (v *yamlAliasValidator) merge(owner, alias *yaml.Node, fields []yamlField) *yaml.Node {
	key := yamlValidationScope{owner: owner, alias: alias}
	if projected := v.merges[key]; projected != nil {
		return projected
	}
	projected := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	seen := make(map[yamlProjectionKey]bool)
	for _, field := range fields {
		name := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field.name}
		projected.Content = append(projected.Content, name, v.project(field.value, yamlFieldProjection, seen))
	}
	v.merges[key] = projected
	return projected
}

// excessiveAliases applies yaml.v3's existing ratio to memoized decode counts.
// Counting an alias target is constant time after its first visit, even when its
// expanded size is exponential. big.Int avoids overflow without a scanner cap.
// The immutable size is a conservative upper bound after a use is omitted.
func (v *yamlAliasValidator) excessiveAliases(root *yaml.Node) map[*yaml.Node]bool {
	sizes := make(map[*yaml.Node]*big.Int)
	var size func(*yaml.Node) *big.Int
	size = func(n *yaml.Node) *big.Int {
		if n == nil {
			return new(big.Int)
		}
		if cached := sizes[n]; cached != nil {
			return cached
		}
		result := big.NewInt(1)
		if n.Kind == yaml.AliasNode {
			result.Add(result, size(n.Alias))
		} else {
			for _, child := range n.Content {
				result.Add(result, size(child))
			}
		}
		sizes[n] = result
		return result
	}
	total, aliases := new(big.Int), new(big.Int)
	omitted := make(map[*yaml.Node]bool)
	var visit func(*yaml.Node)
	visit = func(n *yaml.Node) {
		if n == nil {
			return
		}
		total.Add(total, big.NewInt(1))
		if n.Kind == yaml.AliasNode {
			origin := v.origins[n]
			if omitted[origin] {
				return
			}
			expansion := size(n.Alias)
			nextTotal := new(big.Int).Add(total, expansion)
			nextAliases := new(big.Int).Add(aliases, expansion)
			if yamlAliasRatioExceeded(nextTotal, nextAliases) {
				omitted[origin] = true
				return
			}
			total.Set(nextTotal)
			aliases.Set(nextAliases)
			return
		}
		for _, child := range n.Content {
			visit(child)
		}
	}
	visit(root)
	return omitted
}

// yamlAliasRatioExceeded mirrors yaml.v3 v3.0.1 decode.go's policy. It guards
// materialization, not the source-graph walks, which remain memoized and uncapped.
func yamlAliasRatioExceeded(total, aliases *big.Int) bool {
	const (
		ratioLow   = 400000
		ratioHigh  = 4000000
		minAliases = 100
		minDecodes = 1000
	)
	count, _ := new(big.Float).SetInt(total).Float64()
	ratio, _ := new(big.Rat).SetFrac(aliases, total).Float64()
	allowed := 0.99
	if count >= ratioHigh {
		allowed = 0.10
	} else if count > ratioLow {
		allowed -= 0.89 * (count - ratioLow) / (ratioHigh - ratioLow)
	}
	return aliases.Cmp(big.NewInt(minAliases)) > 0 && count > minDecodes && ratio > allowed
}

func yamlSourceHasAliases(root *yaml.Node, resolved bool) bool {
	seen := make(map[*yaml.Node]bool)
	var hasAlias func(*yaml.Node) bool
	hasAlias = func(n *yaml.Node) bool {
		if n == nil || n.Kind == yaml.ScalarNode {
			return false
		}
		// A parsed source tree only shares nodes through aliases. Resolved sources
		// may share any node, so retain a full seen set for that entrypoint.
		if resolved || n.Anchor != "" {
			if seen[n] {
				return false
			}
			seen[n] = true
		}
		if n.Kind == yaml.AliasNode {
			return true
		}
		for _, c := range n.Content {
			if hasAlias(c) {
				return true
			}
		}
		return false
	}
	return hasAlias(root)
}

// Copy source nodes once and cut graph back-edges to null. Alias edges remain
// shared, so this preparation is proportional to the source graph.
func copyYAMLGraph(root *yaml.Node) *yaml.Node {
	memo := make(map[*yaml.Node]*yaml.Node)
	active := make(map[*yaml.Node]bool)
	var copyNode func(*yaml.Node) *yaml.Node
	copyNode = func(n *yaml.Node) *yaml.Node {
		if n == nil {
			return nil
		}
		if active[n] {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Line: n.Line}
		}
		if old := memo[n]; old != nil {
			return old
		}
		out := *n
		// Merge normalization can reorder/remove keys. Preserve the first written
		// key before that happens, including anchors on a separate preceding line.
		if n.Kind == yaml.MappingNode && len(n.Content) > 0 {
			out.Line = n.Content[0].Line
		}
		memo[n] = &out
		active[n] = true
		out.Content = make([]*yaml.Node, len(n.Content))
		for i, c := range n.Content {
			out.Content[i] = copyNode(c)
		}
		out.Alias = copyNode(n.Alias)
		delete(active, n)
		return &out
	}
	return copyNode(root)
}

// yamlField borrows a selected source field. Actual alias provenance determines
// its use-site location and conversion scope; inline merges retain written fields.
type yamlField struct {
	name  string
	value *yaml.Node
	line  int
	alias *yaml.Node
}

// yamlFields resolves merge precedence once, without materializing values from
// overwritten sources. The memo is document-local and independent of use-site
// locations. Cyclic resolutions are not cached, because their cuts depend on
// the active path. Ordinary aliases remain source nodes until conversion.
func yamlFields(n *yaml.Node, memo map[*yaml.Node][]yamlField, active map[*yaml.Node]bool) ([]yamlField, bool) {
	if n == nil {
		return nil, true
	}
	if active[n] {
		return nil, false
	}
	if fields, ok := memo[n]; ok {
		return fields, true
	}
	active[n] = true
	defer delete(active, n)
	var fields []yamlField
	names := make(map[string]bool)
	complete := true
	inherit := func(source *yaml.Node, line int) {
		inherited, ok := yamlFields(source, memo, active)
		complete = complete && ok
		fields = inheritYAMLFields(fields, names, inherited, source, line)
	}
	switch n.Kind {
	case yaml.AliasNode:
		var inherited []yamlField
		inherited, complete = yamlFields(n.Alias, memo, active)
		fields = append([]yamlField(nil), inherited...)
		for i := range fields {
			fields[i].line = n.Line
			fields[i].alias = n
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			inherit(child, 0)
		}
	case yaml.MappingNode:
		fields = yamlExplicitFields(n)
		for _, field := range fields {
			names[field.name] = true
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if isYAMLMergeKey(n.Content[i]) {
				inherit(n.Content[i+1], n.Content[i].Line)
			}
		}
	}
	if complete {
		memo[n] = fields
	}
	return fields, complete
}

// Only aliases at the merge-source boundary inherit the merge-key location.
// Aliases nested inside an inline source retain their own written use sites.
func yamlMergeAliasUses(source *yaml.Node) map[*yaml.Node]bool {
	var uses map[*yaml.Node]bool
	seen := make(map[*yaml.Node]bool)
	var visit func(*yaml.Node)
	visit = func(n *yaml.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		switch n.Kind {
		case yaml.AliasNode:
			if uses == nil {
				uses = make(map[*yaml.Node]bool)
			}
			uses[n] = true
		case yaml.SequenceNode:
			for _, child := range n.Content {
				visit(child)
			}
		}
	}
	visit(source)
	return uses
}

func inheritYAMLFields(fields []yamlField, names map[string]bool, inherited []yamlField, source *yaml.Node, line int) []yamlField {
	var uses map[*yaml.Node]bool
	if line > 0 {
		uses = yamlMergeAliasUses(source)
	}
	for _, field := range inherited {
		const lineInfoKey = "_dd_lines"
		if names[field.name] || field.name == lineInfoKey {
			continue
		}
		names[field.name] = true
		if line > 0 && uses[field.alias] {
			field.line = line
		}
		fields = append(fields, field)
	}
	return fields
}

func yamlExplicitFields(n *yaml.Node) []yamlField {
	var fields []yamlField
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := yamlAliasTarget(n.Content[i])
		if key == nil || key.Kind != yaml.ScalarNode || isYAMLMergeKey(n.Content[i]) {
			continue
		}
		fields = append(fields, yamlField{name: key.Value, value: n.Content[i+1], line: n.Content[i].Line})
	}
	return fields
}

func isYAMLMergeKey(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Value == "<<" && node.ShortTag() == "!!merge"
}

func yamlAliasTarget(node *yaml.Node) *yaml.Node {
	var visited map[*yaml.Node]bool
	for node != nil && node.Kind == yaml.AliasNode {
		if visited[node] {
			return nil
		}
		if visited == nil {
			visited = make(map[*yaml.Node]bool)
		}
		visited[node] = true
		node = node.Alias
	}
	return node
}
