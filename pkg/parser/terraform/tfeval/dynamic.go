/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// addDynamicBlocks adds the nested blocks a dynamic block generates to out, in
// the shape a block written once per element would have. A dynamic block whose
// for_each or labels do not resolve is kept as written. A canceled ctx stops
// before further generated blocks are evaluated.
func (e *Evaluator) addDynamicBlocks(
	ctx context.Context, out *nestedBlocks, b *hclsyntax.Block, evalCtx *hcl.EvalContext, st *bodyState,
) {
	content := dynamicblock.Content(b)
	exp := dynamicblock.Expand(ctx, b, evalCtx)
	name := dynamicblock.IteratorName(b)
	resolved := content != nil && exp.Resolved
	var scopes []*hcl.EvalContext
	var paths [][]string
	if resolved {
		scopes, paths, resolved = generatedBlocks(ctx, b, exp.Iterators, name, evalCtx)
	}
	if !resolved {
		st.recordDynamic(b, keptAsWritten)
		out.add(append([]string{b.Type}, b.Labels...), objectOrEmpty(e.evalBodyWith(ctx, b.Body, evalCtx, nil, st.withoutMemo())))
		return
	}
	st.recordDynamic(b, len(scopes))
	if st.document == nil {
		st.document = &documentScope{}
	}
	if st.document.generated == nil {
		st.document.generated = make(map[*hclsyntax.Block][]*hclsyntax.Block)
		st.document.children = make(map[*hclsyntax.Block]*documentScope)
	}
	st.document.generated[b] = nil
	for i, scope := range scopes {
		if ctx.Err() != nil {
			break
		}
		// Retain only this concrete block's binding, not its evaluation context.
		// Nested dynamic blocks get their own children, even when their AST is shared.
		document := &documentScope{variables: scope.Variables, file: st.files.view(b.TypeRange.Filename)}
		marker := &hclsyntax.Block{Type: generatedBlockType, Labels: paths[i][1:], Body: content}
		st.document.generated[b] = append(st.document.generated[b], marker)
		st.document.children[marker] = document
		out.add(paths[i], objectOrEmpty(e.evalBodyWith(ctx, content, scope, nil, st.inDynamic(name, document))))
	}
}

// generatedBlocks binds each iterator in a child scope of evalCtx and resolves
// the path of the block it generates. ok is false when any label does not
// resolve: blocks generated with and without their labels would overwrite each
// other. A canceled ctx returns the scopes resolved so far.
func generatedBlocks(
	ctx context.Context, b *hclsyntax.Block, iterators []cty.Value, name string, evalCtx *hcl.EvalContext,
) (scopes []*hcl.EvalContext, paths [][]string, ok bool) {
	scopes = make([]*hcl.EvalContext, 0, len(iterators))
	paths = make([][]string, 0, len(iterators))
	for _, it := range iterators {
		if ctx.Err() != nil {
			break
		}
		child := evalCtx.NewChild()
		child.Variables = map[string]cty.Value{name: it}
		labels, resolved := dynamicblock.Labels(b, child)
		if !resolved {
			return nil, nil, false
		}
		scopes = append(scopes, child)
		paths = append(paths, append([]string{dynamicblock.GeneratedType(b)}, labels...))
	}
	return scopes, paths, true
}

// DynamicCounts maps a dynamic block to how many blocks it generated, or to
// unknownDynamicCount when its evaluations disagreed (a nested dynamic block
// generates a different number under each element of its parent).
type DynamicCounts map[*hclsyntax.Block]int

const unknownDynamicCount = -1

// keptAsWritten records a dynamic block that was not expanded; it generated no
// blocks, but its as-written form is in the output.
const keptAsWritten = -2

func (st *bodyState) recordDynamic(b *hclsyntax.Block, n int) {
	if st == nil || st.dynamic == nil {
		return
	}
	if st.dynamic.counts == nil {
		st.dynamic.counts = make(DynamicCounts)
	}
	if prev, seen := st.dynamic.counts[b]; seen && prev != n {
		n = unknownDynamicCount
	}
	st.dynamic.counts[b] = n
}

// documentScope retains presentation provenance for concrete generated blocks.
// It shares source bodies and cty values, and never keeps an evaluation context.
type documentScope struct {
	variables map[string]cty.Value
	files     map[string]*fileInputView
	file      *fileInputView
	generated map[*hclsyntax.Block][]*hclsyntax.Block
	children  map[*hclsyntax.Block]*documentScope
}

// liftFields lifts the fields of one block or of the resource, whose written
// nested blocks are schema (buildBlockSchema; nil when it has none): each
// nested block's own dynamic blocks, and the blocks the dynamic field
// generates. A dynamic block of unknown for_each is the one block it stands
// for, built from its content and placed after the static blocks of its type.
// Attribute values are never lifted: an object attribute may hold a "dynamic"
// key that is data. The evaluator keeps such a block under the as-written
// dynamic key, which the documents read, so the fields it is given are not
// changed.
func liftFields(fields map[string]cty.Value, schema *blockSchema) map[string]cty.Value {
	out := make(map[string]cty.Value, len(fields))
	for k, field := range fields {
		if child, isBlock := schemaChild(schema, k); isBlock {
			field = liftUnknownDynamicValue(field, child)
		}
		out[k] = field
	}
	if dyn, ok := fields[blockTypeDynamic]; ok && schema != nil {
		for gen, generated := range unknownDynamicBlocks(dyn, schema) {
			out[gen] = appendBlockValue(out[gen], generated)
		}
		// A labeled dynamic block cannot be lifted: its labels are unknown, so
		// its blocks have no known key. Their existence is unknown, though, so
		// the block is marked unknown unless written blocks of its type exist.
		for _, gen := range labeledUnknownDynamicTypes(dyn) {
			if _, written := out[gen]; !written {
				out[gen] = cty.DynamicVal
			}
		}
	}
	return out
}

func schemaChild(schema *blockSchema, name string) (*blockSchema, bool) {
	if schema == nil {
		return nil, false
	}
	child, ok := schema.children[name]
	return child, ok
}

// labeledUnknownDynamicTypes lists the generated types of the labeled dynamic
// blocks in the as-written dynamic value dyn.
func labeledUnknownDynamicTypes(dyn cty.Value) []string {
	var out []string
	if dyn.IsNull() || !dyn.Type().IsObjectType() {
		return nil
	}
	for gen, decl := range dyn.AsValueMap() {
		for _, d := range sequenceOrSelf(decl) {
			if d.Type().IsObjectType() && d.Type().HasAttribute("labels") {
				out = append(out, gen)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

// liftUnknownDynamicValue lifts the dynamic blocks of v, the value of a nested
// block whose written nested blocks are schema: one block, or a sequence of
// them. Anything else is returned as it is.
func liftUnknownDynamicValue(v cty.Value, schema *blockSchema) cty.Value {
	if v == cty.NilVal {
		return v
	}
	v, _ = v.UnmarkDeep()
	if !v.IsKnown() || v.IsNull() {
		return v
	}
	switch ty := v.Type(); {
	case ty.IsTupleType():
		elems := v.AsValueSlice()
		lifted := make([]cty.Value, len(elems))
		for i, elem := range elems {
			lifted[i] = liftUnknownDynamicValue(elem, schema)
		}
		return cty.TupleVal(lifted)
	case ty.IsObjectType():
		return cty.ObjectVal(liftFields(v.AsValueMap(), schema))
	}
	return v
}

// unknownDynamicBlocks returns, per generated type, the content of each dynamic
// block of the as-written dynamic value dyn that has no labels, in a block
// whose written nested blocks are schema.
func unknownDynamicBlocks(dyn cty.Value, schema *blockSchema) map[string]cty.Value {
	out := make(map[string]cty.Value)
	if dyn.IsNull() || !dyn.Type().IsObjectType() {
		return out
	}
	for gen, decl := range dyn.AsValueMap() {
		for _, d := range sequenceOrSelf(decl) {
			if !d.Type().IsObjectType() || d.Type().HasAttribute("labels") || !d.Type().HasAttribute(scopedBlockContent) {
				continue
			}
			child, _ := schemaChild(schema, gen)
			content := liftUnknownDynamicValue(d.GetAttr(scopedBlockContent), child)
			if content.Type().IsObjectType() {
				out[gen] = appendBlockValue(out[gen], content)
			}
		}
	}
	return out
}

// sequenceOrSelf returns the elements of a tuple, or v itself.
func sequenceOrSelf(v cty.Value) []cty.Value {
	if v.Type().IsTupleType() {
		return v.AsValueSlice()
	}
	return []cty.Value{v}
}

// appendBlockValue adds block to the blocks of its type already in current, as
// the evaluator does for a repeated block; a nil current has none.
func appendBlockValue(current, block cty.Value) cty.Value {
	if current == cty.NilVal {
		return block
	}
	if current.Type().IsTupleType() {
		return cty.TupleVal(append(current.AsValueSlice(), block))
	}
	return cty.TupleVal([]cty.Value{current, block})
}

// scopedView is the body, dynamic counts and attributes of a resource evaluated
// with its JSON dynamic blocks lifted (see ResolvedResource.scoped).
type scopedView struct {
	body   *hclsyntax.Body
	counts DynamicCounts
	attrs  map[string]cty.Value
}

// scopeBody is the body the scoped contract reads for r.
func (r *ResolvedResource) scopeBody() *hclsyntax.Body {
	if r.scoped != nil {
		return r.scoped.body
	}
	return r.Body
}

// scopeCounts is the dynamic counts of scopeBody.
func (r *ResolvedResource) scopeCounts() DynamicCounts {
	if r.scoped != nil {
		return r.scoped.counts
	}
	return r.DynamicCounts
}

// scopeAttributes is the attributes the scoped contract reads for r.
func (r *ResolvedResource) scopeAttributes() map[string]cty.Value {
	if r.scoped != nil {
		return r.scoped.attrs
	}
	return r.Attributes
}
