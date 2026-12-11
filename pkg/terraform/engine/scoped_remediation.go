/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

const (
	maxRemediationEdits     = 16
	maxRemediationDepth     = 32
	maxRemediationBytes     = 64 * 1024
	maxRemediationPathIndex = 100000
	floatParseBase          = 10
	floatParsePrec          = 128
	opSet                   = "set"
	opRemove                = "remove"
	opAddBlock              = "add_block"
)

type declEdit struct {
	op    string
	path  []editPathSeg
	value any
	body  map[string]any
}

type editPathSeg struct {
	key     string
	index   int
	isIndex bool
}

type bytePatch struct {
	start int
	end   int
	text  string
}

// newTerraformScopedFixRenderer returns a ScopedFixRenderer for r when r meets
// all v1 declarative HCL AST safety gates (repository-owned native .tf/.tofu
// root managed resource, no overrides, no child/shared module, no count or
// for_each, no duplicate root declarations). Otherwise it returns nil so the
// finding is preserved without emitting an unsafe SARIF fix.
func newTerraformScopedFixRenderer(
	r *tfeval.ResolvedResource,
	file *model.FileMetadata,
	data *tfeval.ScopedResourceData,
	hasDuplicateDecls bool,
	isExternal func(string) bool,
) engine.ScopedFixRenderer {
	if !isFixEligibleResource(r, file, hasDuplicateDecls, isExternal) {
		return nil
	}
	// Share the existing immutable string rather than allocating a []byte copy
	// per resource; convert to bytes lazily only when a finding requests a fix.
	origData := file.OriginalData
	resType := r.Type
	resName := tfeval.ResourceBaseName(r.Name)
	defLine := r.DefLine
	filePath := file.FilePath
	attrs := data.Attrs
	unknowns := data.Unknowns
	openBlocks := data.OpenBlocks

	return func(_ context.Context, findingPath []any, rawRem any, description string) *model.SarifFix {
		edits, ok := decodeRemediationEdits(findingPath, rawRem)
		if !ok {
			return nil
		}
		return renderHCLFixTransaction([]byte(origData), filePath, resType, resName, defLine, attrs, unknowns, openBlocks, edits, description)
	}
}

func isFixEligibleResource(
	r *tfeval.ResolvedResource,
	file *model.FileMetadata,
	hasDuplicateDecls bool,
	isExternal func(string) bool,
) bool {
	if !isFixEligibleFile(file, hasDuplicateDecls, isExternal) {
		return false
	}
	if r == nil || r.Data || r.ModuleAddress != "" || len(r.CallChain) > 0 || r.DeclarationBody != nil {
		return false
	}
	return r.InstanceKey == cty.NilVal && r.Body != nil &&
		r.Body.Attributes["count"] == nil && r.Body.Attributes["for_each"] == nil
}

func isFixEligibleFile(file *model.FileMetadata, hasDuplicateDecls bool, isExternal func(string) bool) bool {
	if file == nil || file.OriginalData == "" || hasDuplicateDecls || file.TerragruntTranslation != nil {
		return false
	}
	if isExternal != nil && isExternal(file.FilePath) {
		return false
	}
	return tfpath.IsHCLConfig(file.FilePath) && !tfpath.IsOverrideFile(file.FilePath)
}

func decodeRemediationEdits(findingPath []any, raw any) ([]declEdit, bool) {
	if encoded, err := json.Marshal(raw); err != nil || len(encoded) > maxRemediationBytes {
		return nil, false
	}
	var rawList []any
	switch v := raw.(type) {
	case map[string]any:
		rawList = []any{v}
	case []any:
		rawList = v
	default:
		return nil, false
	}
	if len(rawList) == 0 || len(rawList) > maxRemediationEdits {
		return nil, false
	}
	edits := make([]declEdit, 0, len(rawList))
	for _, item := range rawList {
		e, valid := decodeSingleEdit(findingPath, item)
		if !valid {
			return nil, false
		}
		edits = append(edits, e)
	}
	return edits, true
}

func decodeSingleEdit(findingPath []any, raw any) (declEdit, bool) {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 || len(m) > 2 {
		return declEdit{}, false
	}
	rawPath := any(findingPath)
	if overridePath, hasOverride := m["path"]; hasOverride {
		rawPath = overridePath
	} else if len(m) != 1 {
		return declEdit{}, false
	}
	path, ok := decodeEditPath(rawPath)
	if !ok {
		return declEdit{}, false
	}
	return decodeSingleEditOp(m, path)
}

func decodeSingleEditOp(m map[string]any, path []editPathSeg) (declEdit, bool) {
	if val, hasSet := m[opSet]; hasSet {
		return declEdit{op: opSet, path: path, value: val}, validBoundedValue(val, 0)
	}
	if rmVal, hasRm := m[opRemove]; hasRm {
		b, ok := rmVal.(bool)
		return declEdit{op: opRemove, path: path}, ok && b
	}
	if rawBody, hasBlk := m[opAddBlock]; hasBlk {
		bodyMap, ok := rawBody.(map[string]any)
		if !ok || path[len(path)-1].isIndex || isForbiddenAddBlockType(path[len(path)-1].key) || !validBoundedValue(bodyMap, 0) {
			return declEdit{}, false
		}
		return declEdit{op: opAddBlock, path: path, body: bodyMap}, true
	}
	return declEdit{}, false
}

func isForbiddenAddBlockType(blockType string) bool {
	return blockType == dynamicBlockType || isForbiddenFixRootMetaAttr(blockType)
}

func decodeEditPath(raw any) ([]editPathSeg, bool) {
	slice, ok := raw.([]any)
	if !ok || len(slice) == 0 || len(slice) > maxRemediationDepth {
		return nil, false
	}
	out := make([]editPathSeg, 0, len(slice))
	for _, seg := range slice {
		if s, ok := seg.(string); ok {
			if s == "" {
				return nil, false
			}
			out = append(out, editPathSeg{key: s})
			continue
		}
		if idx, ok := strictInt(seg); ok && idx >= 0 && idx <= maxRemediationPathIndex {
			out = append(out, editPathSeg{index: idx, isIndex: true})
			continue
		}
		return nil, false
	}
	if len(out) > 0 && !out[0].isIndex && isForbiddenFixRootMetaAttr(out[0].key) {
		return nil, false
	}
	return out, true
}

// isForbiddenFixRootMetaAttr rejects Terraform resource meta-arguments as
// declarative edit targets (for example `set(0)` on `["count"]`, which would
// silently remove the resource from the deployment).
func isForbiddenFixRootMetaAttr(key string) bool {
	switch key {
	case planRefCount, "for_each", "provider", "depends_on", "lifecycle", "provisioner", "connection":
		return true
	default:
		return false
	}
}

func strictInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		if n < math.MinInt32 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < math.MinInt32 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i64, err := n.Int64()
		if err != nil || i64 < math.MinInt32 || i64 > math.MaxInt32 {
			return 0, false
		}
		return int(i64), true
	default:
		return 0, false
	}
}

func validBoundedValue(v any, depth int) bool {
	if depth > maxRemediationDepth {
		return false
	}
	switch val := v.(type) {
	case nil, bool, string, int, int64, float64, json.Number:
		return true
	case []any:
		for _, elem := range val {
			if !validBoundedValue(elem, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		for k, elem := range val {
			if k == "" || !validBoundedValue(elem, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func renderHCLFixTransaction(
	src []byte,
	filePath, resType, resName string,
	defLine int,
	attrs, unknowns map[string]any,
	openBlocks map[string]bool,
	edits []declEdit,
	description string,
) *model.SarifFix {
	file, diags := hclsyntax.ParseConfig(src, filePath, hcl.InitialPos)
	if diags.HasErrors() || file == nil {
		return nil
	}
	syntaxBody, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	resBlock := findUniqueWrittenResource(syntaxBody, resType, resName, defLine)
	if resBlock == nil {
		return nil
	}

	patches := make([]bytePatch, 0, len(edits))
	for i := range edits {
		e := &edits[i]
		if editTouchesUncertainty(e.path, unknowns, openBlocks) {
			return nil
		}
		patch, ok := resolveEditPatch(src, resBlock.Body, resType, attrs, e)
		if !ok {
			return nil
		}
		patches = append(patches, patch)
	}
	if !patchesDisjoint(patches) {
		return nil
	}

	patched, ok := applyBytePatches(src, patches)
	if !ok {
		return nil
	}
	if !verifyReparsedPatchedHCL(patched, filePath, resType, resName, edits) {
		return nil
	}

	replacements := buildSortedFixReplacements(src, patches)
	desc := strings.TrimSpace(description)
	if desc == "" {
		desc = "Apply declarative Terraform HCL remediation"
	}
	return &model.SarifFix{
		Description: model.FixMessage{Text: desc},
		ArtifactChanges: []model.ArtifactChange{
			{
				Replacements: replacements,
			},
		},
	}
}

func buildSortedFixReplacements(src []byte, patches []bytePatch) []model.FixReplacement {
	replacements := make([]model.FixReplacement, len(patches))
	for i, p := range patches {
		replacements[i] = model.FixReplacement{
			DeletedRegion:   byteSpanToSarifRegion(src, p.start, p.end),
			InsertedContent: model.FixContent{Text: p.text},
		}
	}
	sort.Slice(replacements, func(i, j int) bool {
		a, b := replacements[i].DeletedRegion, replacements[j].DeletedRegion
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.StartColumn != b.StartColumn {
			return a.StartColumn < b.StartColumn
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		return a.EndColumn < b.EndColumn
	})
	return replacements
}

func findUniqueWrittenResource(body *hclsyntax.Body, resType, resName string, defLine int) *hclsyntax.Block {
	var matched *hclsyntax.Block
	for _, b := range body.Blocks {
		if b.Type != terraformResourceBlock || len(b.Labels) != 2 {
			continue
		}
		if b.Labels[0] != resType || b.Labels[1] != resName {
			continue
		}
		if matched != nil {
			// Duplicate written declaration in the same file: refuse.
			return nil
		}
		matched = b
	}
	if matched == nil {
		return nil
	}
	if defLine > 0 && matched.TypeRange.Start.Line != defLine {
		return nil
	}
	return matched
}

func editTouchesUncertainty(path []editPathSeg, unknowns map[string]any, openBlocks map[string]bool) bool {
	if pathHitsOpenBlock(path, openBlocks) {
		return true
	}
	if len(unknowns) == 0 {
		return false
	}
	var cur any = unknowns
	for _, seg := range path {
		next, uncertain, done := stepUnknownTree(cur, seg)
		if uncertain {
			return true
		}
		if done {
			return false
		}
		cur = next
	}
	return hasAnyTrue(cur)
}

func pathHitsOpenBlock(path []editPathSeg, openBlocks map[string]bool) bool {
	if len(openBlocks) == 0 {
		return false
	}
	var parts []string
	for _, seg := range path {
		if !seg.isIndex {
			parts = append(parts, seg.key)
			if openBlocks[strings.Join(parts, ".")] {
				return true
			}
		}
	}
	return false
}

func stepUnknownTree(cur any, seg editPathSeg) (next any, uncertain, done bool) {
	if b, ok := cur.(bool); ok && b {
		return nil, true, true
	}
	switch node := cur.(type) {
	case map[string]any:
		if dyn, _ := node["_dynamic"].(bool); dyn {
			return nil, true, true
		}
		if seg.isIndex {
			if seg.index == 0 {
				return node, false, false
			}
			return nil, false, true
		}
		child, exists := node[seg.key]
		if !exists {
			return nil, false, true
		}
		return child, false, false
	case []any:
		if !seg.isIndex || seg.index >= len(node) {
			return nil, false, true
		}
		return node[seg.index], false, false
	default:
		return nil, false, true
	}
}

func hasAnyTrue(v any) bool {
	switch node := v.(type) {
	case bool:
		return node
	case map[string]any:
		for _, elem := range node {
			if hasAnyTrue(elem) {
				return true
			}
		}
	case []any:
		for _, elem := range node {
			if hasAnyTrue(elem) {
				return true
			}
		}
	}
	return false
}

// resolveEditPatch walks only static written HCL blocks and literal object/tuple
// constructors to compute a single exact byte patch.
func resolveEditPatch(src []byte, rootBody *hclsyntax.Body, resType string, attrs map[string]any, edit *declEdit) (bytePatch, bool) {
	switch edit.op {
	case opSet:
		return resolveSetPatch(src, rootBody, resType, attrs, edit)
	case opRemove:
		return resolveRemovePatch(src, rootBody, attrs, edit)
	case opAddBlock:
		return resolveAddBlockPatch(src, rootBody, edit)
	default:
		return bytePatch{}, false
	}
}

func lookupAttrAtPath(attrs map[string]any, path []editPathSeg) (any, bool) {
	var cur any = attrs
	for _, seg := range path {
		switch node := cur.(type) {
		case map[string]any:
			if seg.isIndex {
				if seg.index == 0 {
					continue
				}
				return nil, false
			}
			v, exists := node[seg.key]
			if !exists {
				return nil, false
			}
			cur = v
		case []any:
			if !seg.isIndex || seg.index < 0 || seg.index >= len(node) {
				return nil, false
			}
			cur = node[seg.index]
		default:
			return nil, false
		}
	}
	return cur, true
}

// walkToParentBody walks static nested blocks (e.g. ["versioning", 0] or
// ["settings", 0, "backup_configuration", 0]) and returns the target HCL body,
// refusing whenever any dynamic block of a traversed family exists (even with
// zero expansion).
func walkToParentBody(root *hclsyntax.Body, segs []editPathSeg) (*hclsyntax.Body, bool) {
	cur := root
	i := 0
	for i < len(segs) {
		if segs[i].isIndex {
			return nil, false
		}
		family := segs[i].key
		if hasDynamicBlockFamily(cur, family) {
			return nil, false
		}
		blocks := staticBlocksOfType(cur, family)
		if len(blocks) == 0 {
			return nil, false
		}
		idx := 0
		i++
		if i < len(segs) && segs[i].isIndex {
			idx = segs[i].index
			i++
		} else if len(blocks) != 1 {
			return nil, false
		}
		if idx < 0 || idx >= len(blocks) {
			return nil, false
		}
		cur = blocks[idx].Body
	}
	return cur, true
}

func hasDynamicBlockFamily(body *hclsyntax.Body, family string) bool {
	if body == nil {
		return false
	}
	for _, b := range body.Blocks {
		if b.Type == dynamicBlockType && dynamicblock.GeneratedType(b) == family {
			return true
		}
	}
	return false
}

func staticBlocksOfType(body *hclsyntax.Body, typ string) []*hclsyntax.Block {
	var out []*hclsyntax.Block
	for _, b := range body.Blocks {
		if b.Type == typ && len(b.Labels) == 0 {
			out = append(out, b)
		}
	}
	return out
}

type exprTarget struct {
	expr        hclsyntax.Expression
	attr        *hclsyntax.Attribute
	parentTuple *hclsyntax.TupleConsExpr
	tupleIdx    int
}

// walkToExpr resolves edit.path inside rootBody to a target HCL expression
// (either an attribute's RHS expression or a literal element inside an
// ObjectConsExpr / TupleConsExpr).
func walkToExpr(root *hclsyntax.Body, path []editPathSeg) (exprTarget, bool) {
	curBody := root
	i := 0
	for i < len(path) {
		if path[i].isIndex {
			return exprTarget{}, false
		}
		key := path[i].key
		if hasDynamicBlockFamily(curBody, key) {
			return exprTarget{}, false
		}
		if a, exists := curBody.Attributes[key]; exists {
			if i == len(path)-1 {
				return exprTarget{expr: a.Expr, attr: a}, true
			}
			return walkLiteralExpr(a.Expr, path[i+1:])
		}
		blocks := staticBlocksOfType(curBody, key)
		if len(blocks) == 0 {
			return exprTarget{}, false
		}
		idx := 0
		i++
		if i < len(path) && path[i].isIndex {
			idx = path[i].index
			i++
		} else if len(blocks) != 1 {
			return exprTarget{}, false
		}
		if idx < 0 || idx >= len(blocks) {
			return exprTarget{}, false
		}
		curBody = blocks[idx].Body
	}
	return exprTarget{}, false
}

func walkLiteralExpr(expr hclsyntax.Expression, segs []editPathSeg) (exprTarget, bool) {
	cur := unwrapParens(expr)
	for i, seg := range segs {
		switch e := cur.(type) {
		case *hclsyntax.ObjectConsExpr:
			if seg.isIndex {
				if seg.index == 0 {
					continue
				}
				return exprTarget{}, false
			}
			var found hclsyntax.Expression
			for _, item := range e.Items {
				k, isLit := literalObjectKey(item.KeyExpr)
				if !isLit {
					return exprTarget{}, false
				}
				if k == seg.key {
					if found != nil {
						return exprTarget{}, false
					}
					found = item.ValueExpr
				}
			}
			if found == nil {
				return exprTarget{}, false
			}
			cur = unwrapParens(found)
		case *hclsyntax.TupleConsExpr:
			if !seg.isIndex || seg.index < 0 || seg.index >= len(e.Exprs) {
				return exprTarget{}, false
			}
			if i == len(segs)-1 {
				return exprTarget{expr: e.Exprs[seg.index], parentTuple: e, tupleIdx: seg.index}, true
			}
			cur = unwrapParens(e.Exprs[seg.index])
		default:
			return exprTarget{}, false
		}
	}
	return exprTarget{expr: cur}, true
}

func unwrapParens(expr hclsyntax.Expression) hclsyntax.Expression {
	for {
		p, ok := expr.(*hclsyntax.ParenthesesExpr)
		if !ok {
			return expr
		}
		expr = p.Expression
	}
}

func literalObjectKey(expr hclsyntax.Expression) (string, bool) {
	if kw := hcl.ExprAsKeyword(expr); kw != "" {
		return kw, true
	}
	if okw, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		expr = okw.Wrapped
	}
	val, ok := evalStrictLiteral(expr)
	if !ok {
		return "", false
	}
	s, ok := val.(string)
	return s, ok
}

// evalStrictLiteral evaluates expr ONLY when it is a pure written HCL literal
// (no var.*, local.*, data.*, functions, interpolations, conditionals, or for
// expressions).
func evalStrictLiteral(expr hclsyntax.Expression) (any, bool) {
	expr = unwrapParens(expr)
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return ctyLiteralToGo(e.Val)
	case *hclsyntax.TemplateExpr:
		return evalLiteralTemplate(e)
	case *hclsyntax.TemplateWrapExpr:
		return evalStrictLiteral(e.Wrapped)
	case *hclsyntax.UnaryOpExpr:
		return evalLiteralNegate(e)
	case *hclsyntax.TupleConsExpr:
		return evalLiteralTuple(e)
	case *hclsyntax.ObjectConsExpr:
		return evalLiteralObject(e)
	default:
		return nil, false
	}
}

func evalLiteralTemplate(e *hclsyntax.TemplateExpr) (any, bool) {
	if len(e.Parts) == 0 {
		return "", true
	}
	if len(e.Parts) != 1 {
		return nil, false
	}
	lit, ok := e.Parts[0].(*hclsyntax.LiteralValueExpr)
	if !ok || !lit.Val.IsKnown() || lit.Val.IsNull() || lit.Val.Type() != cty.String {
		return nil, false
	}
	return lit.Val.AsString(), true
}

func evalLiteralNegate(e *hclsyntax.UnaryOpExpr) (any, bool) {
	if e.Op != hclsyntax.OpNegate {
		return nil, false
	}
	inner, ok := evalStrictLiteral(e.Val)
	if !ok {
		return nil, false
	}
	switch n := inner.(type) {
	case int64:
		return -n, true
	case float64:
		return -n, true
	case json.Number:
		s := n.String()
		if strings.HasPrefix(s, "-") {
			return json.Number(strings.TrimPrefix(s, "-")), true
		}
		return json.Number("-" + s), true
	default:
		return nil, false
	}
}

func evalLiteralTuple(e *hclsyntax.TupleConsExpr) (any, bool) {
	out := make([]any, len(e.Exprs))
	for i, elem := range e.Exprs {
		v, ok := evalStrictLiteral(elem)
		if !ok {
			return nil, false
		}
		out[i] = v
	}
	return out, true
}

func evalLiteralObject(e *hclsyntax.ObjectConsExpr) (any, bool) {
	out := make(map[string]any, len(e.Items))
	for _, item := range e.Items {
		k, ok := literalObjectKey(item.KeyExpr)
		if !ok {
			return nil, false
		}
		if _, dup := out[k]; dup {
			return nil, false
		}
		v, ok := evalStrictLiteral(item.ValueExpr)
		if !ok {
			return nil, false
		}
		out[k] = v
	}
	return out, true
}

func ctyLiteralToGo(v cty.Value) (any, bool) {
	if v == cty.NilVal || !v.IsKnown() {
		return nil, false
	}
	if v.IsNull() {
		return nil, true
	}
	switch v.Type() {
	case cty.Bool:
		return v.True(), true
	case cty.String:
		return v.AsString(), true
	case cty.Number:
		bf := v.AsBigFloat()
		if bf.IsInt() {
			if i64, acc := bf.Int64(); acc == big.Exact {
				return i64, true
			}
		}
		if !bigFloatWithinSafeExp(bf) {
			return nil, false
		}
		return json.Number(bf.Text('g', -1)), true
	default:
		return nil, false
	}
}

// literalValuesEqual reports whether a written literal a is the projected
// value b. Primitives compare as Terraform converts them to the projected
// type, so a written false is the projected "false" of a string attribute.
func literalValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if converted, ok := convertLiteralLike(a, b); ok {
		a = converted
	}
	if na, ok := asBigFloat(a); ok {
		nb, ok := asBigFloat(b)
		return ok && na.Cmp(nb) == 0
	}
	switch va := a.(type) {
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	case []any:
		return literalSlicesEqual(va, b)
	case map[string]any:
		return literalMapsEqual(va, b)
	default:
		return false
	}
}

// convertLiteralLike converts the primitive a to the primitive type of b as
// Terraform does. It reports false when either is not a primitive, they
// already share a type, or the conversion fails.
func convertLiteralLike(a, b any) (any, bool) {
	av, ok := primitiveCty(a)
	if !ok {
		return nil, false
	}
	bv, ok := primitiveCty(b)
	if !ok || av.Type().Equals(bv.Type()) {
		return nil, false
	}
	out, err := convert.Convert(av, bv.Type())
	if err != nil {
		return nil, false
	}
	switch {
	case out.Type() == cty.String:
		return out.AsString(), true
	case out.Type() == cty.Bool:
		return out.True(), true
	default:
		return json.Number(out.AsBigFloat().Text('g', -1)), true
	}
}

func primitiveCty(v any) (cty.Value, bool) {
	switch t := v.(type) {
	case string:
		return cty.StringVal(t), true
	case bool:
		return cty.BoolVal(t), true
	}
	if f, ok := asBigFloat(v); ok {
		return cty.NumberVal(f), true
	}
	return cty.NilVal, false
}

func literalSlicesEqual(va []any, b any) bool {
	vb, ok := b.([]any)
	if !ok || len(va) != len(vb) {
		return false
	}
	for i := range va {
		if !literalValuesEqual(va[i], vb[i]) {
			return false
		}
	}
	return true
}

func literalMapsEqual(va map[string]any, b any) bool {
	vb, ok := b.(map[string]any)
	if !ok || len(va) != len(vb) {
		return false
	}
	for k, elem := range va {
		other, exists := vb[k]
		if !exists || !literalValuesEqual(elem, other) {
			return false
		}
	}
	return true
}

func asBigFloat(v any) (*big.Float, bool) {
	switch n := v.(type) {
	case int:
		return new(big.Float).SetPrec(floatParsePrec).SetInt64(int64(n)), true
	case int64:
		return new(big.Float).SetPrec(floatParsePrec).SetInt64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, false
		}
		bf, _, err := big.ParseFloat(strconv.FormatFloat(n, 'g', -1, 64), floatParseBase, floatParsePrec, big.ToNearestEven)
		return bf, err == nil
	case json.Number:
		bf, _, err := big.ParseFloat(n.String(), floatParseBase, floatParsePrec, big.ToNearestEven)
		return bf, err == nil
	default:
		return nil, false
	}
}

const maxRenderedNumberBinExp = 512

func renderHCLLiteral(v any) (string, bool) {
	if !withinSafeNumericBounds(v) {
		return "", false
	}
	cv, ok := goValueToCty(v)
	if !ok {
		return "", false
	}
	rendered := string(hclwrite.TokensForValue(cv).Bytes())
	if len(rendered) > maxRemediationBytes {
		return "", false
	}
	return rendered, true
}

func bigFloatWithinSafeExp(bf *big.Float) bool {
	if bf == nil || bf.Sign() == 0 {
		return bf != nil
	}
	exp := bf.MantExp(nil)
	return exp >= -maxRenderedNumberBinExp && exp <= maxRenderedNumberBinExp
}

func withinSafeNumericBounds(v any) bool {
	switch val := v.(type) {
	case float64:
		return !math.IsNaN(val) && !math.IsInf(val, 0) && bigFloatWithinSafeExp(big.NewFloat(val))
	case json.Number:
		bf, _, err := big.ParseFloat(val.String(), floatParseBase, floatParsePrec, big.ToNearestEven)
		return err == nil && bigFloatWithinSafeExp(bf)
	case []any:
		return !slices.ContainsFunc(val, func(elem any) bool { return !withinSafeNumericBounds(elem) })
	case map[string]any:
		for _, elem := range val {
			if !withinSafeNumericBounds(elem) {
				return false
			}
		}
	}
	return true
}

func goValueToCty(v any) (cty.Value, bool) {
	switch val := v.(type) {
	case nil:
		return cty.NullVal(cty.DynamicPseudoType), true
	case bool:
		return cty.BoolVal(val), true
	case string:
		return cty.StringVal(val), true
	case int:
		return cty.NumberIntVal(int64(val)), true
	case int64:
		return cty.NumberIntVal(val), true
	case float64:
		return cty.NumberFloatVal(val), true
	case json.Number:
		nv, err := cty.ParseNumberVal(val.String())
		return nv, err == nil
	case []any:
		elems := make([]cty.Value, len(val))
		for i, elem := range val {
			ce, ok := goValueToCty(elem)
			if !ok {
				return cty.NilVal, false
			}
			elems[i] = ce
		}
		return cty.TupleVal(elems), true
	case map[string]any:
		m := make(map[string]cty.Value, len(val))
		for k, elem := range val {
			ce, ok := goValueToCty(elem)
			if !ok {
				return cty.NilVal, false
			}
			m[k] = ce
		}
		return cty.ObjectVal(m), true
	default:
		return cty.NilVal, false
	}
}

// resolveSetPatch handles `{"set": value}`: if edit.path already exists in the
// written AST, it replaces the exact literal expression (requiring it to be a
// pure written literal matching the evaluated value in attrs); if absent, it
// inserts the attribute into the existing parent block.
func resolveSetPatch(src []byte, rootBody *hclsyntax.Body, resType string, attrs map[string]any, edit *declEdit) (bytePatch, bool) {
	if target, found := walkToExpr(rootBody, edit.path); found {
		actual, ok := evalStrictLiteral(target.expr)
		if !ok {
			return bytePatch{}, false
		}
		if evalVal, hasEval := lookupAttrAtPath(attrs, edit.path); hasEval && !literalValuesEqual(actual, evalVal) {
			return bytePatch{}, false
		}
		rendered, ok := renderHCLLiteral(edit.value)
		if !ok {
			return bytePatch{}, false
		}
		r := target.expr.Range()
		if !validByteSpan(src, r.Start.Byte, r.End.Byte) {
			return bytePatch{}, false
		}
		return bytePatch{start: r.Start.Byte, end: r.End.Byte, text: rendered}, true
	}
	if edit.path[len(edit.path)-1].isIndex {
		return bytePatch{}, false
	}
	if evalVal, existsInProjection := lookupAttrAtPath(attrs, edit.path); existsInProjection {
		// Allow inserting an attribute whose projected value is purely a
		// scanner-materialized provider default (absent from written HCL).
		if !isMaterializedProviderDefault(resType, edit.path, evalVal) {
			return bytePatch{}, false
		}
	}
	return resolveInsertFieldPatch(src, rootBody, edit)
}

// isMaterializedProviderDefault reports whether val at path is the provider
// default the scanner materializes for resType, at the top level or inside a
// nested block.
func isMaterializedProviderDefault(resType string, path []editPathSeg, val any) bool {
	if len(path) == 1 && !path[0].isIndex {
		return tfeval.IsProviderDefault(resType, path[0].key, val)
	}
	segs := make([]any, len(path))
	for i, seg := range path {
		if seg.isIndex {
			segs[i] = seg.index
		} else {
			segs[i] = seg.key
		}
	}
	return tfeval.IsProviderDefaultAt(resType, segs, val)
}

func resolveInsertFieldPatch(src []byte, rootBody *hclsyntax.Body, edit *declEdit) (bytePatch, bool) {
	parentBody, ok := walkToParentBody(rootBody, edit.path[:len(edit.path)-1])
	if !ok {
		return bytePatch{}, false
	}
	fieldName := edit.path[len(edit.path)-1].key
	if !hclsyntax.ValidIdentifier(fieldName) || hasDynamicBlockFamily(parentBody, fieldName) {
		return bytePatch{}, false
	}
	if _, exists := parentBody.Attributes[fieldName]; exists {
		return bytePatch{}, false
	}
	if len(staticBlocksOfType(parentBody, fieldName)) > 0 {
		return bytePatch{}, false
	}
	rendered, ok := renderHCLLiteral(edit.value)
	if !ok {
		return bytePatch{}, false
	}
	return buildBodyInsertPatch(src, parentBody, fmt.Sprintf("%s = %s", fieldName, rendered))
}

func resolveAddBlockPatch(src []byte, rootBody *hclsyntax.Body, edit *declEdit) (bytePatch, bool) {
	parentBody, ok := walkToParentBody(rootBody, edit.path[:len(edit.path)-1])
	if !ok {
		return bytePatch{}, false
	}
	blockType := edit.path[len(edit.path)-1].key
	if !hclsyntax.ValidIdentifier(blockType) || hasDynamicBlockFamily(parentBody, blockType) {
		return bytePatch{}, false
	}
	if _, exists := parentBody.Attributes[blockType]; exists {
		return bytePatch{}, false
	}
	if len(staticBlocksOfType(parentBody, blockType)) > 0 {
		return bytePatch{}, false
	}
	keys := make([]string, 0, len(edit.body))
	for k := range edit.body {
		if !hclsyntax.ValidIdentifier(k) {
			return bytePatch{}, false
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	eol := detectLineEnding(src)
	childIndent := detectBodyChildIndent(src, parentBody)
	var b strings.Builder
	b.WriteString(blockType)
	b.WriteString(" {")
	for _, k := range keys {
		valText, ok := renderHCLLiteral(edit.body[k])
		if !ok {
			return bytePatch{}, false
		}
		b.WriteString(eol)
		b.WriteString(childIndent)
		b.WriteString("  ")
		b.WriteString(k)
		b.WriteString(" = ")
		b.WriteString(valText)
	}
	b.WriteString(eol)
	b.WriteString(childIndent)
	b.WriteByte('}')
	return buildBodyInsertPatch(src, parentBody, b.String())
}

func resolveRemovePatch(src []byte, rootBody *hclsyntax.Body, attrs map[string]any, edit *declEdit) (bytePatch, bool) {
	target, ok := walkToExpr(rootBody, edit.path)
	if !ok {
		return bytePatch{}, false
	}
	actual, ok := evalStrictLiteral(target.expr)
	if !ok {
		return bytePatch{}, false
	}
	if evalVal, hasEval := lookupAttrAtPath(attrs, edit.path); hasEval && !literalValuesEqual(actual, evalVal) {
		return bytePatch{}, false
	}
	if target.attr != nil {
		return buildRemoveLinePatch(src, target.attr.SrcRange)
	}
	if target.parentTuple != nil {
		return buildRemoveTupleElemPatch(src, target.parentTuple, target.tupleIdx)
	}
	return bytePatch{}, false
}

func buildRemoveLinePatch(src []byte, rng hcl.Range) (bytePatch, bool) {
	start, end := rng.Start.Byte, rng.End.Byte
	if !validByteSpan(src, start, end) {
		return bytePatch{}, false
	}
	// Expand backwards to line start ONLY if preceded strictly by spaces/tabs.
	lineStart := start
	for lineStart > 0 && (src[lineStart-1] == ' ' || src[lineStart-1] == '\t') {
		lineStart--
	}
	if lineStart > 0 && src[lineStart-1] != '\n' {
		// Another token shares this line; refuse to avoid eating unrelated syntax.
		return bytePatch{}, false
	}
	// Expand forwards past trailing spaces and the single newline ONLY if no
	// trailing comment or other token sits on the same line.
	lineEnd := end
	for lineEnd < len(src) && (src[lineEnd] == ' ' || src[lineEnd] == '\t') {
		lineEnd++
	}
	if lineEnd < len(src) && src[lineEnd] == '\r' {
		lineEnd++
	}
	if lineEnd < len(src) && src[lineEnd] == '\n' {
		lineEnd++
	} else if lineEnd < len(src) {
		// Trailing comment or token on the same line: refuse.
		return bytePatch{}, false
	}
	return bytePatch{start: lineStart, end: lineEnd, text: ""}, true
}

func buildRemoveTupleElemPatch(src []byte, tuple *hclsyntax.TupleConsExpr, idx int) (bytePatch, bool) {
	if idx < 0 || idx >= len(tuple.Exprs) {
		return bytePatch{}, false
	}
	r := tuple.Exprs[idx].Range()
	start, end := r.Start.Byte, r.End.Byte
	if !validByteSpan(src, start, end) {
		return bytePatch{}, false
	}
	if nextEnd, ok := consumeTrailingComma(src, end); ok {
		return bytePatch{start: start, end: nextEnd, text: ""}, true
	}
	if idx > 0 {
		if prevStart, ok := consumeLeadingComma(src, start); ok {
			return bytePatch{start: prevStart, end: end, text: ""}, true
		}
	}
	return bytePatch{start: start, end: end, text: ""}, true
}

func consumeTrailingComma(src []byte, end int) (int, bool) {
	p := end
	for p < len(src) && (src[p] == ' ' || src[p] == '\t') {
		p++
	}
	if p >= len(src) || src[p] != ',' {
		return end, false
	}
	next := p + 1
	if next < len(src) && src[next] == ' ' {
		next++
	}
	return next, true
}

func consumeLeadingComma(src []byte, start int) (int, bool) {
	q := start
	for q > 0 && (src[q-1] == ' ' || src[q-1] == '\t' || src[q-1] == '\n' || src[q-1] == '\r') {
		q--
	}
	if q > 0 && src[q-1] == ',' {
		return q - 1, true
	}
	return start, false
}

func buildBodyInsertPatch(src []byte, body *hclsyntax.Body, snippet string) (bytePatch, bool) {
	closeBrace := body.SrcRange.End.Byte - 1
	if closeBrace < body.SrcRange.Start.Byte || closeBrace >= len(src) || src[closeBrace] != '}' {
		return bytePatch{}, false
	}
	eol := detectLineEnding(src)
	childIndent := detectBodyChildIndent(src, body)

	// Single-line block (e.g. `versioning {}` or `versioning { enabled = false }`):
	// insert before `}` with newlines so formatting stays valid HCL.
	if body.SrcRange.Start.Line == body.SrcRange.End.Line {
		prefix := eol + childIndent + snippet + eol
		return bytePatch{start: closeBrace, end: closeBrace, text: prefix}, true
	}

	// Multi-line block: insert on its own line immediately before the line holding `}`.
	insertPos := closeBrace
	for insertPos > 0 && (src[insertPos-1] == ' ' || src[insertPos-1] == '\t') {
		insertPos--
	}
	var text string
	if insertPos > 0 && src[insertPos-1] != '\n' {
		text = eol + childIndent + snippet + eol
	} else {
		text = childIndent + snippet + eol
	}
	return bytePatch{start: insertPos, end: insertPos, text: text}, true
}

func detectLineEnding(src []byte) string {
	if bytes.Contains(src, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

// detectBodyChildIndent is the indentation of the last argument or block of
// body, in source order, where an insertion at the end of body goes; the
// closing brace's indentation plus two spaces for an empty body. (Attributes is
// a map: the last child is picked by position, so the result does not depend
// on map order when children are indented differently.)
func detectBodyChildIndent(src []byte, body *hclsyntax.Body) string {
	last, indent := -1, ""
	consider := func(start int) {
		if ind := lineIndentAt(src, start); ind != "" && start > last {
			last, indent = start, ind
		}
	}
	for _, attr := range body.Attributes {
		consider(attr.SrcRange.Start.Byte)
	}
	for _, blk := range body.Blocks {
		consider(blk.TypeRange.Start.Byte)
	}
	if last >= 0 {
		return indent
	}
	closeBrace := body.SrcRange.End.Byte - 1
	if closeBrace > 0 && closeBrace < len(src) {
		lineStart := closeBrace
		for lineStart > 0 && src[lineStart-1] != '\n' {
			lineStart--
		}
		p := lineStart
		for p < closeBrace && (src[p] == ' ' || src[p] == '\t') {
			p++
		}
		return string(src[lineStart:p]) + "  "
	}
	return "  "
}

func lineIndentAt(src []byte, byteOff int) string {
	if byteOff <= 0 || byteOff >= len(src) {
		return ""
	}
	lineStart := byteOff
	for lineStart > 0 && src[lineStart-1] != '\n' {
		lineStart--
	}
	p := lineStart
	for p < byteOff && (src[p] == ' ' || src[p] == '\t') {
		p++
	}
	if p == byteOff {
		return string(src[lineStart:p])
	}
	return ""
}

func validByteSpan(src []byte, start, end int) bool {
	return start >= 0 && end >= start && end <= len(src)
}

func patchesDisjoint(patches []bytePatch) bool {
	if len(patches) <= 1 {
		return true
	}
	sorted := slices.Clone(patches)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start < sorted[j].start
		}
		return sorted[i].end < sorted[j].end
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].start < sorted[i-1].end {
			return false
		}
		if sorted[i].start == sorted[i-1].start && sorted[i].end == sorted[i-1].end {
			// Reject duplicate same-position inserts in v1.
			return false
		}
	}
	return true
}

func applyBytePatches(src []byte, patches []bytePatch) ([]byte, bool) {
	ordered := slices.Clone(patches)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].start > ordered[j].start
	})
	out := slices.Clone(src)
	for _, p := range ordered {
		if !validByteSpan(out, p.start, p.end) {
			return nil, false
		}
		var buf bytes.Buffer
		buf.Write(out[:p.start])
		buf.WriteString(p.text)
		buf.Write(out[p.end:])
		out = buf.Bytes()
	}
	return out, true
}

// verifyReparsedPatchedHCL reparses the patched HCL bytes and confirms that
// syntax is valid and every edit's postcondition holds on the target resource.
func verifyReparsedPatchedHCL(patched []byte, filePath, resType, resName string, edits []declEdit) bool {
	file, diags := hclsyntax.ParseConfig(patched, filePath, hcl.InitialPos)
	if diags.HasErrors() || file == nil {
		return false
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return false
	}
	resBlock := findUniqueWrittenResource(body, resType, resName, 0)
	if resBlock == nil {
		return false
	}
	for i := range edits {
		if !verifySingleReparsedEdit(resBlock.Body, &edits[i]) {
			return false
		}
	}
	return true
}

func verifySingleReparsedEdit(body *hclsyntax.Body, e *declEdit) bool {
	switch e.op {
	case opSet:
		target, found := walkToExpr(body, e.path)
		if !found {
			return false
		}
		got, ok := evalStrictLiteral(target.expr)
		return ok && literalValuesEqual(got, e.value)
	case opRemove:
		if len(e.path) == 1 || !e.path[len(e.path)-1].isIndex {
			_, stillFound := walkToExpr(body, e.path)
			return !stillFound
		}
		return true
	case opAddBlock:
		parentBody, ok := walkToParentBody(body, e.path[:len(e.path)-1])
		return ok && len(staticBlocksOfType(parentBody, e.path[len(e.path)-1].key)) == 1
	default:
		return false
	}
}

// byteSpanToSarifRegion converts a [startByte, endByte) UTF-8 byte span in src
// into 1-based SARIF (StartLine, StartColumn, EndLine, EndColumn) using UTF-16
// code units (SARIF 2.1.0 default columnKind) so non-BMP characters and CRLF
// files map accurately.
func byteSpanToSarifRegion(src []byte, startByte, endByte int) model.SarifRegion {
	sLine, sCol := byteOffsetToLineCol(src, startByte)
	eLine, eCol := byteOffsetToLineCol(src, endByte)
	return model.SarifRegion{
		StartLine:   sLine,
		StartColumn: sCol,
		EndLine:     eLine,
		EndColumn:   eCol,
	}
}

func byteOffsetToLineCol(src []byte, off int) (line, col int) {
	line, col = 1, 1
	if off > len(src) {
		off = len(src)
	}
	for i := 0; i < off; {
		r, sz := utf8.DecodeRune(src[i:off])
		if r == '\n' {
			line++
			col = 1
		} else {
			col += max(utf16.RuneLen(r), 1)
		}
		i += sz
	}
	return line, col
}
