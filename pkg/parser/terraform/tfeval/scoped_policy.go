/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

func unmarshalJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}

const scopedAttrPolicyData = "policy_data"

// IsPolicyAttrName reports whether attrName is a Terraform policy attribute
// whose JSON value is normalized into `computed.<attr>_doc`.
func IsPolicyAttrName(attrName string) bool {
	return attrName == scopedAttrPolicyData ||
		attrName == "policy_document" ||
		attrName == "document" ||
		strings.HasSuffix(attrName, "policy") ||
		strings.HasSuffix(attrName, "policies")
}

func attachPolicyComputed(
	attrName string,
	val any,
	hasVal bool,
	body *hclsyntax.Body,
	evalCtx *hcl.EvalContext,
	computed, computedUnknowns map[string]any,
) {
	if s, ok := val.(string); ok {
		if decoded, isPolicy := DecodePolicyJSONString(s); isPolicy {
			computed[attrName+"_doc"] = decoded
		}
		return
	}
	if hasVal {
		return
	}
	if body != nil {
		if attr := body.Attributes[attrName]; attr != nil {
			if doc, docUnk, ok := decodePartialJsonencode(attr.Expr, evalCtx); ok {
				computed[attrName+"_doc"] = doc
				if docUnk != nil {
					computedUnknowns[attrName+"_doc"] = docUnk
				}
				return
			}
			if doc, docUnk, ok := decodePartialPolicyTemplate(attr.Expr, evalCtx); ok {
				computed[attrName+"_doc"] = doc
				if docUnk != nil {
					computedUnknowns[attrName+"_doc"] = docUnk
				}
				return
			}
		}
	}
	if IsPolicyAttrName(attrName) {
		computedUnknowns[attrName+"_doc"] = true
	}
}

// DecodePolicyJSONString parses a JSON string containing an AWS IAM policy
// (`Statement`) or GCP IAM policy (`bindings`) and returns its normalized form.
// Classification happens after JSON parsing so escaped property names are
// handled cleanly.
func DecodePolicyJSONString(s string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, false
	}
	var m map[string]any
	if err := unmarshalJSON([]byte(trimmed), &m); err != nil {
		return nil, false
	}
	if !isPolicyDocument(m, nil) {
		return nil, false
	}
	norm, _ := NormalizePolicyDoc(m, nil)
	return norm, true
}

func isPolicyDocument(doc, unk map[string]any) bool {
	if _, ok := doc["Statement"]; ok {
		return true
	}
	if _, ok := doc["bindings"]; ok {
		return true
	}
	if _, ok := unk["Statement"]; ok {
		return true
	}
	if _, ok := unk["bindings"]; ok {
		return true
	}
	return false
}

// NormalizePolicyDoc normalizes an AWS IAM or GCP IAM policy document together
// with its corresponding unknown mask so both HCL (including partial
// jsonencode) and Plan JSON expose one consistent shape:
//   - AWS `Statement` is always a slice of statement objects.
//   - AWS `Action`, `NotAction`, `Resource`, `NotResource` are always slices.
//   - AWS `Principal` / `NotPrincipal` preserve bare `"*"` as `"*"` (distinct
//     from `{"AWS": ["*"]}`) and normalize every principal map entry to a slice.
//   - AWS `Effect` preserves exact casing (AWS IAM is case-sensitive).
//   - AWS `Condition` leaf scalars are normalized to 1-element slices; object
//     operands are preserved as-is.
//   - GCP `bindings` and each binding's `members` are always slices; GCP
//     `condition` objects are preserved untouched.
func NormalizePolicyDoc(doc, unk map[string]any) (normDoc, normUnk map[string]any) {
	if doc == nil && unk == nil {
		return nil, nil
	}
	if doc != nil {
		normDoc = cloneShallowMap(doc)
	}
	if unk != nil {
		normUnk = cloneShallowMap(unk)
	}
	if _, hasStmt := doc["Statement"]; hasStmt || (unk != nil && unk["Statement"] != nil) {
		normalizeAWSStatements(normDoc, normUnk)
	}
	if _, hasBindings := doc["bindings"]; hasBindings || (unk != nil && unk["bindings"] != nil) {
		normalizeGCPBindings(normDoc, normUnk)
	}
	return normDoc, nilIfEmptyMap(normUnk)
}

func normalizeAWSStatements(doc, unk map[string]any) {
	var rawStmts any
	if doc != nil {
		rawStmts = doc["Statement"]
	}
	var rawUnk any
	if unk != nil {
		rawUnk = unk["Statement"]
	}
	stmts, stmtUnks := wrapSingletonPair(rawStmts, rawUnk)
	if stmts != nil {
		out := make([]any, len(stmts))
		for i, elem := range stmts {
			var elemUnk any
			if i < len(stmtUnks) {
				elemUnk = stmtUnks[i]
			}
			ns, nu := normalizeAWSStatement(elem, elemUnk)
			out[i] = ns
			if i < len(stmtUnks) {
				stmtUnks[i] = nu
			} else if nu != nil {
				for len(stmtUnks) < i {
					stmtUnks = append(stmtUnks, nil)
				}
				stmtUnks = append(stmtUnks, nu)
			}
		}
		if doc != nil {
			doc["Statement"] = out
		}
	}
	if unk != nil && rawUnk != nil {
		if stmtUnks != nil {
			unk["Statement"] = stmtUnks
		}
	}
}

func normalizeAWSStatement(raw, rawUnk any) (normStmt, normUnk any) {
	stmt, ok := raw.(map[string]any)
	if !ok {
		return raw, rawUnk
	}
	out := cloneShallowMap(stmt)
	var unkMap map[string]any
	if u, ok := rawUnk.(map[string]any); ok {
		unkMap = cloneShallowMap(u)
	}
	normalizeStatementListFields(out, unkMap)
	normalizeStatementPrincipalFields(out, unkMap)
	if cond, exists := out["Condition"]; exists {
		var cu any
		if unkMap != nil {
			cu = unkMap["Condition"]
		}
		nc, ncu := normalizeAWSCondition(cond, cu)
		out["Condition"] = nc
		if unkMap != nil && cu != nil {
			unkMap["Condition"] = ncu
		}
	}
	if unkMap != nil {
		return out, unkMap
	}
	return out, rawUnk
}

func normalizeStatementListFields(out, unkMap map[string]any) {
	for _, key := range [...]string{"Action", "NotAction", "Resource", "NotResource"} {
		v, exists := out[key]
		if !exists {
			continue
		}
		var u any
		if unkMap != nil {
			u = unkMap[key]
		}
		nv, nu := wrapSingletonPair(v, u)
		if nv != nil {
			out[key] = nv
		}
		if unkMap != nil && u != nil && nu != nil {
			unkMap[key] = nu
		}
	}
}

func normalizeStatementPrincipalFields(out, unkMap map[string]any) {
	for _, key := range [...]string{"Principal", "NotPrincipal"} {
		v, exists := out[key]
		if !exists {
			continue
		}
		var u any
		if unkMap != nil {
			u = unkMap[key]
		}
		nv, nu := normalizePrincipal(v, u)
		out[key] = nv
		if unkMap != nil && u != nil {
			unkMap[key] = nu
		}
	}
}

func normalizePrincipal(raw, rawUnk any) (normVal, normUnk any) {
	// Preserve bare wildcard `"*"` distinct from `{"AWS": ["*"]}`.
	m, ok := raw.(map[string]any)
	if !ok {
		return raw, rawUnk
	}
	out := make(map[string]any, len(m))
	var unkOut map[string]any
	if u, ok := rawUnk.(map[string]any); ok {
		unkOut = cloneShallowMap(u)
	}
	for k, v := range m {
		var vu any
		if unkOut != nil {
			vu = unkOut[k]
		}
		nv, nu := wrapSingletonPair(v, vu)
		if nv != nil {
			out[k] = nv
		} else {
			out[k] = v
		}
		if unkOut != nil && vu != nil && nu != nil {
			unkOut[k] = nu
		}
	}
	if unkOut != nil {
		return out, unkOut
	}
	return out, rawUnk
}

func normalizeAWSCondition(raw, rawUnk any) (normCond, normUnk any) {
	opMap, ok := raw.(map[string]any)
	if !ok {
		return raw, rawUnk
	}
	out := make(map[string]any, len(opMap))
	var unkOut map[string]any
	if u, ok := rawUnk.(map[string]any); ok {
		unkOut = cloneShallowMap(u)
	}
	for op, rawKeys := range opMap {
		keyMap, ok := rawKeys.(map[string]any)
		if !ok {
			out[op] = rawKeys
			continue
		}
		var opUnk map[string]any
		if unkOut != nil {
			opUnk, _ = unkOut[op].(map[string]any)
		}
		normKeys, unkKeys := normalizeAWSConditionOp(keyMap, opUnk)
		out[op] = normKeys
		if unkOut != nil && unkKeys != nil {
			unkOut[op] = unkKeys
		}
	}
	if unkOut != nil {
		return out, unkOut
	}
	return out, rawUnk
}

func normalizeAWSConditionOp(keyMap, opUnk map[string]any) (normKeys, unkKeys map[string]any) {
	normKeys = make(map[string]any, len(keyMap))
	if opUnk != nil {
		unkKeys = cloneShallowMap(opUnk)
	}
	for k, leaf := range keyMap {
		switch leaf.(type) {
		case []any, map[string]any, nil:
			normKeys[k] = leaf
		default:
			normKeys[k] = []any{leaf}
			if unkKeys != nil && unkKeys[k] != nil {
				if _, isSlice := unkKeys[k].([]any); !isSlice {
					unkKeys[k] = []any{unkKeys[k]}
				}
			}
		}
	}
	return normKeys, unkKeys
}

func normalizeGCPBindings(doc, unk map[string]any) {
	var rawBindings, rawUnk any
	if doc != nil {
		rawBindings = doc["bindings"]
	}
	if unk != nil {
		rawUnk = unk["bindings"]
	}
	bindings, bindingUnks := wrapSingletonPair(rawBindings, rawUnk)
	if bindings != nil {
		out := make([]any, len(bindings))
		for i, elem := range bindings {
			var bu any
			if i < len(bindingUnks) {
				bu = bindingUnks[i]
			}
			nb, nbu := normalizeSingleGCPBinding(elem, bu)
			out[i] = nb
			if nbu != nil && i < len(bindingUnks) {
				bindingUnks[i] = nbu
			}
		}
		if doc != nil {
			doc["bindings"] = out
		}
	}
	if unk != nil && rawUnk != nil && bindingUnks != nil {
		unk["bindings"] = bindingUnks
	}
}

func normalizeSingleGCPBinding(elem, rawUnk any) (normBinding, normUnk any) {
	bm, ok := elem.(map[string]any)
	if !ok {
		return elem, rawUnk
	}
	copyBM := cloneShallowMap(bm)
	var buMap map[string]any
	if um, ok := rawUnk.(map[string]any); ok {
		buMap = cloneShallowMap(um)
	}
	if members, exists := copyBM["members"]; exists {
		var mu any
		if buMap != nil {
			mu = buMap["members"]
		}
		nm, nmu := wrapSingletonPair(members, mu)
		if nm != nil {
			copyBM["members"] = nm
		}
		if buMap != nil && mu != nil && nmu != nil {
			buMap["members"] = nmu
		}
	}
	if buMap != nil {
		return copyBM, buMap
	}
	return copyBM, rawUnk
}

// wrapSingletonPair normalizes a value that may be a single element or a slice
// into a slice, applying the exact same wrapping to its unknown counterpart.
func wrapSingletonPair(val, unk any) (valSlice, unkSlice []any) {
	if val != nil {
		if s, ok := val.([]any); ok {
			valSlice = s
		} else {
			valSlice = []any{val}
		}
	}
	if unk != nil {
		if s, ok := unk.([]any); ok {
			unkSlice = s
		} else if _, isBool := unk.(bool); !isBool {
			unkSlice = []any{unk}
		}
	}
	return valSlice, unkSlice
}

func cloneShallowMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func unwrapPolicyExpr(expr hclsyntax.Expression) hclsyntax.Expression {
	for expr != nil {
		switch e := expr.(type) {
		case *hclsyntax.ParenthesesExpr:
			expr = e.Expression
		case *hclsyntax.TemplateWrapExpr:
			expr = e.Wrapped
		case *hclsyntax.TemplateExpr:
			if len(e.Parts) == 1 {
				expr = e.Parts[0]
				continue
			}
			return expr
		default:
			return expr
		}
	}
	return nil
}

// decodePartialJsonencode extracts known fields from a `jsonencode(...)` call
// whose argument contains unknown leaves (e.g. `Principal.AWS = var.arn`) and
// runs it through NormalizePolicyDoc so partial HCL policies match full JSON.
func decodePartialJsonencode(expr hclsyntax.Expression, evalCtx *hcl.EvalContext) (doc map[string]any, unkOut any, ok bool) {
	call, isCall := unwrapPolicyExpr(expr).(*hclsyntax.FunctionCallExpr)
	if !isCall || call.Name != "jsonencode" || len(call.Args) != 1 {
		return nil, nil, false
	}
	val, unk, hasVal := evalExprPartialScoped(call.Args[0], evalCtx)
	var m map[string]any
	if hasVal {
		m, _ = val.(map[string]any)
	}
	return finalizePartialPolicyDoc(m, unk)
}

func finalizePartialPolicyDoc(m map[string]any, unk any) (doc map[string]any, unkOut any, ok bool) {
	if rootUnk, isBool := unk.(bool); isBool && rootUnk {
		if !isPolicyDocument(m, nil) {
			return nil, nil, false
		}
		normDoc, _ := NormalizePolicyDoc(m, nil)
		return normDoc, true, true
	}
	u, _ := unk.(map[string]any)
	if !isPolicyDocument(m, u) {
		return nil, nil, false
	}
	if m == nil {
		m = make(map[string]any)
	}
	normDoc, normUnk := NormalizePolicyDoc(m, u)
	if len(normUnk) == 0 {
		return normDoc, nil, true
	}
	return normDoc, normUnk, true
}

// decodePartialPolicyTemplate parses a JSON policy heredoc or template string
// whose `${...}` interpolations are partially unknown (e.g.
// `"Resource": "${aws_elasticsearch_domain.example.arn}/*"`). Unknown parts
// are substituted with a collision-free internal sentinel only during JSON
// decoding, then stripped from the resulting document and recorded in
// computed_unknowns so no sentinel ever leaks into OPA input.
func decodePartialPolicyTemplate(expr hclsyntax.Expression, evalCtx *hcl.EvalContext) (doc map[string]any, unkOut any, ok bool) {
	tmpl, isTmpl := unwrapPolicyExpr(expr).(*hclsyntax.TemplateExpr)
	if !isTmpl || len(tmpl.Parts) == 0 {
		return nil, nil, false
	}
	rendered, sentinel, hasUnknownPart := renderTemplateWithSentinel(tmpl.Parts, evalCtx)
	if !hasUnknownPart {
		return nil, nil, false
	}
	trimmed := strings.TrimSpace(rendered)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, nil, false
	}
	var raw map[string]any
	if err := unmarshalJSON([]byte(trimmed), &raw); err != nil {
		return nil, nil, false
	}
	cleanVal, cleanUnk, _ := stripTemplateSentinel(raw, sentinel)
	cleanDoc, _ := cleanVal.(map[string]any)
	return finalizePartialPolicyDoc(cleanDoc, cleanUnk)
}

func renderTemplateWithSentinel(parts []hclsyntax.Expression, evalCtx *hcl.EvalContext) (rendered, sentinel string, hasUnknownPart bool) {
	type partResult struct {
		val   string
		known bool
	}
	evaluated := make([]partResult, len(parts))
	var knownAll strings.Builder
	for i, part := range parts {
		if s, known := evalTemplatePartString(part, evalCtx); known {
			evaluated[i] = partResult{val: s, known: true}
			knownAll.WriteString(s)
		} else {
			hasUnknownPart = true
		}
	}
	if !hasUnknownPart {
		return "", "", false
	}
	sentinel = chooseNonCollidingSentinel(knownAll.String())
	var b strings.Builder
	for _, pr := range evaluated {
		if pr.known {
			b.WriteString(pr.val)
		} else {
			b.WriteString(sentinel)
		}
	}
	return b.String(), sentinel, true
}

func chooseNonCollidingSentinel(haystack string) string {
	const base = "__DD_SCOPED_UNK_"
	for i := 0; ; i++ {
		cand := base + strings.Repeat("X", i) + "__"
		if !strings.Contains(haystack, cand) {
			return cand
		}
	}
}

func evalTemplatePartString(part hclsyntax.Expression, evalCtx *hcl.EvalContext) (string, bool) {
	if lit, ok := part.(*hclsyntax.LiteralValueExpr); ok {
		return ctyTemplateScalarToString(lit.Val)
	}
	if evalCtx == nil {
		return "", false
	}
	val, diags := part.Value(evalCtx)
	if diags.HasErrors() || val == cty.NilVal {
		return "", false
	}
	return ctyTemplateScalarToString(val)
}

func ctyTemplateScalarToString(v cty.Value) (string, bool) {
	v, _ = v.UnmarkDeep()
	if !v.IsKnown() || v.IsNull() {
		return "", false
	}
	switch v.Type() {
	case cty.String:
		return v.AsString(), true
	case cty.Bool:
		if v.True() {
			return factBoolTrueStr, true
		}
		return factBoolFalseStr, true
	case cty.Number:
		numVal, _, hasNum := ctyNumberToScoped(v)
		if !hasNum {
			return "", false
		}
		switch n := numVal.(type) {
		case int64:
			return strconv.FormatInt(n, 10), true
		case json.Number:
			return n.String(), true
		default:
			return "", false
		}
	default:
		return "", false
	}
}

func stripTemplateSentinel(v any, sentinel string) (clean, unk any, hasVal bool) {
	return stripTemplateSentinelKeep(v, sentinel, false)
}

// stripTemplateSentinelKeep is stripTemplateSentinel. Under a principal key
// (keep) a string with an unknown part keeps its known literal text, so
// "arn:aws:iam::<unknown>:role/x" still shows ":role/"; the leaf is marked
// unknown either way. Elsewhere such a string is dropped.
func stripTemplateSentinelKeep(v any, sentinel string, keep bool) (clean, unk any, hasVal bool) {
	switch tv := v.(type) {
	case string:
		if strings.Contains(tv, sentinel) {
			known := strings.ReplaceAll(tv, sentinel, "")
			if !keep || known == "" {
				return nil, true, false
			}
			return known, true, true
		}
		return tv, nil, true
	case map[string]any:
		return stripTemplateSentinelMap(tv, sentinel, keep)
	case []any:
		return stripTemplateSentinelList(tv, sentinel, keep)
	default:
		return v, nil, true
	}
}

// stripTemplateSentinelMap is stripTemplateSentinelKeep for an object: a key
// holding the sentinel makes the object unknown, as its keys are.
func stripTemplateSentinelMap(tv map[string]any, sentinel string, keep bool) (clean, unk any, hasVal bool) {
	out := make(map[string]any, len(tv))
	unkOut := make(map[string]any)
	unknownKey := false
	for k, mv := range tv {
		if strings.Contains(k, sentinel) {
			unknownKey = true
			continue
		}
		cv, cu, ch := stripTemplateSentinelKeep(mv, sentinel, keep || isPrincipalKey(k))
		if ch {
			out[k] = cv
		}
		if cu != nil {
			unkOut[k] = cu
		}
	}
	if unknownKey {
		return out, true, len(out) > 0
	}
	if len(unkOut) == 0 {
		return out, nil, true
	}
	return out, unkOut, len(out) > 0
}

// stripTemplateSentinelList is stripTemplateSentinelKeep for a list, element by element.
func stripTemplateSentinelList(tv []any, sentinel string, keep bool) (clean, unk any, hasVal bool) {
	out := make([]any, 0, len(tv))
	unkOut := make([]any, len(tv))
	hasUnk := false
	for i, elem := range tv {
		cv, cu, ch := stripTemplateSentinelKeep(elem, sentinel, keep)
		if ch {
			out = append(out, cv)
		} else {
			out = append(out, nil)
		}
		if cu != nil {
			hasUnk = true
			unkOut[i] = cu
		}
	}
	if !hasUnk {
		return out, nil, true
	}
	return out, unkOut, true
}

func evalExprPartialScoped(expr hclsyntax.Expression, evalCtx *hcl.EvalContext) (val, unk any, hasVal bool) {
	return evalExprPartialKeep(expr, evalCtx, false)
}

func isConsExpr(expr hclsyntax.Expression) bool {
	switch expr.(type) {
	case *hclsyntax.ObjectConsExpr, *hclsyntax.TupleConsExpr:
		return true
	}
	return false
}

// isPrincipalKey reports whether a policy key names principals, whose partially
// unknown strings keep their known text (see stripTemplateSentinelKeep).
func isPrincipalKey(k string) bool {
	return k == "Principal" || k == "NotPrincipal"
}

// evalExprPartialKeep is evalExprPartialScoped; keep applies the principal rule
// of stripTemplateSentinelKeep to template expressions.
func evalExprPartialKeep(expr hclsyntax.Expression, evalCtx *hcl.EvalContext, keep bool) (val, unk any, hasVal bool) {
	if evalCtx != nil {
		if ctyVal, diags := expr.Value(evalCtx); !diags.HasErrors() && ctyVal != cty.NilVal {
			unmarked, _ := ctyVal.UnmarkDeep()
			// A container with unknown elements is itself known, so object and
			// tuple literals are walked element by element: their known text
			// (for principals) is not in the cty value.
			if unmarked.IsKnown() && (unmarked.IsWhollyKnown() || !isConsExpr(expr)) {
				return ctyToScoped(unmarked, false, nil, "", nil)
			}
		}
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		return evalPartialObjectCons(e, evalCtx, keep)
	case *hclsyntax.TupleConsExpr:
		return evalPartialTupleCons(e, evalCtx, keep)
	case *hclsyntax.ParenthesesExpr:
		return evalExprPartialKeep(e.Expression, evalCtx, keep)
	case *hclsyntax.ConditionalExpr:
		return evalPartialConditional(e, evalCtx, keep)
	case *hclsyntax.TemplateExpr:
		if keep {
			return evalPartialTemplate(e, evalCtx)
		}
		return nil, true, false
	default:
		return nil, true, false
	}
}

// evalPartialTemplate keeps the known literal text of a template with an
// unknown interpolation, for principals only: `"arn:aws:iam::${var.account}:role/x"`
// evaluates to "arn:aws:iam:::role/x" with the leaf marked unknown, so rules
// can still see ":role/". A template with no known text is absent.
func evalPartialTemplate(e *hclsyntax.TemplateExpr, evalCtx *hcl.EvalContext) (val, unk any, hasVal bool) {
	var known strings.Builder
	for _, part := range e.Parts {
		if s, ok := evalTemplatePartString(part, evalCtx); ok {
			known.WriteString(s)
		}
	}
	if known.Len() == 0 {
		return nil, true, false
	}
	return known.String(), true, true
}

func evalPartialObjectCons(e *hclsyntax.ObjectConsExpr, evalCtx *hcl.EvalContext, keep bool) (val, unk any, hasVal bool) {
	out := make(map[string]any, len(e.Items))
	unkMap := make(map[string]any)
	hasDynamicKey := false
	for _, item := range e.Items {
		kVal, _, kHas := evalExprPartialScoped(item.KeyExpr, evalCtx)
		kStr, isStr := kVal.(string)
		if !kHas || !isStr {
			hasDynamicKey = true
			continue
		}
		vVal, vUnk, vHas := evalExprPartialKeep(item.ValueExpr, evalCtx, keep || isPrincipalKey(kStr))
		if vHas {
			out[kStr] = vVal
		}
		if vUnk != nil {
			unkMap[kStr] = vUnk
		}
	}
	if hasDynamicKey {
		// An unresolved key can add or shadow any key on this object; collapse
		// its unknown mask to boolean true rather than leaking a synthetic key.
		return out, true, true
	}
	if len(unkMap) == 0 {
		return out, nil, true
	}
	return out, unkMap, true
}

func evalPartialTupleCons(e *hclsyntax.TupleConsExpr, evalCtx *hcl.EvalContext, keep bool) (val, unk any, hasVal bool) {
	out := make([]any, 0, len(e.Exprs))
	var unkSlice []any
	hasUnk := false
	for _, elem := range e.Exprs {
		vVal, vUnk, vHas := evalExprPartialKeep(elem, evalCtx, keep)
		if vHas {
			out = append(out, vVal)
		} else {
			out = append(out, nil)
		}
		if vUnk != nil {
			hasUnk = true
			unkSlice = append(unkSlice, vUnk)
		} else {
			unkSlice = append(unkSlice, nil)
		}
	}
	if !hasUnk {
		return out, nil, true
	}
	return out, unkSlice, true
}

func evalPartialConditional(e *hclsyntax.ConditionalExpr, evalCtx *hcl.EvalContext, keep bool) (val, unk any, hasVal bool) {
	if evalCtx == nil {
		return nil, true, false
	}
	condVal, diags := e.Condition.Value(evalCtx)
	if diags.HasErrors() || condVal == cty.NilVal {
		return nil, true, false
	}
	condVal, _ = condVal.UnmarkDeep()
	if !condVal.IsKnown() || condVal.IsNull() || condVal.Type() != cty.Bool {
		return nil, true, false
	}
	if condVal.True() {
		return evalExprPartialKeep(e.TrueResult, evalCtx, keep)
	}
	return evalExprPartialKeep(e.FalseResult, evalCtx, keep)
}
