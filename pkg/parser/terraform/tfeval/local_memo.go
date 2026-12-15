/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"slices"
	"strconv"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// The roots a shareable local may read.
const (
	rootVar       = "var"
	rootLocal     = "local"
	rootPath      = "path"
	rootTerraform = "terraform"
	rootEach      = "each"
)

// localMemoKey identifies a value by its expression and the values it
// reads. The expression pins the module directory its functions resolve files
// against, and the values read include path.*, which pins the root.
type localMemoKey struct {
	expr   hclsyntax.Expression
	inputs inputsDigest
}

// localReads is what an expression reads. It is shareable when it reads
// nothing but var.*, local.*, path.* and terraform.*, so that its value is a
// function of those alone.
type localReads struct {
	shareable bool
	refs      []hcl.Traversal
}

// localValue evaluates a local, sharing its value across module instances.
func (e *Evaluator) localValue(expr hclsyntax.Expression, ctx *hcl.EvalContext) cty.Value {
	return e.memoizedValue(expr, ctx, evalLocal)
}

// memoizedValue shares locals and iteration-invariant resource attributes
// across evaluations of the same expression reading the same values.
//
// A module loop hands every instance the same configuration, and a local
// derived from it alone is the same in each instance. Evaluating it once per
// instance repeats the work, and every instance's scope keeps its own copy
// until the root is merged: memory grows with the instances times the size of
// what the configuration is reshaped into.
func (e *Evaluator) memoizedValue(
	expr hclsyntax.Expression, ctx *hcl.EvalContext,
	evaluate func(hclsyntax.Expression, *hcl.EvalContext) cty.Value,
) cty.Value {
	// Lookups already reuse their input value. Building a memo key would
	// walk collections that evaluating the reference itself does not copy.
	if reusesInputValue(expr) || literal(expr) {
		return evaluate(expr, ctx)
	}
	reads := e.localReadsOf(expr)
	if !reads.shareable {
		return evaluate(expr, ctx)
	}
	inputs, ok := localInputs(reads.refs, ctx)
	if !ok {
		return evaluate(expr, ctx)
	}
	// The memo key is computed without cancellation checks: memoizedValue
	// receives only the HCL eval context, which carries no scan context, so
	// there is none to poll here; the evaluation paths that can carry the scan
	// context handle their own cancellation.
	digest, keyable := e.keyMemo.inputsKey(context.Background(), inputs)
	if !keyable {
		return evaluate(expr, ctx)
	}
	key := localMemoKey{expr: expr, inputs: digest}
	if v, hit := e.localMemo[key]; hit {
		return v
	}
	v := evaluate(expr, ctx)
	if e.localMemo == nil {
		e.localMemo = make(map[localMemoKey]cty.Value)
	}
	e.localMemo[key] = v
	return v
}

// reusesInputValue recognizes lookups into existing values, including dynamic
// indices, chained attributes, and parentheses around such lookups. Expressions
// that construct a collection still benefit from sharing their evaluated value.
func reusesInputValue(expr hclsyntax.Expression) bool {
	switch expr := expr.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return true
	case *hclsyntax.IndexExpr:
		return reusesInputValue(expr.Collection)
	case *hclsyntax.RelativeTraversalExpr:
		return reusesInputValue(expr.Source)
	case *hclsyntax.ParenthesesExpr:
		return reusesInputValue(expr.Expression)
	default:
		return false
	}
}

// literal reports whether expr is a literal, a template of literal parts, or
// a tuple or object of literals: it reads nothing, not even the module's
// directory as a function may, so its value is the same in every context, and
// building its memo key, which holds the module's path, costs more than
// evaluating it.
func literal(expr hclsyntax.Expression) bool {
	switch expr := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return true
	case *hclsyntax.TemplateExpr:
		return !slices.ContainsFunc(expr.Parts, func(p hclsyntax.Expression) bool { return !literal(p) })
	case *hclsyntax.TemplateWrapExpr:
		return literal(expr.Wrapped)
	case *hclsyntax.ParenthesesExpr:
		return literal(expr.Expression)
	case *hclsyntax.TupleConsExpr:
		return !slices.ContainsFunc(expr.Exprs, func(e hclsyntax.Expression) bool { return !literal(e) })
	case *hclsyntax.ObjectConsExpr:
		return !slices.ContainsFunc(expr.Items, func(item hclsyntax.ObjectConsItem) bool {
			return !literal(item.KeyExpr) || !literal(item.ValueExpr)
		})
	case *hclsyntax.ObjectConsKeyExpr:
		// A bare name is the string of the name, unless the key is forced to be
		// an expression.
		return !expr.ForceNonLiteral && hcl.ExprAsKeyword(expr.Wrapped) != "" || literal(expr.Wrapped)
	}
	return false
}

func evalLocal(expr hclsyntax.Expression, ctx *hcl.EvalContext) cty.Value {
	v, diags := expr.Value(ctx)
	if diags.HasErrors() {
		v = partial.WithUnknownRefs(expr, ctx)
	}
	return v
}

func (e *Evaluator) localReadsOf(expr hclsyntax.Expression) localReads {
	if reads, ok := e.localReads[expr]; ok {
		return reads
	}
	reads := localReads{shareable: true}
	for _, t := range e.static.variables(expr) {
		switch t.RootName() {
		case rootVar, rootLocal:
			reads.refs = append(reads.refs, t)
		case rootPath, rootTerraform:
		default:
			reads = localReads{}
		}
		if !reads.shareable {
			break
		}
	}
	if e.localReads == nil {
		e.localReads = make(map[hclsyntax.Expression]localReads)
	}
	e.localReads[expr] = reads
	return reads
}

// localInputs returns the values refs read, each taken at the deepest static
// step of its traversal, so a local reading one attribute of a configuration
// is keyed by that attribute rather than the whole configuration.
func localInputs(refs []hcl.Traversal, ctx *hcl.EvalContext) (map[string]cty.Value, bool) {
	path, ok := contextVariable(ctx, rootPath)
	if !ok || path.IsMarked() || !path.IsWhollyKnown() || !path.Type().IsObjectType() {
		return nil, false
	}
	// Key path.* attributes as strings so the digest memo does not need to
	// retain the context's path object as well.
	inputs := make(map[string]cty.Value, len(refs)+len(path.Type().AttributeTypes()))
	for name := range path.Type().AttributeTypes() {
		inputs[rootPath+"\x00"+name] = path.GetAttr(name)
	}
	for _, t := range refs {
		root := t.RootName()
		v, ok := contextVariable(ctx, root)
		if !ok {
			inputs[root+"\x00!"] = cty.True
			continue
		}
		name := root
		for _, step := range t[1:] {
			next, label, ok := traverseStatic(v, step)
			if !ok {
				break
			}
			v, name = next, name+"\x00"+label
		}
		// The key encoder preserves unknown refinements and decides whether
		// values carrying unsupported metadata are eligible for reuse.
		inputs[name] = v
	}
	return inputs, true
}

// traverseStatic applies an attribute or literal index step to v, when v is a
// known value the step resolves in.
func traverseStatic(v cty.Value, step hcl.Traverser) (cty.Value, string, bool) {
	key, ok := stepKey(step)
	if !ok || v.IsMarked() || !v.IsKnown() || v.IsNull() {
		return cty.NilVal, "", false
	}
	t := v.Type()
	switch {
	case key.Type() == cty.String && t.IsObjectType():
		name := key.AsString()
		if !t.HasAttribute(name) {
			return cty.NilVal, "", false
		}
		return v.GetAttr(name), strconv.Quote(name), true
	case key.Type() == cty.String && t.IsMapType(),
		key.Type() == cty.Number && (t.IsListType() || t.IsTupleType()):
		if !v.HasIndex(key).True() {
			return cty.NilVal, "", false
		}
		return v.Index(key), stepLabel(key), true
	}
	return cty.NilVal, "", false
}

// stepKey is the key an attribute or literal index step reads.
func stepKey(step hcl.Traverser) (cty.Value, bool) {
	var key cty.Value
	switch s := step.(type) {
	case hcl.TraverseAttr:
		key = cty.StringVal(s.Name)
	case hcl.TraverseIndex:
		key = s.Key
	default:
		return cty.NilVal, false
	}
	return key, !key.IsMarked() && key.IsKnown() && !key.IsNull()
}

func stepLabel(key cty.Value) string {
	if key.Type() == cty.String {
		return strconv.Quote(key.AsString())
	}
	return "[" + key.AsBigFloat().Text('f', -1) + "]"
}

// contextVariable looks name up through ctx and its parents.
func contextVariable(ctx *hcl.EvalContext, name string) (cty.Value, bool) {
	for c := ctx; c != nil; c = c.Parent() {
		if v, ok := c.Variables[name]; ok {
			return v, true
		}
	}
	return cty.NilVal, false
}

// staticReads holds the variables of each expression of the bodies an
// evaluator and its forks parsed, which the expression alone decides: an
// evaluation reads them for each instance of a block, for each memo that asks
// them, and a fork's evaluation reads the same bodies again. A nil
// staticReads reads them from the expression each time.
type staticReads struct {
	mu   sync.Mutex
	vars map[hclsyntax.Expression][]hcl.Traversal
}

func newStaticReads() *staticReads {
	return &staticReads{vars: map[hclsyntax.Expression][]hcl.Traversal{}}
}

// variables is expr.Variables(), which the caller does not change.
func (s *staticReads) variables(expr hclsyntax.Expression) []hcl.Traversal {
	if s == nil {
		return expr.Variables()
	}
	s.mu.Lock()
	vars, ok := s.vars[expr]
	s.mu.Unlock()
	if !ok {
		vars = expr.Variables()
		s.mu.Lock()
		s.vars[expr] = vars
		s.mu.Unlock()
	}
	return vars
}
