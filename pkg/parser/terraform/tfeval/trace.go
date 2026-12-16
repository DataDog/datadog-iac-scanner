/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
)

// Tracer gives the values that references read in an evaluation, in place of
// the values the evaluator gives them: it can mark them, so that what derives
// from a reference carries its marks, or replace them.
type Tracer interface {
	// Attributes returns the attributes of r, an instance of a resource or a
	// data block, as a reference to r reads them. attrs holds what r
	// configures and, unknown, the other attributes the module reads of it.
	Attributes(r *ResolvedResource, attrs map[string]cty.Value) map[string]cty.Value
	// Instances returns what a reference to the instances of a block reads
	// when their keys are unknown, r being the one instance that stands for
	// them.
	Instances(r *ResolvedResource) cty.Value
	// Variable returns the value of a module variable as references read it.
	Variable(v cty.Value) cty.Value
	// Functions returns the functions expressions call, in place of funcs.
	Functions(funcs map[string]function.Function) map[string]function.Function
	// Operation returns the operation an operator applies, in place of op.
	Operation(op *hclsyntax.Operation) *hclsyntax.Operation
	// Unchosen returns v, the value of the branch a conditional does not
	// take, as the conditional reads it: hcl gives the result the marks of
	// both branches, of which the tracer may drop its own.
	Unchosen(v cty.Value) cty.Value
}

// SetTracer makes evaluations read references through t. Forks inherit it.
// The values t gives depend on the addresses of instances, so an evaluator
// with a tracer evaluates each module call afresh rather than reusing the
// evaluation of a call with the same inputs.
func (e *Evaluator) SetTracer(t Tracer) { e.tracer = t }

// trace gives the operators of the bodies of dp the operations of t, and the
// branches of their conditionals to t when the condition does not choose
// them, in place of those of the tracer that traced them before, if any: a
// fork given another tracer reads the bodies its evaluator parsed
// (cachedDir). With no tracer, the operators are those hclsyntax parses.
func (dp *dirParse) trace(t Tracer) {
	if t == nil && dp.tracer == nil {
		return
	}
	operation := func(op *hclsyntax.Operation) *hclsyntax.Operation {
		if parsed, ok := dp.parsedOps[op]; ok {
			op = parsed
		}
		if t == nil {
			return op
		}
		w := t.Operation(op)
		if w != op {
			if dp.parsedOps == nil {
				dp.parsedOps = map[*hclsyntax.Operation]*hclsyntax.Operation{}
			}
			dp.parsedOps[w] = op
		}
		return w
	}
	visit := func(n hclsyntax.Node) {
		switch n := n.(type) {
		case *hclsyntax.BinaryOpExpr:
			n.Op = operation(n.Op)
		case *hclsyntax.UnaryOpExpr:
			n.Op = operation(n.Op)
		case *hclsyntax.ConditionalExpr:
			if b, ok := n.TrueResult.(*branch); ok {
				b.tracer, n.FalseResult.(*branch).tracer = t, t
			} else if t != nil {
				n.TrueResult = newBranch(n.TrueResult, n.Condition, true, t)
				n.FalseResult = newBranch(n.FalseResult, n.Condition, false, t)
			}
		}
	}
	for _, n := range dp.tracedNodes() {
		visit(n)
	}
	dp.tracer = t
}

// tracedNodes returns the operators and conditionals of the bodies of dp, in
// the order a walk of the bodies finds them, which the first call walks them
// for: a later tracer, a fork's, visits the nodes the first one found. A trace
// wraps the results of a conditional, whose nodes the walk finds all the same.
func (dp *dirParse) tracedNodes() []hclsyntax.Node {
	if dp.traced != nil {
		return dp.traced
	}
	dp.traced = []hclsyntax.Node{}
	for _, body := range dp.bodies {
		_ = hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
			switch n.(type) {
			case *hclsyntax.BinaryOpExpr, *hclsyntax.UnaryOpExpr, *hclsyntax.ConditionalExpr:
				dp.traced = append(dp.traced, n)
			}
			return nil
		})
	}
	return dp.traced
}

// branch is a result of a conditional, the true one when when is true. Its
// value is the tracer's Unchosen when the condition is known and chooses the
// other result, so that the result of the conditional carries the marks of
// the branch it takes, and of the condition, only. It is the parentheses
// around the result, so that walks of the syntax, such as hclsyntax.Variables,
// still reach the result.
type branch struct {
	*hclsyntax.ParenthesesExpr
	cond   hclsyntax.Expression
	when   bool
	tracer Tracer
}

func newBranch(result, cond hclsyntax.Expression, when bool, t Tracer) *branch {
	return &branch{
		ParenthesesExpr: &hclsyntax.ParenthesesExpr{Expression: result, SrcRange: result.Range()},
		cond:            cond, when: when, tracer: t,
	}
}

func (b *branch) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	v, diags := b.Expression.Value(ctx)
	if b.tracer == nil {
		return v, diags
	}
	c, _ := b.cond.Value(ctx)
	if c, _ = c.UnmarkDeep(); !c.IsKnown() || c.IsNull() {
		return v, diags
	}
	if c, err := convert.Convert(c, cty.Bool); err != nil || c.True() == b.when {
		return v, diags
	}
	return b.tracer.Unchosen(v), diags
}

// Calls returns the module calls on the path to r, which CallChain holds once
// the evaluation returns r.
func (r *ResolvedResource) Calls() []CallSite {
	if r.CallChain != nil || r.chain == nil {
		return r.CallChain
	}
	return chainMaterializer{}.materialize(r.chain)
}
