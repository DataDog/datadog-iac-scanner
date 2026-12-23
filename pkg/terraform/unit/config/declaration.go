/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"context"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// declarations adds to u the declarations of the root module dir and of each
// module a call of it calls, once per module call whatever its instances, a
// call with none included, as a plan has them (unit.NewVariable,
// unit.NewOutput and unit.NewCall). The root outputs have the values tfeval
// gives them, outputs. A declaration written twice is its first one, and its
// type is a gap; tfeval has merged the override files. A call that does not
// resolve, or that calls a module it is in, declares nothing, as it evaluates
// nothing.
func declarations(ctx context.Context, e *tfeval.Evaluator, dir string, outputs map[string]cty.Value, u *unit.Unit) {
	d := declarer{ctx: ctx, e: e, u: u, seen: map[string]bool{}, in: map[string]bool{}}
	d.declare(dir, nil, outputs)
}

// declarer adds the declarations of a unit to u. seen holds the addresses it
// added, and in the directories of the module it declares and of the modules
// that module is in.
type declarer struct {
	ctx  context.Context
	e    *tfeval.Evaluator
	u    *unit.Unit
	seen map[string]bool
	in   map[string]bool
}

// add adds inst, written by block, to u.
func (d *declarer) add(inst *unit.Instance, block *hclsyntax.Block) {
	// The range of its block, which in a JSON file starts at the brace of its
	// own object, as a resource's does, and the range of each argument, exact
	// as a top-level attribute of a resource is.
	file := block.TypeRange.Filename
	inst.Origin = unit.Origin{
		Range:  hcl.Range{Filename: file, Start: blockStart(file, block.TypeRange.Start, block.Body), End: block.Range().End},
		Ranges: map[string]unit.Written{},
	}
	for name, a := range block.Body.Attributes {
		inst.Origin.Ranges[unit.PathKey([]any{name})] = unit.Written{Range: a.SrcRange, Exact: true}
	}
	addr := inst.Addr.String()
	if d.seen[addr] {
		d.u.Gaps.Types[inst.Addr.Type] = true
		return
	}
	d.seen[addr] = true
	d.u.Instances = append(d.u.Instances, inst)
}

// declare adds the declaration of each block of the module in dir, declared
// through the module calls calls, and those of the modules it calls. outputs
// holds the values of the outputs of the root; an output of a module call has
// no value, as in a plan.
func (d *declarer) declare(dir string, calls []unit.Step, outputs map[string]cty.Value) {
	d.in[dir] = true
	defer delete(d.in, dir)
	read := func(body *hclsyntax.Body, name string) cty.Value { return literal(d.ctx, d.e, dir, body, name) }
	for _, block := range d.e.Declarations(d.ctx, dir) {
		body, name := block.Body, block.Labels[0]
		switch block.Type {
		case "variable":
			def, ok := d.e.VariableDefault(body)
			if !ok {
				def = cty.NullVal(cty.DynamicPseudoType)
			}
			typ := cty.NullVal(cty.DynamicPseudoType)
			if body.Attributes["type"] != nil {
				typ = cty.DynamicVal
			}
			d.add(unit.NewVariable(calls, name, def, read(body, "description").AsString(), typ,
				read(body, "sensitive").True()), block)
		case outputBlock:
			value := cty.DynamicVal
			if v, ok := outputs[name]; ok && len(calls) == 0 {
				value, _ = v.UnmarkDeep()
			}
			inst := unit.NewOutput(calls, name, value, read(body, "description").AsString(), read(body, "sensitive").True())
			// A plan gives a root output the edges of its expression, which
			// the configuration does not trace.
			if a := body.Attributes["value"]; a != nil && len(calls) == 0 && len(a.Expr.Variables()) > 0 {
				inst.Open = [][]string{{"value"}}
			}
			d.add(inst, block)
		default:
			_, count := body.Attributes[countAttr]
			_, forEach := body.Attributes["for_each"]
			d.add(unit.NewCall(calls, name, read(body, "source").AsString(), read(body, "version").AsString(),
				count, forEach), block)
			if child, ok := d.e.CallDir(d.ctx, dir, block); ok && !d.in[child] {
				d.declare(child, append(slices.Clip(calls), unit.Step{Name: name}), nil)
			}
		}
	}
}

// literal is the value of the argument name of body, a block of dir, which
// Terraform reads without a context (tfeval.Evaluator.Literal): the empty
// string or false when it is not written or does not evaluate to one.
func literal(ctx context.Context, e *tfeval.Evaluator, dir string, body *hclsyntax.Body, name string) cty.Value {
	zero := cty.StringVal("")
	if name == "sensitive" {
		zero = cty.False
	}
	a := body.Attributes[name]
	if a == nil {
		return zero
	}
	v, diags := e.Literal(ctx, dir, a)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || !v.Type().Equals(zero.Type()) {
		return zero
	}
	return v
}
