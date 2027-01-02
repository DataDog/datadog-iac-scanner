/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"context"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

func (e *Evaluator) newModuleScope(
	ctx context.Context, dir, rootDir string, parsed *dirParse, inputs map[string]cty.Value, fsys vfs.FS,
) *ModuleScope {
	vars := objectOrEmpty(e.resolveVariables(parsed.varDecls, inputs, dir == rootDir))
	shared := e.moduleContext(dir, rootDir, fsys)
	evalCtx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": vars}, Functions: shared.functions}
	for name, value := range shared.variables {
		evalCtx.Variables[name] = value
	}
	scope := &ModuleScope{
		Locals: parsed.localExprs, Bodies: parsed.bodies, Var: vars, evalCtx: evalCtx, sources: parsed.sources, fsys: fsys,
		localGraph: parsed.locals, static: parsed.static, renderedData: &sync.Map{},
	}
	e.noteCycles(ctx, dir, parsed.locals)
	evalCtx.Variables["local"] = e.resolveLocalsIncremental(scope, evalCtx, false, false)
	return scope
}

// ContextVariabler is a tracer that gives the context variables of a module,
// path and terraform, in place of vars, which it must not change.
type ContextVariabler interface {
	ContextVariables(vars map[string]cty.Value) map[string]cty.Value
}

type moduleContextKey struct{ dir, root, view string }

// moduleContext contains only values fixed by the module and root directories.
// The maps are read-only; each evaluation keeps its own variable map.
type moduleContext struct {
	functions map[string]function.Function
	variables map[string]cty.Value
}

func (e *Evaluator) moduleContext(dir, root string, fsys vfs.FS) moduleContext {
	key := moduleContextKey{dir: dir, root: root, view: vfs.ViewID(fsys)}
	if cached, ok := e.contexts[key]; ok {
		return cached
	}
	shared := moduleContext{
		functions: functions.EvalFuncsWithRoot(dir, root, e.viewScanFS(fsys)),
		variables: functions.ContextVariables(dir, root),
	}
	if e.tracer != nil {
		shared.functions = e.tracer.Functions(shared.functions)
		if v, ok := e.tracer.(ContextVariabler); ok {
			shared.variables = v.ContextVariables(shared.variables)
		}
	}
	if e.contexts == nil {
		e.contexts = make(map[moduleContextKey]moduleContext)
	}
	e.contexts[key] = shared
	return shared
}
