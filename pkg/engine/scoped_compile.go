/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

var (
	// scopedPackage is the package of a results rule.
	scopedPackage = ast.MustParseRef("data.datadog")
	// regoMetadata prefixes the builtins that return the annotations of a
	// rule, with its path.
	regoMetadata = ast.MustParseRef("rego.metadata")
)

// compileScopedRules compiles each rule of queries, parsed in rules, that errs
// has no error for with mods, the modules of the libraries, and sets its
// prepared query in prepared, or its error in errs. Compiling one rule with the libraries costs
// about what compiling them all together does, so the rules sharedModules
// accepts are compiled together, each in a package of its own, where each
// means what it means alone. A rule an error of that compile names is compiled
// alone, and the others together again; an error that names no rule sends them
// all to be compiled alone. A rule compiled alone has the error of its
// compile. It returns the batches (scopedBatches) of the rules compiled
// together, by their index in queries.
func compileScopedRules(
	ctx context.Context, queries []model.QueryMetadata, rules, mods []*ast.Module, numWorkers int,
	errs []error, prepared []*rego.PreparedEvalQuery,
) (batches []queryBatch) {
	shared := sharedModules(queries, rules, mods, errs)
	for len(shared) > 0 {
		compiler, named, err := compileTogether(ctx, queries, mods, shared, prepared)
		if err == nil {
			batches = scopedBatches(ctx, compiler, shared)
			break
		}
		if len(named) == 0 {
			clear(shared)
		}
		for _, i := range named {
			delete(shared, i)
		}
	}
	var alone []int
	for i := range queries {
		if errs[i] == nil && prepared[i] == nil {
			alone = append(alone, i)
		}
	}
	_ = utils.ForEach(ctx, alone, utils.PoolOptions{Workers: numWorkers, CPUBound: true},
		func(ctx context.Context, i, _ int) error {
			pq, err := CompileScopedRule(ctx, rules[i], mods)
			if err != nil {
				err = fmt.Errorf("compiling with the scoped libraries: %w", err)
			}
			prepared[i], errs[i] = pq, err
			return nil
		})
	return batches
}

// scopedBatches returns the batches of the modules of shared, by their index,
// compiled in compiler, as legacy rules are batched (prepareBatchChunk): those of
// maxBatchQueries rules at most, in the order of their index, of the rules
// whose results are a set (isPartialSetPolicy), which is never undefined, so a
// rule of a batch finding nothing does not make the whole batch undefined. A
// batch binds the results of its rule k to batchVar(k), and is evaluated on
// the payload of each unit. A rule left out, or of a batch that does not
// compile, is evaluated alone.
func scopedBatches(ctx context.Context, compiler *ast.Compiler, shared map[int]*ast.Module) []queryBatch {
	var ids []int
	paths := map[int]string{}
	for _, i := range slices.Sorted(maps.Keys(shared)) {
		if isPartialSetPolicy(shared[i], scopedRuleHead) {
			ids = append(ids, i)
			paths[i] = shared[i].Package.Path.String() + "." + scopedRuleHead
		}
	}
	var batches []queryBatch
	for chunk := range slices.Chunk(ids, maxBatchQueries) {
		if batch, ok := prepareBatchChunk(ctx, compiler, nil, chunk, paths, nil); ok && len(chunk) > 1 {
			batches = append(batches, batch)
		}
	}
	return batches
}

// scopedQueryOptions are the options of query on results rules, in Rego v1 with
// no unsafe builtin, with the modules mods.
func scopedQueryOptions(query string, mods ...*ast.Module) []func(*rego.Rego) {
	opts := []func(*rego.Rego){
		rego.Query(query),
		rego.SetRegoVersion(ast.RegoV1),
		rego.UnsafeBuiltins(unsafeRegoFunctions),
	}
	for _, mod := range mods {
		opts = append(opts, rego.ParsedModule(mod))
	}
	return opts
}

// CompileScopedRule compiles rule, a results rule, alone with libs, the
// modules of ScopedModules, as a scan compiles a rule it cannot compile with
// the others. It is the compile of the scan and of the custom rule
// validation, so the validation accepts the rules a scan compiles.
func CompileScopedRule(ctx context.Context, rule *ast.Module, libs []*ast.Module) (_ *rego.PreparedEvalQuery, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = panicked("compiling", r)
		}
	}()
	opts := append(scopedQueryOptions(ScopedRegoQuery, libs...),
		rego.ParsedModule(rule), rego.CompilerHook(ScopedCompilerHook))
	pq, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, err
	}
	return &pq, nil
}

// compileTogether compiles mods and the modules of shared, rules of queries by
// their index, in one compiler, which it returns, and sets the prepared query of
// each in prepared. On an error it sets none and returns the rules the error
// names. A panic is an error that names no rule, so each is compiled alone.
func compileTogether(
	ctx context.Context, queries []model.QueryMetadata, mods []*ast.Module,
	shared map[int]*ast.Module, prepared []*rego.PreparedEvalQuery,
) (compiler *ast.Compiler, named []int, err error) {
	defer func() {
		if r := recover(); r != nil {
			compiler, named, err = nil, nil, panicked("compiling", r)
		}
	}()
	ids := slices.Sorted(maps.Keys(shared))
	pqs := make([]*rego.PreparedEvalQuery, len(ids))
	all := slices.Clone(mods)
	for _, i := range ids {
		all = append(all, shared[i])
	}
	for k, i := range ids {
		query := "result = " + shared[i].Package.Path.String() + ".results"
		var opts []func(*rego.Rego)
		if compiler == nil {
			opts = append(scopedQueryOptions(query, all...), rego.CompilerHook(func(c *ast.Compiler) {
				ScopedCompilerHook(c)
				compiler = c
			}))
		} else {
			opts = append(scopedQueryOptions(query), rego.Compiler(compiler))
		}
		pq, err := rego.New(opts...).PrepareForEval(ctx)
		if err != nil {
			var astErrs ast.Errors
			if errors.As(err, &astErrs) {
				for _, e := range astErrs {
					j := slices.IndexFunc(ids, func(j int) bool { return e.Location != nil && e.Location.File == queries[j].Query })
					if j >= 0 && !slices.Contains(named, ids[j]) {
						named = append(named, ids[j])
					}
				}
			}
			return nil, named, err
		}
		pqs[k] = &pq
	}
	for k, i := range ids {
		prepared[i] = pqs[k]
	}
	return compiler, nil, nil
}

// sharedModules returns a copy of the module in rules of each rule of queries,
// by its index, that means in a compiler shared with the others what it means
// alone, moved to a package of its own: a rule errs has no error for, of a name no other rule or
// library has, in package datadog, that reads no data but of the libraries of
// mods, asks no annotation, and has no rule at the path of a library or above
// one. The others are compiled alone, and all of them are when a library of
// mods reads beyond the libraries, as a rule reads what its libraries read.
func sharedModules(queries []model.QueryMetadata, rules, mods []*ast.Module, errs []error) map[int]*ast.Module {
	var libs []ast.Ref
	names := map[string]int{}
	for _, mod := range mods {
		libs = append(libs, mod.Package.Path)
		names[mod.Package.Location.File]++
	}
	if slices.ContainsFunc(mods, func(mod *ast.Module) bool { return readsBeyond(mod, libs) }) {
		return nil
	}
	for i := range queries {
		names[queries[i].Query]++
	}
	overlaps := func(path ast.Ref) bool {
		return slices.ContainsFunc(libs, func(lib ast.Ref) bool { return lib.HasPrefix(path) || path.HasPrefix(lib) })
	}
	shared := map[int]*ast.Module{}
	for i := range queries {
		if errs[i] != nil || names[queries[i].Query] > 1 {
			continue
		}
		mod := rules[i]
		if !mod.Package.Path.Equal(scopedPackage) ||
			slices.ContainsFunc(mod.Rules, func(r *ast.Rule) bool { return overlaps(scopedPackage.Extend(r.Head.Ref().GroundPrefix())) }) {
			continue
		}
		// The rule keeps its own module, which it compiles alone with.
		mod = mod.Copy()
		mod.Package.Path = scopedPackage.Append(ast.StringTerm(fmt.Sprintf("q%d", i)))
		if !readsBeyond(mod, libs) && !overlaps(mod.Package.Path) {
			shared[i] = mod
		}
	}
	return shared
}

// readsBeyond reports whether mod reads data but of the libraries at libs, or
// asks the annotations of a rule.
func readsBeyond(mod *ast.Module, libs []ast.Ref) bool {
	beyond := false
	visit := func(ref ast.Ref) bool {
		beyond = beyond || ref.HasPrefix(regoMetadata) ||
			ref[0].Equal(ast.DefaultRootDocument) && !slices.ContainsFunc(libs, ref.HasPrefix)
		return beyond
	}
	for _, imp := range mod.Imports {
		ast.WalkRefs(imp, visit)
	}
	for _, r := range mod.Rules {
		ast.WalkRefs(r, visit)
	}
	return beyond
}
