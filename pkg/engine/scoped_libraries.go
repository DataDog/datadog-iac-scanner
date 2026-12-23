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
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/rego"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
)

const (
	// ScopedRegoQuery evaluates the results rule of a rule that declares the
	// scoped contract.
	ScopedRegoQuery = "result = data.datadog.results"
	// PolicyLibrary is the name the library sources serve terraform_policy
	// under: package datadog.policy, which results rules import besides the
	// embedded libraries.
	PolicyLibrary = "terraform_policy"

	scopedRuleHead = "results"
)

// IsScopedRule reports whether mod declares the scoped contract: it has a
// results rule. A module that also has a DatadogPolicy rule stays a legacy
// rule; Regal rejects the mix.
func IsScopedRule(mod *ast.Module) bool {
	if mod == nil {
		return false
	}
	scoped := false
	for _, r := range mod.Rules {
		switch r.Head.Ref().String() {
		case policyRuleName:
			return false
		case scopedRuleHead:
			scoped = true
		}
	}
	return scoped
}

// embeddedScopedModules parses the libraries of pkg/engine/rego once, in the
// order of their names, so every run compiles with the same order. Compilers
// copy the modules they are given, so the parsed modules are shared.
var embeddedScopedModules = sync.OnceValues(func() ([]*ast.Module, error) {
	codes := map[string]string{"datadog/scoped.rego": rego.Scoped, "datadog/output.rego": rego.Output}
	var mods []*ast.Module
	for _, name := range slices.Sorted(maps.Keys(codes)) {
		mod, err := ast.ParseModuleWithOpts(name, codes[name], ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", name, err)
		}
		mods = append(mods, mod)
	}
	return mods, nil
})

// ScopedLibrary returns the library of src that results rules import besides
// the embedded ones: terraform_policy, when src serves it, and false when src
// has none or gives it with neither code nor facts. A library with facts and
// no code is returned: the decoder reads its facts all the same. The error is
// that of a fetch that failed for another reason than the library being
// absent, which a caller reports, as the rules then run without the library.
func ScopedLibrary(ctx context.Context, src source.QueriesSource) (source.RegoLibraries, bool, error) {
	lib, err := src.GetQueryLibrary(ctx, PolicyLibrary)
	if err != nil {
		if errors.Is(err, source.ErrLibraryNotFound) {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Debug().Msgf("no %s library: %v", PolicyLibrary, err)
			return source.RegoLibraries{}, false, nil
		}
		return source.RegoLibraries{}, false, fmt.Errorf("fetching library %s: %w", PolicyLibrary, err)
	}
	if lib.LibraryCode == "" && lib.LibraryInputData == "" {
		return source.RegoLibraries{}, false, nil
	}
	return lib, true, nil
}

// ScopedCompilerHook prepares the compiler of a results rule, as
// rego.CompilerHook: the reads of data.datadog.scoped call their builtins
// directly (rego.CallBuiltins).
func ScopedCompilerHook(c *ast.Compiler) {
	c.WithStageAfter("ResolveRefs", rego.CallBuiltins)
}

// ScopedModules returns the modules a results rule compiles with: the embedded
// output and scoped libraries, in the order of their names, then libs parsed in
// order. It is the one loader of the scan, the custom rule validation and the
// rule test harness, so a rule sees the same libraries in each.
func ScopedModules(libs []string) ([]*ast.Module, error) {
	embedded, err := embeddedScopedModules()
	if err != nil {
		return nil, err
	}
	mods := append([]*ast.Module{}, embedded...)
	for i, code := range libs {
		name := fmt.Sprintf("library%d.rego", i)
		mod, err := ast.ParseModuleWithOpts(name, code, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("parsing scoped library %d: %w", i, err)
		}
		mods = append(mods, mod)
	}
	return mods, nil
}
