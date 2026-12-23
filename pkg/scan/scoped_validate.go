/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"fmt"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schemapath"
)

// codeSchemaPath is the code of an attribute path the schema of its resource type
// does not have.
const codeSchemaPath = "schema_path"

// IsScopedRuleSource reports whether content parses as a rule that declares the
// scoped contract.
func IsScopedRuleSource(content string) bool {
	module, _ := parseRegoModule(content)
	return module != nil && engine.IsScopedRule(module)
}

// schemaPathErrors returns a diagnostic for each problem package schemapath
// finds in module, a results rule or a library they import: a path the schema
// of its resource type does not have, a read of the payload but through
// data.datadog.scoped, and a form over a value that may be unknown. policy is
// the code of the shared library a rule imports, "" for none or when module is
// the library: the checks follow its constants and functions.
func schemaPathErrors(module *ast.Module, policy string) []RegoValidationError {
	var errs []RegoValidationError
	add := func(code, message string, loc *ast.Location) {
		e := RegoValidationError{Code: code, Message: message}
		if loc != nil {
			e.StartLine, e.StartCol = loc.Row, loc.Col
			e.EndLine, e.EndCol = loc.Row, loc.Col+len(loc.Text)
		}
		errs = append(errs, e)
	}
	paths, forms := schemapath.Analyze(module, policyModule(policy))
	for _, p := range append(paths, forms...) {
		code := p.Code
		if code == "" {
			code = codeSchemaPath
		}
		add(code, p.String(), p.Location)
	}
	return errs
}

// lastPolicy is the shared library policyModule parsed last, and its code: a
// scan validates each of its rules with the same one. The checks only read it.
var lastPolicy struct {
	sync.Mutex
	code   string
	module *ast.Module
}

// policyModule parses policy, the code of the shared library, or returns nil
// when there is none or it does not parse: its own validation reports that.
func policyModule(policy string) *ast.Module {
	if policy == "" {
		return nil
	}
	lastPolicy.Lock()
	defer lastPolicy.Unlock()
	if lastPolicy.module != nil && lastPolicy.code == policy {
		return lastPolicy.module
	}
	module, err := ast.ParseModuleWithOpts(engine.PolicyLibrary+".rego", policy, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		return nil
	}
	lastPolicy.code, lastPolicy.module = policy, module
	return module
}

// ValidateScopedModuleWithPolicy checks the source of a results rule, or of
// the library results rules import when library is set, against the scoped
// contract: the Regal rules and the checks of package schemapath. policy is
// the code of the shared library a rule imports, whose constants and
// functions the checks follow at each call; it is unused for a library, which
// alone has no caller, so only its own reads are checked. It returns one
// message per problem, as "line:column: code: message", for the rule loader
// to record as the rule's error. The facts gate (schemapath.Unfacted) is not
// part of it: it checks the default rules against their facts where they are
// tested, which a scan does not repeat.
func ValidateScopedModuleWithPolicy(ctx context.Context, content, policy string, library bool) []string {
	module, parseErrs := parseRegoModule(content)
	errs := parseErrs
	if module != nil {
		if library {
			policy = ""
		} else {
			lintErrs, err := lintWithRegal(ctx, content)
			if err != nil {
				return []string{err.Error()}
			}
			errs = append(errs, lintErrs...)
		}
		errs = append(errs, schemaPathErrors(module, policy)...)
	}
	messages := make([]string, 0, len(errs))
	for _, e := range finalizeDiagnostics(errs) {
		messages = append(messages, fmt.Sprintf("%d:%d: %s: %s", e.StartLine, e.StartCol, e.Code, e.Message))
	}
	return messages
}

// codeAbsentFact is the code of a read of absent the facts make never true.
const codeAbsentFact = "absent_fact"

// ValidateScopedFacts returns the reads of absent of content, a results rule
// that imports the library whose code is policy, that table refuses
// (schemapath.Absents): absent of an attribute the provider plans a value
// for when it is omitted is never true of an omitted value. A rule that does
// not parse has none: ValidateScopedModuleWithPolicy reports it.
func ValidateScopedFacts(_ context.Context, content, policy string, table facts.Table) []string {
	module, _ := parseRegoModule(content)
	if module == nil {
		return nil
	}
	var out []string
	for _, p := range schemapath.Absents(module, policyModule(policy), table) {
		row, col := 0, 0
		if p.Location != nil {
			row, col = p.Location.Row, p.Location.Col
		}
		out = append(out, fmt.Sprintf("%d:%d: %s: %s.%s: %s", row, col, codeAbsentFact, p.Type, p.Path, p.Reason))
	}
	return out
}

// ScopedContract is the engine.ScopedValidator of a scan, of test-rules and
// of the rule harness: ValidateScopedModuleWithPolicy, for every rule, default
// or custom.
func ScopedContract() engine.ScopedValidator {
	return engine.ScopedValidator{Validate: ValidateScopedModuleWithPolicy, Facts: ValidateScopedFacts}
}
