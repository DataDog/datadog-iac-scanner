/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/DataDog/datadog-iac-scanner/internal/constants"
	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schemapath"
)

// codeSchemaPath is the code of an attribute path the schema of its resource type
// does not have.
const codeSchemaPath = "schema_path"

// codeProviderFact is the code of an attribute path a results rule reads that a
// configuration may omit, with no provider fact for the value a provider then
// plans: the facts gate.
const codeProviderFact = "provider_fact"

// IsScopedRuleSource reports whether content parses as a rule that declares the
// scoped contract.
func IsScopedRuleSource(content string) bool {
	module, _ := parseRegoModule(content)
	return module != nil && engine.IsScopedRule(module)
}

// schemaPathErrors returns a diagnostic for each problem package schemapath
// finds in module, a results rule or a library they import: a path the schema
// of its resource type does not have, a read of the payload but through
// data.datadog.scoped, a form over a value that may be unknown, and, when gated
// is set, a path the facts gate refuses. policy is the code of the shared
// library a rule imports, "" for none or when module is the library: the checks
// follow its constants and functions.
func schemaPathErrors(module *ast.Module, policy string, gated bool) []RegoValidationError {
	var errs []RegoValidationError
	add := func(code, message string, loc *ast.Location) {
		e := RegoValidationError{Code: code, Message: message}
		if loc != nil {
			e.StartLine, e.StartCol = loc.Row, loc.Col
			e.EndLine, e.EndCol = loc.Row, loc.Col+len(loc.Text)
		}
		errs = append(errs, e)
	}
	library := policyModule(policy)
	for _, p := range append(schemapath.Check(module, library), schemapath.Forms(module, library)...) {
		code := p.Code
		if code == "" {
			code = codeSchemaPath
		}
		add(code, p.String(), p.Location)
	}
	if !gated {
		return errs
	}
	for _, p := range schemapath.Unfacted(module, library) {
		add(codeProviderFact, fmt.Sprintf("%s %s: %s", p.Type, p.Path, p.Reason), p.Location)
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

// ValidateScopedModule checks the source of a results rule, or of a library results
// rules import when library is set, against the scoped contract with no shared
// library: ValidateScopedModuleWithPolicy with none, as a library is validated.
func ValidateScopedModule(ctx context.Context, content string, library bool) []string {
	return ValidateScopedModuleWithPolicy(ctx, content, "", library)
}

// ValidateScopedModuleWithPolicy checks the source of a default results rule, or
// of the library results rules import when library is set, against the scoped
// contract: the Regal rules, the checks of package schemapath and the facts gate.
// policy is the code of the shared library a rule imports, whose constants and
// functions the checks follow at each call; it is unused for a library, which
// alone has no caller, so only its own reads are checked. It returns one message
// per problem, as "line:column: code: message", for the rule loader to record as
// the rule's error. It is the engine.ScopedValidator of the rule test harness.
func ValidateScopedModuleWithPolicy(ctx context.Context, content, policy string, library bool) []string {
	return validateScoped(ctx, content, policy, library, true)
}

// validateScoped is ValidateScopedModuleWithPolicy, with the facts gate when gated
// is set. The gate is a check of the default rules where they are tested and
// published (ScopedContract): a scan validates every rule without it.
func validateScoped(ctx context.Context, content, policy string, library, gated bool) []string {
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
		errs = append(errs, schemaPathErrors(module, policy, gated)...)
	}
	messages := make([]string, 0, len(errs))
	for _, e := range finalizeDiagnostics(errs) {
		messages = append(messages, fmt.Sprintf("%d:%d: %s: %s", e.StartLine, e.StartCol, e.Code, e.Message))
	}
	return messages
}

// ScopedContract is the engine.ScopedValidator of the rule test harness and of
// test-rules, which check the default rules where they are tested and
// published: ValidateScopedModuleWithPolicy, the facts gate included, and
// ScopedProof for what it accepted.
func ScopedContract() engine.ScopedValidator {
	return engine.ScopedValidator{Validate: ValidateScopedModuleWithPolicy, Proof: ScopedProof}
}

// ScanContract is the engine.ScopedValidator of a scan: ScopedContract without the
// facts gate, for every rule, default or custom. The gate checks the default
// rules where they are tested and published, not when a scan runs them.
func ScanContract() engine.ScopedValidator {
	return engine.ScopedValidator{
		Validate: func(ctx context.Context, content, policy string, library bool) []string {
			return validateScoped(ctx, content, policy, library, false)
		},
		Proof: ScopedProof,
	}
}

// ScopedProof returns the proof that ValidateScopedModuleWithPolicy accepted content,
// a results rule validated with the shared library policy, or a library when library
// is set: a SHA-256 of content, of policy and of validatorDigest. A proof made by
// another build's contract, for other content, or for a rule with another library,
// differs.
func ScopedProof(content, policy string, library bool) string {
	if library {
		policy = ""
	}
	h := sha256.New()
	h.Write(validatorDigest())
	_, _ = fmt.Fprintf(h, "%t\x00%d\x00", library, len(policy))
	_, _ = io.WriteString(h, policy)
	_, _ = io.WriteString(h, content)
	return hex.EncodeToString(h.Sum(nil))
}

// scopedValidatorDeps are the modules whose code ValidateScopedModuleWithPolicy runs.
var scopedValidatorDeps = []string{"github.com/open-policy-agent/opa", "github.com/open-policy-agent/regal"}

// validatorDigest is a SHA-256 of what ValidateScopedModuleWithPolicy depends on: the
// version of this build, which a release sets, those of OPA and Regal, the
// Regal rules, and the schemas, facts and exceptions of the
// schema paths and the facts gate. A development build has one version for
// every change of the validator's own code, so its proofs only bind its data.
var validatorDigest = sync.OnceValue(func() []byte {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00", constants.Version)
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			for _, path := range scopedValidatorDeps {
				if dep.Path == path {
					_, _ = fmt.Fprintf(h, "%s@%s %s\x00", dep.Path, dep.Version, dep.Sum)
				}
			}
		}
	}
	_ = fs.WalkDir(regalRulesFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := regalRulesFS.ReadFile(path)
		_, _ = fmt.Fprintf(h, "%s %d\x00", path, len(b))
		h.Write(b)
		return err
	})
	d := schemapath.Digest()
	h.Write(d[:])
	return h.Sum(nil)
})

// ProveScopedRules sets ValidatedBy on each results rule of the default and the
// custom ruleset, validated with the policy library of libraries, and on that
// library, when a scan by this build accepts them: ScanContract, without the
// facts gate. fetch-bundle writes the proofs into the offline bundle, so that a
// scan of it by a build with the same contract does not validate them again. A
// rule or library it rejects keeps no proof, and each scan rejects it with its
// problems.
func ProveScopedRules(ctx context.Context, defaultRuleset, customRuleset *datadog.Ruleset, libraries map[string]datadog.Library) {
	prove := func(content, policy string, library bool) string {
		if len(validateScoped(ctx, content, policy, library, false)) > 0 {
			return ""
		}
		return ScopedProof(content, policy, library)
	}
	policy := ""
	for id, lib := range libraries {
		if strings.EqualFold(id, engine.PolicyLibrary) {
			policy = lib.RegoCode
			lib.ValidatedBy = prove(lib.RegoCode, "", true)
			libraries[id] = lib
		}
	}
	for _, rs := range []*datadog.Ruleset{defaultRuleset, customRuleset} {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if content := string(rule.RegoQuery); IsScopedRuleSource(content) {
				rule.ValidatedBy = prove(content, policy, false)
			}
		}
	}
}
