/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/datadog"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	consolePrinter "github.com/DataDog/datadog-iac-scanner/pkg/printer"
)

// scopedRule is a results rule whose body is body, with the scoped, output and
// policy libraries imported.
func scopedRule(body string) string {
	return `package datadog

import data.datadog.output as dd_output
import data.datadog.policy as dd_policy
import data.datadog.scoped as dd

results contains result if {
	some b in input.resources.aws_s3_bucket
` + body + `
	result := dd_output.format(b, ["acl"], null)
}
`
}

// unfactedRead reads an Optional attribute no row of facts speaks for: a
// configuration that omits it reads unknown, where the provider may plan a
// value.
const unfactedRead = `	some acl in input.resources.aws_s3_bucket_acl
	dd.value(acl, "attrs", ["expected_bucket_owner"]) == "x"`

// Entry points that validate a results rule against the scoped contract.
const (
	// customValidation is ValidateCustomRegoQuery, which checks a rule an
	// author writes.
	customValidation = "custom validation"
	// ruleLoader is ValidateScopedModule, which checks the default rules and
	// the library.
	ruleLoader = "rule loader"
)

// A results rule is validated against the scoped contract by each entry: the
// Regal rules, the checks of package schemapath, and a compilation with the
// libraries of engine.ScopedModules, terraform_policy included, instead of the
// platform's. The facts gate is the rule harness's, not a validation of the
// scanner: a rule reads an omitted attribute as the decoder gives it. The rule loader checks a
// library without the Regal rules, which check a rule's package and entry
// point, and alone, the library has no caller: what its functions do with
// their parameters is checked in the rules that call them.
func TestValidateScopedRule(t *testing.T) {
	library := stubPolicyLibrary
	for _, tc := range []struct {
		entry, name, content string
		library              bool
		want                 []string
	}{
		{ruleLoader, "an Optional attribute with no provider fact", scopedRule(unfactedRead), false, nil},
		{customValidation, "an Optional attribute with no provider fact", scopedRule(unfactedRead), false, nil},
	} {
		t.Run(tc.entry+", "+tc.name, func(t *testing.T) {
			var got []string
			switch tc.entry {
			case customValidation:
				got = allCodes(validate(t, "Terraform", tc.content))
			case ruleLoader:
				for _, m := range ValidateScopedModuleWithPolicy(context.Background(), tc.content, "", tc.library) {
					// "line:column: code: message"
					got = append(got, strings.SplitN(m, ": ", 3)[1])
				}
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
	// A function of the library reads its parameter where a rule calls it,
	// with the resource the rule passes: alone, the library has no caller.
	owned := library + "\nowned(r) if dd.value(r, \"attrs\", [\"acll\"]) == \"x\"\n"
	codes := func(messages []string) []string {
		var out []string
		for _, m := range messages {
			out = append(out, strings.SplitN(m, ": ", 3)[1])
		}
		return out
	}
	ctx := context.Background()
	assert.Empty(t, ValidateScopedModuleWithPolicy(ctx, owned, "", true), "the library alone")
	assert.Equal(t, []string{codeSchemaPath}, codes(ValidateScopedModuleWithPolicy(ctx, scopedRule(`	dd_policy.owned(b)`), owned, false)),
		"a rule that calls it")
	assert.Equal(t, []string{codeSchemaPath}, allCodes(validateWithPolicy(t, scopedRule(`	dd_policy.owned(b)`), owned)),
		"custom validation of a rule that calls it")
	// A negation in the library is checked where a rule calls it.
	negates := library + "\nprivate(r) if not public(r)\n"
	assert.Equal(t, []string{"unknown_value"}, codes(ValidateScopedModuleWithPolicy(ctx, scopedRule(`	dd_policy.private(b)`), negates, false)),
		"a rule that calls a negation of the library")
}

// A scan validates every results rule and the policy library with this build's
// validator, whatever their source: a mark that they come from the default
// ruleset proves nothing about this build's Regal rules, schemas or facts. A rule that breaks the contract is rejected from the default and the
// custom ruleset of an offline bundle and from a local rule directory, and a
// library that breaks it is rejected from a bundle.
func TestScanValidatesEveryRule(t *testing.T) {
	broken := scopedRule("\tb._unknowns.attrs.acl")
	rule := func(name string) *datadog.Rule {
		return &datadog.Rule{ID: name, Name: name, Platform: "Terraform", RegoQuery: []byte(broken), IsPublished: true}
	}
	// A bundle as fetch-bundle writes it, read as a scan with --offline-bundle-path reads it.
	bundle := func(policy string) source.QueriesSource {
		defaultRule := rule("from-default")
		dir := t.TempDir()
		writeBundleFile(t, filepath.Join(dir, "rules.json"), datadog.MergeRulesets(
			&datadog.Ruleset{ID: datadog.DefaultRulesetName, Rules: []*datadog.Rule{defaultRule}},
			&datadog.Ruleset{ID: datadog.CustomRulesetName, Rules: []*datadog.Rule{rule("from-custom")}},
		))
		writeBundleFile(t, filepath.Join(dir, "libraries.json"), map[string]datadog.Library{
			"common":             {ID: "common", RegoCode: "package generic.common\n"},
			"terraform":          {ID: "terraform", RegoCode: "package generic.terraform\n"},
			engine.PolicyLibrary: {ID: engine.PolicyLibrary, RegoCode: policy},
		})
		client, err := datadog.NewLocalFileClient(filepath.Join(dir, "rules.json"), filepath.Join(dir, "libraries.json"))
		require.NoError(t, err)
		src, err := source.NewDatadogSource(client)
		require.NoError(t, err)
		return src
	}
	queries := filepath.Join(t.TempDir(), "from-local")
	require.NoError(t, os.MkdirAll(queries, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(queries, source.QueryFileName), []byte(broken), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(queries, source.MetadataFileName),
		[]byte(`{"id": "from-local", "queryName": "from-local", "severity": "HIGH", "platform": "Terraform"}`), 0o600))
	local := source.NewFilesystemSourceWithLibraryOverride(
		source.NewFilesystemSource(t.Context(), []string{filepath.Dir(queries)}, []string{"terraform"}, ""),
		bundle(stubPolicyLibrary))

	root := writeRepo(t, map[string]string{"infra/main.tf": "resource \"aws_s3_bucket\" \"x\" {\n  acl = \"public-read\"\n}\n"})
	for _, tc := range []struct {
		name string
		src  source.QueriesSource
		want map[string]string
	}{
		{"bundle with a broken library", bundle(stubPolicyLibrary + "\nprivate(r) if r._unknowns\n"), map[string]string{
			engine.PolicyLibrary: "payload_read",
			"from-default":       "payload_read", "from-custom": "payload_read",
		}},
		{"local", local, map[string]string{"from-local": "payload_read"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(t.Context(), terraformParams(root), &consolePrinter.Printer{})
			require.NoError(t, err)
			c.querySourceFactory = func(context.Context, []string) (source.QueriesSource, error) { return tc.src, nil }
			results, err := c.executeScan(t.Context())
			require.NoError(t, err)
			got := map[string]string{}
			for name, err := range results.FailedQueries {
				got[name] = err.Error()
			}
			require.Len(t, got, len(tc.want), "failed: %v", got)
			for name, code := range tc.want {
				assert.Contains(t, got[name], code, name)
			}
		})
	}
}

func writeBundleFile(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}
