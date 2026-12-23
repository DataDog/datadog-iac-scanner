/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/require"
)

// A rule relating documents raises a finding that depends on a document
// holding unknown values: it is dropped, whichever document it is on.
func TestFindingsDependingOnUnknownDocumentsAreDropped(t *testing.T) {
	ctx := context.Background()
	query, err := rego.New(rego.Query("result = data.datadog.DatadogPolicy"), rego.Module("rule.rego", `package datadog
DatadogPolicy contains {"documentId": s.id, "searchKey": "port"} if {
	some s in input.document
	s.kind == "Service"
	some w in input.document
	w.kind == "Deployment"
	w.app == s.app
	w.port != s.port
}
DatadogPolicy contains {"documentId": s.id, "searchKey": "bad"} if {
	some s in input.document
	s.bad
}`)).PrepareForEval(ctx)
	require.NoError(t, err)

	docs := []map[string]interface{}{
		{"id": "s1", "kind": "Service", "app": "a", "port": 80, "bad": true},
		{"id": "w1", "kind": "Deployment", "app": "a", "port": 8080},
		{"id": "s2", "kind": "Service", "app": "b", "port": 80},
		{"id": "w2", "kind": "Deployment", "app": "b", "port": 8080},
		{"id": "s3", "kind": "Service", "app": "c", "port": 80},
		{"id": "w3", "kind": "Deployment", "app": "c", "port": 8080},
	}
	helm := func(unknown bool, origins ...model.HelmOrigin) *model.FileMetadata {
		return &model.FileMetadata{HelmAttribution: &model.HelmAttribution{UnknownValues: unknown, SourceMap: origins}}
	}
	files := map[string]*model.FileMetadata{
		"s1": helm(true, model.HelmOrigin{Line: 1, Unknown: true}),
		"w1": helm(true),
		// Rendered with unknown values, none of which wrote or left out a line.
		"w2": helm(true, model.HelmOrigin{Line: 1}),
		"s3": helm(false),
		"w3": helm(true, model.HelmOrigin{Line: 1}, model.HelmOrigin{Line: 2, UnknownOmission: true}),
	}
	ids := make([]string, len(docs))
	terms := make([]*ast.Term, len(docs))
	for i, doc := range docs {
		v, convErr := ast.InterfaceToValue(doc)
		require.NoError(t, convErr)
		ids[i], terms[i] = doc["id"].(string), ast.NewTerm(v)
	}
	unknown := newUnknownDocuments(files, ids, terms)
	payload := assembleDocumentPayload(terms)
	items, err := reevaluator(ctx, &query, "result")("", payload)
	require.NoError(t, err)
	require.Len(t, items, 4)

	// A rule evaluated alone, or in a batch of rules sharing its evaluations.
	for _, reevaluate := range []ruleReevaluator{
		reevaluator(ctx, &query, "result"),
		batchReevaluator(ctx, &query, map[string]rego.ResultSet{}, "result"),
	} {
		var kept []string
		for _, item := range unknown.keepKnownDependents(ctx, payload, slices.Clone(items), reevaluate) {
			kept = append(kept, resultKey(item))
		}
		sort.Strings(kept)
		require.Equal(t, []string{"s1\x00bad", "s2\x00port"}, kept)
	}
}
