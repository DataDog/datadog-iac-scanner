/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// A finding on a Helm document that depends on what a value the repository
// does not set wrote is dropped when its line is located, which reads only
// that document. A rule relating documents, such as a Service and the
// workloads it selects, also reads other documents that may hold such values:
// a finding is kept only if the rule still raises it without the documents
// holding unknown values, its own document aside.

// unknownDocuments indexes the payload documents of a scan that has documents
// holding unknown values.
type unknownDocuments struct {
	// ids names the documents by payload term: every payload, a rule's subset
	// included, holds the same terms.
	ids     map[*ast.Term]string
	byID    map[string]*ast.Term
	unknown map[string]bool
	// scopes caches, per payload document list, its documents holding no
	// unknown values, or nil when it has no other.
	scopes sync.Map
}

// newUnknownDocuments returns the index of the documents, nil when none holds
// unknown values.
func newUnknownDocuments(filesMap map[string]*model.FileMetadata, ids []string, terms []*ast.Term) *unknownDocuments {
	unknown := map[string]bool{}
	for _, id := range ids {
		if f := filesMap[id]; f != nil && f.HelmAttribution != nil && holdsUnknown(f.HelmAttribution) {
			unknown[id] = true
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	u := &unknownDocuments{
		ids:     make(map[*ast.Term]string, len(terms)),
		byID:    make(map[string]*ast.Term, len(terms)),
		unknown: unknown,
	}
	for i, id := range ids {
		u.ids[terms[i]] = id
		u.byID[id] = terms[i]
	}
	return u
}

// holdsUnknown reports whether a value the repository does not set may have
// written, or left out, a line of the rendered document.
func holdsUnknown(a *model.HelmAttribution) bool {
	if !a.UnknownValues {
		return false
	}
	if a.SourceMap == nil {
		return true
	}
	for _, origin := range a.SourceMap {
		if origin.Unknown || origin.UnknownOmission {
			return true
		}
	}
	return false
}

// forRule returns u for the rule planned by plan, nil when each of its results
// provably reads one document: the line of the finding then says whether it
// depends on unknown values.
func (u *unknownDocuments) forRule(plan *ruleExecPlan) *unknownDocuments {
	if plan != nil && plan.singleDoc {
		return nil
	}
	return u
}

// ruleReevaluator returns the results of the rule on payload; key names the
// documents payload holds, so that a rule evaluated with others can share it.
type ruleReevaluator func(key string, payload ast.Value) ([]interface{}, error)

// knownScope returns the documents of the payload document list holding no
// unknown values, and whether the list has others.
func (u *unknownDocuments) knownScope(documents *ast.Term) ([]*ast.Term, bool) {
	if v, ok := u.scopes.Load(documents); ok {
		known := v.([]*ast.Term)
		return known, known != nil
	}
	var known []*ast.Term
	hasUnknown := false
	if list, ok := documents.Value.(*ast.Array); ok {
		known = make([]*ast.Term, 0, list.Len())
		list.Foreach(func(t *ast.Term) {
			if u.unknown[u.ids[t]] {
				hasUnknown = true
				return
			}
			known = append(known, t)
		})
	}
	if !hasUnknown {
		known = nil
	}
	u.scopes.Store(documents, known)
	return known, hasUnknown
}

// keepKnownDependents returns the results the rule still raises without the
// documents of payload holding unknown values, their own aside. A result
// that cannot be checked is dropped.
func (u *unknownDocuments) keepKnownDependents(ctx context.Context, payload ast.Value, items []interface{},
	reevaluate ruleReevaluator,
) []interface{} {
	obj, ok := payload.(ast.Object)
	if u == nil || !ok || reevaluate == nil || len(items) == 0 {
		return items
	}
	documents := obj.Get(ast.StringTerm("document"))
	if documents == nil {
		return items
	}
	known, hasUnknown := u.knownScope(documents)
	if !hasUnknown {
		return items
	}
	raised := map[string]map[string]bool{}
	raisedOn := func(key string, terms []*ast.Term) map[string]bool {
		if keys, ok := raised[key]; ok {
			return keys
		}
		results, err := reevaluate(key, withDocuments(obj, terms))
		var keys map[string]bool
		if err != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Debug().Err(err).Msg("Dropping findings that may depend on unknown Helm values")
		} else {
			keys = make(map[string]bool, len(results))
			for _, r := range results {
				keys[resultKey(r)] = true
			}
		}
		raised[key] = keys
		return keys
	}
	kept := items[:0]
	for _, item := range items {
		id, key := resultDocumentID(item), resultKey(item)
		if term := u.byID[id]; term != nil && raisedOn("alone:"+id, []*ast.Term{term})[key] ||
			!u.unknown[id] && raisedOn("known", known)[key] {
			kept = append(kept, item)
		}
	}
	return kept
}

// reevaluator evaluates query again, its results bound to name.
func reevaluator(ctx context.Context, query *rego.PreparedEvalQuery, name string) ruleReevaluator {
	return func(_ string, payload ast.Value) ([]interface{}, error) {
		rs, err := query.Eval(ctx, rego.EvalParsedInput(payload), rego.EvalVirtualCache(newIdentityVirtualCache()))
		if err != nil {
			return nil, err
		}
		return reevaluatedItems(rs, name)
	}
}

// reevaluatedItems returns the results bound to name, none when it is unbound.
func reevaluatedItems(results rego.ResultSet, name string) ([]interface{}, error) {
	if len(results) == 0 {
		return nil, nil
	}
	raw, ok := results[0].Bindings[name]
	if !ok {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, ErrInvalidResult
	}
	return items, nil
}

// withDocuments returns payload with its documents replaced by terms.
func withDocuments(payload ast.Object, terms []*ast.Term) ast.Value {
	out := ast.NewObject()
	_ = payload.Iter(func(k, v *ast.Term) error {
		if !k.Equal(ast.StringTerm("document")) {
			out.Insert(k, v)
		}
		return nil
	})
	out.Insert(ast.StringTerm("document"), ast.NewTerm(ast.NewArray(terms...)))
	return out
}

// resultKey identifies a rule result: its document and search key.
func resultKey(item interface{}) string {
	searchKey := ""
	if m, ok := item.(map[string]interface{}); ok {
		searchKey, _ = m["searchKey"].(string)
	}
	return resultDocumentID(item) + "\x00" + searchKey
}
