/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"fmt"
	"runtime/debug"
	"encoding/json"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/unknowns"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// Prototype counters, logged once per scan by logUnknownStats.
var unknownStats struct {
	tracedEvals, dropped, kept atomic.Int64
	tracedNanos                atomic.Int64
	reducedOK, fullFallback    atomic.Int64
	traceErrors                atomic.Int64
	singleDocRules, cleanSkipped atomic.Int64
	prepNanos, joinDirect        atomic.Int64
}

// docMarkers: per payload, the documents (by id) that hold a marker.
var docMarkers sync.Map // ast.Value -> map[string]bool

func markedDocs(payload ast.Value) map[string]bool {
	if v, ok := docMarkers.Load(payload); ok {
		return v.(map[string]bool)
	}
	out := map[string]bool{}
	if obj, ok := payload.(ast.Object); ok {
		if d := obj.Get(ast.StringTerm("document")); d != nil {
			if arr, ok := d.Value.(*ast.Array); ok {
				arr.Foreach(func(doc *ast.Term) {
					if o, ok := doc.Value.(ast.Object); ok {
						if id := o.Get(ast.StringTerm("id")); id != nil {
							if s, ok := id.Value.(ast.String); ok && unknowns.HasMarker(doc.Value) {
								out[string(s)] = true
							}
						}
					}
				})
			}
		}
	}
	docMarkers.Store(payload, out)
	return out
}

type ruleNameKey struct{}

// DD_IAC_SINGLEDOC_CHECK=1: also trace the findings the single-document
// shortcut keeps without tracing, and log those the trace would drop.
var singleDocCheck = os.Getenv("DD_IAC_SINGLEDOC_CHECK") == "1"

// DD_IAC_TRACE_LOG=1: one log line per traced evaluation (rule, documents, time).
var traceLog = os.Getenv("DD_IAC_TRACE_LOG") == "1"

func checkSkipped(ctx context.Context, pq *rego.PreparedEvalQuery, payload ast.Value, rulePath string,
	items []interface{}, inMarked []bool) {
	var clean []interface{}
	for i, it := range items {
		if !inMarked[i] {
			clean = append(clean, it)
		}
	}
	if len(clean) == 0 {
		return
	}
	tr, err := traceUnknowns(ctx, pq, payload)
	if err != nil {
		return
	}
	kept, _ := tr.Filter(rulePath, clean)
	keptSet := map[string]bool{}
	for _, k := range kept {
		b, _ := json.Marshal(k)
		keptSet[string(b)] = true
	}
	contextLogger := logger.FromContext(ctx)
	for _, c := range clean {
		b, _ := json.Marshal(c)
		if !keptSet[string(b)] {
			name, _ := ctx.Value(ruleNameKey{}).(string)
			contextLogger.Warn().Str("event", "singledoc_check").Str("rule", name).Str("finding", string(b)).
				Msg("kept by the single-document shortcut, dropped by the trace")
		}
	}
}

// inMarkedDoc: the finding's document holds a marker, or the finding names
// no document we can find (then it is traced, as before).
func inMarkedDoc(marked map[string]bool, item interface{}) bool {
	m, ok := item.(map[string]interface{})
	if !ok {
		return true
	}
	id, ok := m["documentId"].(string)
	return !ok || id == "" || marked[id]
}

// traceFindings decides which findings read an unknown value. It traces the
// rule on only the documents its findings are in, and on the full input when
// the rule reasoned across documents there or did not reproduce a finding.
func traceFindings(ctx context.Context, pq *rego.PreparedEvalQuery, payload ast.Value, rulePath string,
	items []interface{}, kind int) ([]interface{}, int, error) {
	if kind == ruleSingle {
		// Each finding's proof read only its own document (ruleSingleDoc):
		// findings in documents without a marker read none. Trace the others.
		unknownStats.singleDocRules.Add(1)
		marked := markedDocs(payload)
		var toTrace []interface{}
		inMarked := make([]bool, len(items))
		for i, it := range items {
			if inMarked[i] = inMarkedDoc(marked, it); inMarked[i] {
				toTrace = append(toTrace, it)
			}
		}
		unknownStats.cleanSkipped.Add(int64(len(items) - len(toTrace)))
		if singleDocCheck {
			checkSkipped(ctx, pq, payload, rulePath, items, inMarked)
		}
		if len(toTrace) == 0 {
			return items, 0, nil
		}
		if len(toTrace) < len(items) {
			kept, dropped, err := traceFindings(ctx, pq, payload, rulePath, toTrace, ruleOther)
			if err != nil {
				return nil, 0, err
			}
			// Keep the original order: clean findings, and traced ones that survived.
			keep := make(map[int]bool, len(kept))
			j := 0
			for i := range items {
				if !inMarked[i] {
					continue
				}
				if j < len(kept) && sameItem(kept[j], items[i]) {
					keep[i] = true
					j++
				}
			}
			out := make([]interface{}, 0, len(items)-dropped)
			for i, it := range items {
				if !inMarked[i] || keep[i] {
					out = append(out, it)
				}
			}
			if len(out) != len(items)-dropped {
				out = append(out[:0], items[:0]...) // order could not be matched: fall back
				for i, it := range items {
					if !inMarked[i] {
						out = append(out, it)
					}
				}
				out = append(out, kept...)
			}
			return out, dropped, nil
		}
	}
	if kind == ruleJoin {
		unknownStats.joinDirect.Add(1)
	} else if reduced := unknowns.ReducedPayload(payload, items); reduced != nil {
		tr, err := traceUnknowns(ctx, pq, reduced)
		if err == nil && !tr.CrossDoc() && tr.DerivedAll(items) {
			unknownStats.reducedOK.Add(1)
			kept, dropped := tr.Filter(rulePath, items)
			return kept, dropped, nil
		}
		unknownStats.fullFallback.Add(1)
	}
	tr, err := traceUnknowns(ctx, pq, payload)
	if err != nil {
		return nil, 0, err
	}
	if !tr.DerivedAll(items) {
		// The trace did not see these findings being produced (e.g. a
		// complete rule, DatadogPolicy := [...]): keep today's findings.
		return items, 0, nil
	}
	kept, dropped := tr.Filter(rulePath, items)
	return kept, dropped, nil
}

// traceUnknowns evaluates pq a second time with unknown-value tracking, the
// same way the first pass ran (same input, a fresh identity virtual cache).
func traceUnknowns(ctx context.Context, pq *rego.PreparedEvalQuery, payload ast.Value) (tr *unknowns.Tracker, err error) {
	// A panic in the tracer must not take down the scan: it becomes an error
	// for this rule, and the caller keeps today's findings for it.
	defer func() {
		if r := recover(); r != nil {
			tr, err = nil, fmt.Errorf("panic during unknown-value tracing: %v\n%s", r, string(debug.Stack()))
		}
	}()
	start := time.Now()
	tr = unknowns.NewTracker(payload)
	opts := append([]rego.EvalOption{
		rego.EvalParsedInput(payload),
		rego.EvalVirtualCache(newIdentityVirtualCache()),
	}, tr.Options()...)
	_, err = pq.Eval(ctx, opts...)
	unknownStats.tracedEvals.Add(1)
	unknownStats.tracedNanos.Add(int64(time.Since(start)))
	if traceLog {
		name, _ := ctx.Value(ruleNameKey{}).(string)
		docs := 0
		if obj, ok := payload.(ast.Object); ok {
			if d := obj.Get(ast.StringTerm("document")); d != nil {
				if arr, ok := d.Value.(*ast.Array); ok {
					docs = arr.Len()
				}
			}
		}
		tl := logger.FromContext(ctx)
		tl.Warn().Str("event", "trace_timing").Str("rule", name).Int("docs", docs).
			Int64("us", time.Since(start).Microseconds()).Bool("crossDoc", tr.CrossDoc()).Msg("traced")
	}
	return tr, err
}

// needsUnknownPass: the prototype is on, the rule found something, and the
// input holds an unknown value.
func needsUnknownPass(payload ast.Value, anyFinding bool) bool {
	return unknowns.Tracking && anyFinding && unknowns.HasMarker(payload)
}

// dropUnknownFindings removes, from a single rule's result set, the findings
// whose evaluation read an unknown value.
func dropUnknownFindings(ctx context.Context, pq *rego.PreparedEvalQuery, payload ast.Value, results rego.ResultSet) (rego.ResultSet, error) {
	return dropUnknownFindingsFor(ctx, nil, nil, pq, payload, results)
}

// dropUnknownFindingsFor also knows the rule, to skip findings in documents
// without a marker when the rule is single-document.
func dropUnknownFindingsFor(ctx context.Context, q *QueryLoader, md *model.QueryMetadata, pq *rego.PreparedEvalQuery,
	payload ast.Value, results rego.ResultSet) (rego.ResultSet, error) {
	items, err := resultItems(results)
	if err != nil || len(items) == 0 || !needsUnknownPass(payload, true) {
		return results, nil
	}
	if (singleDocCheck || traceLog) && md != nil {
		ctx = context.WithValue(ctx, ruleNameKey{}, md.Query)
	}
	kept, dropped, err := traceFindings(ctx, pq, payload, "", items, q.ruleKindForQuery(md, nil))
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		traceFailed(ctx, "", err)
		return results, nil
	}
	unknownStats.dropped.Add(int64(dropped))
	unknownStats.kept.Add(int64(len(kept)))
	results[0].Bindings["result"] = kept
	return results, nil
}

// dropUnknownBatchFindings does the same for a batch: each rule of the batch
// that found something is traced on its own (tracing the whole batch would
// also evaluate, without rule indexing, the rules that found nothing).
func dropUnknownBatchFindings(ctx context.Context, batch queryBatch, results rego.ResultSet) error {
	return dropUnknownBatchFindingsFor(ctx, nil, nil, nil, batch, results)
}

func dropUnknownBatchFindingsFor(ctx context.Context, q *QueryLoader, queries []model.QueryMetadata, plans []ruleExecPlan,
	batch queryBatch, results rego.ResultSet) error {
	if len(results) == 0 {
		return nil
	}
	bindings := results[0].Bindings
	for k, qid := range batch.queryIDs {
		name := fmt.Sprintf("r%d", k)
		items, ok := bindings[name].([]interface{})
		if !ok || !needsUnknownPass(batch.payload, len(items) > 0) {
			continue
		}
		path := fmt.Sprintf("data.datadog.q%d.DatadogPolicy", qid)
		prepStart := time.Now()
		pq, err := rego.New(
			rego.Query("result = "+path),
			rego.SetRegoVersion(ast.RegoV1),
			rego.Compiler(batch.compiler),
			rego.Store(batch.store),
			rego.UnsafeBuiltins(unsafeRegoFunctions),
		).PrepareForEval(ctx)
		unknownStats.prepNanos.Add(int64(time.Since(prepStart)))
		if err != nil {
			traceFailed(ctx, path, err)
			continue
		}
		kind := ruleOther
		if qid < len(queries) {
			var mod *ast.Module
			if qid < len(plans) {
				mod = plans[qid].mod
			}
			kind = q.ruleKindForQuery(&queries[qid], mod)
		}
		tctx := ctx
		if (singleDocCheck || traceLog) && qid < len(queries) {
			tctx = context.WithValue(ctx, ruleNameKey{}, queries[qid].Query)
		}
		kept, dropped, err := traceFindings(tctx, &pq, batch.payload, path, items, kind)
		if err != nil {
			if ctx.Err() != nil {
				return err
			}
			traceFailed(ctx, path, err)
			continue
		}
		unknownStats.dropped.Add(int64(dropped))
		unknownStats.kept.Add(int64(len(kept)))
		bindings[name] = kept
	}
	return nil
}

// traceFailed: tracing a rule failed (an error or a panic, not a cancelled
// scan). The rule keeps today's findings, unfiltered, so a tracer bug costs
// precision on one rule, never the rule's findings or the scan.
func traceFailed(ctx context.Context, path string, err error) {
	unknownStats.traceErrors.Add(1)
	contextLogger := logger.FromContext(ctx)
	contextLogger.Warn().Err(err).Str("rule", path).Msg("unknown-value tracing failed; keeping the rule's findings unfiltered")
}

// logUnknownStats logs the counters once per scan and resets them, and frees
// the per-payload marker cache, so a long-lived server keeps nothing across scans.
func logUnknownStats(ctx context.Context) {
	unknowns.StopProfile()
	unknowns.ResetCache()
	docMarkers.Clear()
	if !unknowns.Enabled {
		return
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Info().
		Str("event", "unknown_values").
		Int64("tracedEvals", unknownStats.tracedEvals.Swap(0)).
		Int64("tracedMs", unknownStats.tracedNanos.Swap(0)/int64(time.Millisecond)).
		Int64("findingsKept", unknownStats.kept.Swap(0)).
		Int64("findingsDropped", unknownStats.dropped.Swap(0)).
		Int64("reducedOK", unknownStats.reducedOK.Swap(0)).
		Int64("fullFallback", unknownStats.fullFallback.Swap(0)).
		Int64("traceErrors", unknownStats.traceErrors.Swap(0)).
		Int64("singleDocRules", unknownStats.singleDocRules.Swap(0)).
		Int64("cleanSkipped", unknownStats.cleanSkipped.Swap(0)).
		Int64("prepMs", unknownStats.prepNanos.Swap(0)/int64(time.Millisecond)).
		Int64("joinDirect", unknownStats.joinDirect.Swap(0)).
		Msg("unknown-value tracking")
}

// sameItem: the same finding value (Filter returns the items it was given).
func sameItem(a, b interface{}) bool {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Kind() == reflect.Map && vb.Kind() == reflect.Map {
		return va.Pointer() == vb.Pointer()
	}
	return reflect.DeepEqual(a, b)
}

// isTerraformDocument: the document comes from a Terraform file.
func isTerraformDocument(filesMap map[string]*model.FileMetadata, doc interface{}) bool {
	m, ok := doc.(map[string]interface{})
	if !ok {
		return false
	}
	id, _ := m["id"].(string)
	fm := filesMap[id]
	return fm != nil && fm.Platform == platformTerraform
}
