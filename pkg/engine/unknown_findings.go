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
}

// traceFindings decides which findings read an unknown value. It traces the
// rule on only the documents its findings are in, and on the full input when
// the rule reasoned across documents there or did not reproduce a finding.
func traceFindings(ctx context.Context, pq *rego.PreparedEvalQuery, payload ast.Value, rulePath string,
	items []interface{}) ([]interface{}, int, error) {
	if reduced := unknowns.ReducedPayload(payload, items); reduced != nil {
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
	items, err := resultItems(results)
	if err != nil || len(items) == 0 || !needsUnknownPass(payload, true) {
		return results, nil
	}
	kept, dropped, err := traceFindings(ctx, pq, payload, "", items)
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
		pq, err := rego.New(
			rego.Query("result = "+path),
			rego.SetRegoVersion(ast.RegoV1),
			rego.Compiler(batch.compiler),
			rego.Store(batch.store),
			rego.UnsafeBuiltins(unsafeRegoFunctions),
		).PrepareForEval(ctx)
		if err != nil {
			traceFailed(ctx, path, err)
			continue
		}
		kept, dropped, err := traceFindings(ctx, &pq, batch.payload, path, items)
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
		Msg("unknown-value tracking")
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
