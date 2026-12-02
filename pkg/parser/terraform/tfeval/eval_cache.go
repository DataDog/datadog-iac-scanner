/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"

	tffunctions "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	"github.com/zclconf/go-cty/cty"
)

func (e *Evaluator) ReleaseCaches() {
	e.ReleaseEvalCache()
	e.parseMu.Lock()
	e.dirCache = make(map[string]dirParse)
	e.parseMu.Unlock()
	e.funcFS = tffunctions.NewScanFS(e.fsys)
	e.viewFuncFS = make(map[string]*tffunctions.ScanFS)
}

// ReleaseEvalCache drops memoized module evaluations while keeping parsed HCL
// bodies. The key includes rootDir, so a later root does not reuse them, and
// each entry holds its subtree. The parse cache is keyed by directory alone
// and is kept.
func (e *Evaluator) ReleaseEvalCache() {
	e.cache = make(map[evalCacheKey]*evalCacheEntry)
	e.keyMemo = keyMemo{}
	e.contexts = nil
	e.ReleaseLocalMemo()
	e.localReads = nil
}

// ReleaseLocalMemo drops expression values shared across module instances.
func (e *Evaluator) ReleaseLocalMemo() {
	e.localMemo = nil
}

// LocalMemoSize, KeyMemoSize and EvalCacheSize report what a root left retained.
func (e *Evaluator) LocalMemoSize() int { return len(e.localMemo) }

// KeyMemoSize reports collections retained so their digests stay valid.
func (e *Evaluator) KeyMemoSize() int { return len(e.keyMemo.entries) }

// EvalCacheSize reports memoized module evaluations.
func (e *Evaluator) EvalCacheSize() int { return len(e.cache) }

func (e *Evaluator) reuseCachedEvaluation(
	ctx context.Context,
	key *evalCacheKey,
	inputsKeyOK bool,
	addr string,
	chain *callChain,
	visiting map[string]bool,
	allVisited *directorySet,
) (resources *resourceTree, outputs map[string]cty.Value, hit bool) {
	if !inputsKeyOK {
		return nil, nil, false
	}
	entry, ok := e.cache[*key]
	if !ok {
		return nil, nil, false
	}
	// A complete result from another ancestry must not bypass the same cycle
	// check a fresh traversal would apply to one of its descendants.
	if !entry.compatible(ctx, visiting) {
		return nil, nil, false
	}
	resources, outputs = e.restoreCachedEvaluation(entry, addr, chain, allVisited)
	return resources, outputs, true
}

func (e *Evaluator) restoreCachedEvaluation(
	entry *evalCacheEntry,
	addr string,
	chain *callChain,
	allVisited *directorySet,
) (resources *resourceTree, outputs map[string]cty.Value) {
	e.evaluation.effects.entered.include(entry.enteredIdentities)
	e.evaluation.effects.blocked.include(entry.blockedIdentities)
	allVisited.include(entry.visitedDirs)
	for _, stopped := range entry.stoppedDirs {
		e.evaluation.recordStop(stopped, e.notEvaluatedDirs)
	}
	rebased := chainRebaser{entry.baseChain: chain}
	e.appendInstances(entry.rebaseInstances(addr, chain, rebased))
	return entry.rebase(addr, chain), entry.outputs
}

func (e *Evaluator) cacheEvaluation(
	st *chainEvalState,
	resources *resourceTree,
	outputs map[string]cty.Value,
) {
	if len(st.effects.stops) == 0 && !st.inputsKeyOK {
		return
	}

	stoppedDirs := make([]string, 0, len(st.effects.stops))
	for stopped := range st.effects.stops {
		stoppedDirs = append(stoppedDirs, stopped)
	}
	instances := e.instances[st.instancesBefore:]
	entry := &evalCacheEntry{
		resources: resources, instances: instances[:len(instances):len(instances)], outputs: outputs,
		visitedDirs: st.subtreeVisited, stoppedDirs: stoppedDirs, baseAddr: st.addr, baseChain: st.chain,
	}
	e.instanceWatermark = max(e.instanceWatermark, len(e.instances))
	entry.enteredIdentities = st.effects.entered
	entry.blockedIdentities = st.effects.blocked
	if len(stoppedDirs) > 0 || entry.hasExternalStops() {
		e.evaluation.rememberPartial(st.cacheKey, st.inputs, entry)
		return
	}
	e.cache[*st.cacheKey] = entry
}
