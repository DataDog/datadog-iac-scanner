/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
)

// scopedRulesCache retains the results rules of one rule set, as
// prepareScopedRules prepares them, for the next inspector of the process that
// sets UseRulesCache, as sharedPreparedQueryCache retains the legacy rules: a
// prepared query is immutable and safe to share. It is keyed by the names and
// code of the rules, the code and facts of their library, and whether a
// validator checks them, and assumes one validator per process. One entry
// bounds what it retains when the rules or the library change.
var scopedRulesCache struct {
	sync.Mutex
	key uint64
	set *preparedScopedRules
}

// preparedScopedRules is what prepareScopedRules returns for a rule set, with
// the rules and libraries it records as failed.
type preparedScopedRules struct {
	rules   []scopedRule
	batches []queryBatch
	table   facts.Table
	failed  map[string]error
}

// cachedScopedRules is prepareScopedRules, through scopedRulesCache when
// useCache is set. Each inspector gets the rules with its own metadata, and
// their frameworks read with its flags.
func cachedScopedRules(
	ctx context.Context, src source.QueriesSource, queries []model.QueryMetadata, rules []*ast.Module,
	validate ScopedValidator, flags featureflags.FlagEvaluator, numWorkers int, failed map[string]error, useCache bool,
) ([]scopedRule, []queryBatch, facts.Table) {
	if !useCache {
		return prepareScopedRules(ctx, src, queries, rules, validate, flags, numWorkers, failed)
	}
	lib, _, err := ScopedLibrary(ctx, src)
	if err != nil {
		return prepareScopedRules(ctx, src, queries, rules, validate, flags, numWorkers, failed)
	}
	fields := []string{lib.LibraryCode, lib.LibraryInputData, fmt.Sprint(validate.Validate != nil, validate.Facts != nil)}
	for i := range queries {
		fields = append(fields, queries[i].Query, queries[i].Content)
	}
	key := hashFields(fields...)

	scopedRulesCache.Lock()
	set := scopedRulesCache.set
	if scopedRulesCache.key != key {
		set = nil
	}
	scopedRulesCache.Unlock()
	if set == nil {
		set = &preparedScopedRules{failed: map[string]error{}}
		set.rules, set.batches, set.table = prepareScopedRules(ctx, src, queries, rules, validate, flags, numWorkers, set.failed)
		maps.Copy(failed, set.failed)
		// A canceled preparation fails rules that would load.
		if ctx.Err() == nil {
			scopedRulesCache.Lock()
			scopedRulesCache.key, scopedRulesCache.set = key, set
			scopedRulesCache.Unlock()
		}
		return set.rules, set.batches, set.table
	}
	maps.Copy(failed, set.failed)
	byName := make(map[string]model.QueryMetadata, len(queries))
	for i := range queries {
		byName[queries[i].Query] = queries[i]
	}
	loaded := slices.Clone(set.rules)
	for i := range loaded {
		loaded[i].query = byName[loaded[i].query.Query]
		loaded[i].frameworks = ruleFrameworks(ctx, loaded[i].query.Metadata, flags)
	}
	return loaded, set.batches, set.table
}
