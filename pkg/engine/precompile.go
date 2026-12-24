/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/pkg/errors"
)

// PrecompiledQueries holds pre-parsed Rego libraries, base stores, and
// co-compiled queries produced once across a ruleset so repeated single-rule
// Inspector runs skip re-parsing and re-compiling shared libraries.
type PrecompiledQueries struct {
	loader     QueryLoader
	baseStores map[string]storage.Store
	baseHashes map[string]uint64
	byKey      map[uint64]*rego.PreparedEvalQuery
}

// PrecompileQueries loads shared Rego libraries once and co-compiles queries
// per platform in parallel. Queries that carry custom InputData or fail shared
// compilation are omitted and fall back to isolated compilation when inspected.
func PrecompileQueries(
	ctx context.Context,
	queries []model.QueryMetadata,
	libSource source.QueriesSource,
) (*PrecompiledQueries, error) {
	if len(queries) == 0 {
		return nil, nil
	}

	commonLibrary, err := libSource.GetQueryLibrary(ctx, "common")
	if err != nil {
		return nil, errors.Wrap(err, "failed to get library")
	}
	platformLibraries := getPlatformLibraries(ctx, libSource, queries)

	loader, err := prepareQueries(queries, commonLibrary, platformLibraries, precompileNoopTracker{})
	if err != nil {
		return nil, errors.Wrap(err, "failed to prepare queries")
	}

	baseInputData := loader.precomputeBaseInputData()
	baseStores := precomputeBaseStores(baseInputData)
	baseHashes := hashBaseInputData(baseInputData)

	byPlatform := make(map[string][]model.QueryMetadata)
	for i := range queries {
		byPlatform[queries[i].Platform] = append(byPlatform[queries[i].Platform], queries[i])
	}

	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		byKey = make(map[uint64]*rego.PreparedEvalQuery, len(queries))
	)
	for platform, platQueries := range byPlatform {
		// Copy the pre-parsed Common module per platform so concurrent OPA
		// compilers never mutate a shared AST.
		platLoader := loader
		if loader.parsedCommon != nil {
			platLoader.parsedCommon = loader.parsedCommon.Copy()
		}
		wg.Go(func() {
			prepared := platLoader.loadSharedQueries(ctx, platQueries, baseStores)
			libBase := loader.platformKeyBases[platform]
			dataHash := baseHashes[platform]
			mu.Lock()
			for idx, pq := range prepared {
				key := preparedCacheKey(&platQueries[idx], libBase, dataHash)
				byKey[key] = pq
			}
			mu.Unlock()
		})
	}
	wg.Wait()

	return &PrecompiledQueries{
		loader:     loader,
		baseStores: baseStores,
		baseHashes: baseHashes,
		byKey:      byKey,
	}, nil
}

func (p *PrecompiledQueries) coversPlatforms(queries []model.QueryMetadata) bool {
	if p == nil {
		return false
	}
	for i := range queries {
		if _, ok := p.loader.platformLibraries[queries[i].Platform]; !ok {
			return false
		}
	}
	return true
}

func (p *PrecompiledQueries) loaderForQueries(queries []model.QueryMetadata, tracker Tracker) QueryLoader {
	sum := 0
	for i := range queries {
		tracker.TrackQueryLoad(queries[i].Aggregation)
		sum += queries[i].Aggregation
	}
	loader := p.loader
	loader.QueriesMetadata = queries
	loader.querySum = sum
	return loader
}

func (p *PrecompiledQueries) lookupQueries(queries []model.QueryMetadata) map[int]*rego.PreparedEvalQuery {
	if p == nil || len(p.byKey) == 0 {
		return nil
	}
	var out map[int]*rego.PreparedEvalQuery
	for i := range queries {
		q := &queries[i]
		if !source.IsEmptyInputData(q.InputData) {
			continue
		}
		key := preparedCacheKey(q, p.loader.platformKeyBases[q.Platform], p.baseHashes[q.Platform])
		if pq, ok := p.byKey[key]; ok {
			if out == nil {
				out = make(map[int]*rego.PreparedEvalQuery, len(queries))
			}
			out[i] = pq
		}
	}
	return out
}

type precompileNoopTracker struct{}

func (precompileNoopTracker) TrackQueryLoad(int)      {}
func (precompileNoopTracker) TrackQueryExecuting(int) {}
func (precompileNoopTracker) TrackQueryExecution(int) {}
func (precompileNoopTracker) FailedDetectLine()       {}
func (precompileNoopTracker) FailedLineInfoDocument() {}
func (precompileNoopTracker) GetOutputLines() int     { return 0 }
