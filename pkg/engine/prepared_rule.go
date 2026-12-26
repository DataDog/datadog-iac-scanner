/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2026 Datadog, Inc.
 */
package engine

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
)

// RuleEvaluation reports one rule's unrounded timings from the scan's actual
// evaluation and finding-construction boundaries. Preparation is excluded.
// A prefiltered rule did no evaluation; Measured is false in that case.
type RuleEvaluation struct {
	Findings    []model.Vulnerability
	Evaluation  time.Duration
	Decode      time.Duration
	Measured    bool
	Prefiltered bool
}

// PreparedRule reuses a single rule's compiled query and the production scan's
// prepared payload. Each Evaluate call creates fresh query and virtual-cache
// state. Preparation records the time spent preparing this input and query.
// The inspector and input files must not be used or mutated until evaluation
// finishes. Evaluate calls are serialized; different prepared rules must use
// different inspectors.
type PreparedRule struct {
	Preparation time.Duration
	mu          sync.Mutex
	inspector   *Inspector
	input       *preparedInspection
	// units are the units of a results rule, with their payloads, which
	// Evaluate evaluates it on; input is nil then.
	units []*projectedUnit
}

type preparedInspection struct {
	files       map[string]*model.FileMetadata
	payloads    platformPayloads
	queries     []model.QueryMetadata
	stores      map[string]storage.Store
	hashes      map[string]uint64
	shared      map[int]*rego.PreparedEvalQuery
	routing     FindingRouter
	locator     FindingLocator
	occurrences DocumentOccurrenceIndex
	plans       []ruleExecPlan
	batches     []queryBatch
	// scoped holds the findings of the results rules, and scopedOnly means
	// there is nothing else to evaluate (prepareInspection).
	scoped     []model.Vulnerability
	scopedOnly bool
}

// PrepareRule prepares exactly one rule for repeatable measurements through the
// scan's payload preparation, prefiltering, query evaluation and finding decode.
// Coverage, inventory and destructive file-release options are unsupported:
// they either change evaluation cost or make input reuse unsafe. Use Inspect
// for those modes. Preparation failures are returned before any sample is run.
func (c *Inspector) PrepareRule(
	ctx context.Context, files model.FileMetadatas, platforms []string,
) (*PreparedRule, error) {
	start := time.Now()
	if len(c.getQueriesByPlat(platforms))+len(c.scopedRules) != 1 {
		return nil, fmt.Errorf("PrepareRule requires exactly one selected rule")
	}
	if c.enableCoverageReport || c.inventory != nil || c.releaseDocumentsAfterPayload || c.releasePostEvalData {
		return nil, fmt.Errorf("PrepareRule does not support coverage, inventory or file release")
	}
	if len(c.scopedRules) == 1 {
		return c.prepareResultsRule(ctx, files, start)
	}
	// The results rules are not the rule it prepares.
	prepared, err := c.prepareInspection(ctx, "", files, platforms, false)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prepared.shared = maps.Clone(prepared.shared)
	if prepared.shared == nil {
		prepared.shared = make(map[int]*rego.PreparedEvalQuery)
	}
	if _, ok := prepared.shared[0]; !ok && (len(prepared.plans) == 0 || !prepared.plans[0].skip) {
		query, err := c.QueryLoader.LoadQuery(ctx, &prepared.queries[0], prepared.stores, prepared.hashes, c.useRulesCache)
		if err != nil {
			return nil, err
		}
		prepared.shared[0] = query
	}
	return &PreparedRule{Preparation: time.Since(start), inspector: c, input: prepared}, nil
}

// prepareResultsRule is PrepareRule of the one results rule of c: it decodes
// the units of files, plans and root modules, and builds their payloads once.
func (c *Inspector) prepareResultsRule(ctx context.Context, files model.FileMetadatas, start time.Time) (*PreparedRule, error) {
	var mu sync.Mutex
	var units []*scopedUnit
	c.collectUnits = func(su *scopedUnit) {
		mu.Lock()
		defer mu.Unlock()
		units = append(units, su)
	}
	defer func() { c.collectUnits = nil }()
	// No legacy rule reads the documents: the units alone are prepared.
	roots := c.newScopedRoots(files, nil)
	_, plans := c.inspectPlanUnits(ctx, "", files, c.planRoots(roots))
	c.inspectScopedConfigs(ctx, "", roots, nil, plans)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, err := range c.GetFailedQueries() {
		return nil, err
	}
	p := &PreparedRule{inspector: c}
	for _, su := range units {
		pu, ok := c.projectUnit(su)
		if !ok {
			return nil, fmt.Errorf("could not build the payload of %s", su.name)
		}
		p.units = append(p.units, pu)
	}
	p.Preparation = time.Since(start)
	return p, nil
}

// evaluateResultsRule is Evaluate of a results rule: its evaluation on each
// unit, then the findings it gives there.
func (p *PreparedRule) evaluateResultsRule(ctx context.Context) (RuleEvaluation, error) {
	c := p.inspector
	timing := RuleEvaluation{Measured: true}
	for _, pu := range p.units {
		clear(pu.su.failures)
		start := time.Now()
		found := c.evalUnitRules(ctx, pu)
		timing.Evaluation += time.Since(start)
		start = time.Now()
		vulns := c.unitFindings(ctx, "benchmark", pu, found)
		timing.Decode += time.Since(start)
		timing.Findings = append(timing.Findings, vulns...)
		if err := ctx.Err(); err != nil {
			return timing, err
		}
		for _, err := range pu.su.failures {
			if err != nil {
				return timing, err
			}
		}
	}
	return timing, nil
}

// Evaluate runs the prepared rule with fresh per-query state and reports even
// zero-finding timings. Cancellation and finding-builder errors are returned,
// never represented as a successful zero-duration sample.
func (p *PreparedRule) Evaluate(ctx context.Context) (RuleEvaluation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RuleEvaluation{}, err
	}
	c, input := p.inspector, p.input
	c.failedQueriesMu.Lock()
	clear(c.failedQueries)
	c.failedQueriesMu.Unlock()
	if input == nil {
		return p.evaluateResultsRule(ctx)
	}
	var plan *ruleExecPlan
	if len(input.plans) > 0 {
		plan = &input.plans[0]
	}
	result := c.evalQuery(ctx, "benchmark", input.files, input.payloads, input.queries, 0,
		input.stores, input.hashes, input.shared, input.routing, input.locator, input.occurrences, plan)
	timing := result.timing
	timing.Findings = result.vulnerabilities
	if result.err != nil {
		return timing, result.err
	}
	if err := ctx.Err(); err != nil {
		return timing, err
	}
	for _, err := range c.GetFailedQueries() {
		return timing, err
	}
	if !timing.Measured && !timing.Prefiltered {
		return timing, fmt.Errorf("rule produced no evaluation timing")
	}
	return timing, nil
}
