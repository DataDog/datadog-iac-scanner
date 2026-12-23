/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/project"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

// ScopedValidator checks the results rules and the library they import against
// the scoped contract. A rule or library with a problem is not loaded.
type ScopedValidator struct {
	// Validate returns the problems of content, a results rule that imports
	// the library whose code is policy ("" for none), or a library results
	// rules import when library is set.
	Validate func(ctx context.Context, content, policy string, library bool) []string
	// Facts returns the problems of content, a results rule that imports the
	// library whose code is policy, against table, the facts of that library:
	// the reads the facts say are never true. It runs when the library has
	// facts.
	Facts func(ctx context.Context, content, policy string, table facts.Table) []string
}

// scopedRule is a results rule, compiled once with the scoped libraries, and
// the frameworks of its findings, read once from its metadata as main reads a
// rule's (QueryContext.queryFrameworks). Neither is changed after
// NewInspector, so every unit and worker evaluates the same query.
type scopedRule struct {
	query      model.QueryMetadata
	prepared   rego.PreparedEvalQuery
	frameworks []model.Framework
}

// splitScopedQueries separates the rules that declare the scoped contract, and
// returns the module of each, parsed once for its compile. They are taken out
// before the legacy platform, resource-type and document filters run, which
// read input.document and would drop them.
func splitScopedQueries(queries []model.QueryMetadata) (legacy, scoped []model.QueryMetadata, mods []*ast.Module) {
	for i := range queries {
		q := &queries[i]
		if strings.Contains(q.Content, scopedRuleHead) {
			mod, err := ast.ParseModuleWithOpts(q.Query, q.Content, ast.ParserOptions{RegoVersion: ast.RegoV1})
			// A rule that does not parse stays legacy, whose loader reports it.
			if err == nil && IsScopedRule(mod) {
				scoped, mods = append(scoped, *q), append(mods, mod)
				continue
			}
		}
		legacy = append(legacy, *q)
	}
	return legacy, scoped, mods
}

// prepareScopedRules validates and compiles the results rules queries, parsed
// in rules (compileScopedRules), and reads the frameworks of each with flags. A library or a rule that fails validation or
// compilation is recorded in failed, under the library's or rule's name, and
// left out; the others still run. It returns the rules that loaded and the
// batches that evaluate them, by their index in rules: each rule is in one,
// those of no batch of compileScopedRules alone in a batch with no query. It
// returns as well the facts of the library, which the decoder of the root
// modules applies (facts.Parse): a library whose facts do not parse fails
// every rule, which would read the root modules without them.
func prepareScopedRules(
	ctx context.Context, src source.QueriesSource, queries []model.QueryMetadata, rules []*ast.Module,
	validate ScopedValidator, flags featureflags.FlagEvaluator, numWorkers int, failed map[string]error,
) ([]scopedRule, []queryBatch, facts.Table) {
	libs, table, libErr := loadScopedLibrary(ctx, src, validate, failed)
	// The rules are validated with the library they compile with, whose
	// constants and functions the checks of their reads follow.
	policy := ""
	if len(libs) > 0 {
		policy = libs[0]
	}
	mods, err := ScopedModules(libs)
	errs := make([]error, len(queries))
	prepared := make([]*rego.PreparedEvalQuery, len(queries))
	var batches []queryBatch
	if err = cmp.Or(libErr, err); err != nil {
		for i := range errs {
			errs[i] = err
		}
	} else {
		_ = utils.ForEach(ctx, queries, utils.PoolOptions{Workers: numWorkers, CPUBound: true},
			func(ctx context.Context, q model.QueryMetadata, i int) error {
				errs[i] = validated(ctx, validate, q.Content, policy, false)
				if errs[i] == nil && len(table) > 0 {
					errs[i] = validatedFacts(ctx, validate, q.Content, policy, table)
				}
				return nil
			})
		batches = compileScopedRules(ctx, queries, rules, mods, numWorkers, errs, prepared)
	}
	var loaded []scopedRule
	index := make([]int, len(queries))
	for i := range queries {
		index[i] = len(loaded)
		if errs[i] != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Error().Err(errs[i]).Msgf("results rule %s is not loaded", queries[i].Query)
			failed[queries[i].Query] = errs[i]
			continue
		}
		loaded = append(loaded, scopedRule{
			query: queries[i], prepared: *prepared[i], frameworks: ruleFrameworks(ctx, queries[i].Metadata, flags),
		})
	}
	batched := make([]bool, len(loaded))
	for b := range batches {
		for k, i := range batches[b].queryIDs {
			batches[b].queryIDs[k] = index[i]
			batched[index[i]] = true
		}
	}
	for i := range loaded {
		if !batched[i] {
			batches = append(batches, queryBatch{queryIDs: []int{i}})
		}
	}
	return loaded, batches, table
}

// loadScopedLibrary fetches the library of src results rules import
// (ScopedLibrary), validates its code and parses its facts. It returns its
// code, none when it has none or fails validation, and its facts, with the
// error of facts that do not parse, which fails every rule. A failure is
// recorded in failed under the library's name: a fetch that fails for
// another reason than the library being absent leaves the rules to run
// without it, those that import it failing to compile, each with its own
// error.
func loadScopedLibrary(
	ctx context.Context, src source.QueriesSource, validate ScopedValidator, failed map[string]error,
) (libs []string, table facts.Table, libErr error) {
	contextLogger := logger.FromContext(ctx)
	lib, ok, fetchErr := ScopedLibrary(ctx, src)
	if fetchErr != nil {
		contextLogger.Error().Err(fetchErr).Msgf("library %s is not loaded", PolicyLibrary)
		failed[PolicyLibrary] = fetchErr
	}
	if !ok {
		return nil, nil, nil
	}
	// A library of facts and no code has nothing to validate or compile.
	if lib.LibraryCode != "" {
		if problems := validated(ctx, validate, lib.LibraryCode, "", true); problems != nil {
			contextLogger.Error().Err(problems).Msgf("library %s is not loaded", PolicyLibrary)
			failed[PolicyLibrary] = problems
		} else {
			libs = append(libs, lib.LibraryCode)
		}
	}
	// The facts are input data the engine reads alone: no evaluation is
	// given the library's input data.
	if table, libErr = facts.Parse([]byte(cmp.Or(lib.LibraryInputData, "{}"))); libErr != nil {
		libErr = fmt.Errorf("library %s: %w", PolicyLibrary, libErr)
		contextLogger.Error().Err(libErr).Msg("no results rule is loaded")
		failed[PolicyLibrary] = errors.Join(failed[PolicyLibrary], libErr)
	}
	return libs, table, libErr
}

// validated runs validate, when the scan has one, and joins its problems. A
// panic of the validator is the error of that rule or library alone: the scan
// goes on with the others.
func validated(ctx context.Context, validate ScopedValidator, content, policy string, library bool) (err error) {
	if validate.Validate == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			err = panicked("validating", r)
		}
	}()
	if problems := validate.Validate(ctx, content, policy, library); len(problems) > 0 {
		return fmt.Errorf("the scoped contract: %s", strings.Join(problems, "; "))
	}
	return nil
}

// validatedFacts runs the facts check of validate, when the scan has one, as
// validated runs its Validate.
func validatedFacts(ctx context.Context, validate ScopedValidator, content, policy string, table facts.Table) (err error) {
	if validate.Facts == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			err = panicked("validating against the facts", r)
		}
	}()
	if problems := validate.Facts(ctx, content, policy, table); len(problems) > 0 {
		return fmt.Errorf("the scoped contract: %s", strings.Join(problems, "; "))
	}
	return nil
}

// panicked is the error of a panic r, recovered while doing something to a
// rule: a rule that makes the validator or the compiler panic fails alone.
func panicked(doing string, r any) error {
	return fmt.Errorf("%s panicked: %v", doing, r)
}

// scopedFinding is an item a results rule returned: the instance its id names,
// the path of its payload the finding is on, and the fix it proposes there,
// nil for none.
type scopedFinding struct {
	rule *scopedRule
	inst *unit.Instance
	path []any
	fix  any
}

// scopedUnit is a unit the results rules run on, and where its instances are
// written.
type scopedUnit struct {
	// name is the plan file or the root module directory; errors of the unit
	// are recorded under "unit <name>".
	name string
	u    *unit.Unit
	// root is the root module directory (of a merged plan, the one it merges
	// with), and source what the unit was decoded from.
	root   string
	source string
	// locate returns the file and the line of each target.
	locate func(targets []plan.Target) ([]place, error)
	// fix returns the fix of a finding reported in file, or why the unit has
	// none: a plan is not the source of a fix, so a plan's unit has no fix.
	fix func(f *scopedFinding, file *model.FileMetadata) (*model.SarifFix, error)
	// serial evaluates the batches of the unit one after the other on the
	// goroutine of the unit, which the caller sets when other units keep the
	// workers busy: a batch's goroutine grows its stack to the depth of an
	// evaluation, the unit's has once for the first.
	serial bool
	// failures holds the error of each results rule on the unit, by its index
	// in scopedRules, which the caller records (recordRuleFailures) in the
	// order of the units: the root modules of a scan are inspected at once,
	// and a rule keeps the error of the first unit it failed on.
	failures []error
	// calls holds the resource of each instance a module call declares, nil
	// for a plan read alone, whose findings stay in it, and router routes the
	// findings on them to the root calls and applies the scan's filters.
	calls  map[*unit.Instance]*tfeval.ResolvedResource
	router ModuleCallRouter
	// finish, when set, completes the finding v of f on the unit.
	finish func(f *scopedFinding, v *model.Vulnerability)
}

// place is where a target is written: a file and a line of it.
type place struct {
	file *model.FileMetadata
	line int
}

// inspectPlanUnits evaluates the results rules on each Terraform plan of files,
// one unit at a time, and lists the plan's resources in the inventory. It
// returns the findings and the number of plans. With no results rule loaded it
// decodes no plan, as main does not: the plan rows of the inventory come with
// the contract. A plan made from one of roots is merged with it (mergeRoot).
func (c *Inspector) inspectPlanUnits(
	ctx context.Context, scanID string, files model.FileMetadatas, roots *scopedRoots,
) (vulns []model.Vulnerability, plans int) {
	if len(c.scopedQueries) == 0 {
		return nil, 0
	}
	seen := map[string]bool{}
	// The units of the roots decoded for the plans, by planHCLRootKey.
	decoded := map[string]*decodedRoot{}
	for _, file := range files {
		if file.Kind != model.KindTerraformPlan || seen[file.FilePath] || ctx.Err() != nil {
			continue
		}
		seen[file.FilePath] = true
		if len(c.scopedRules) > 0 {
			vulns = append(vulns, c.inspectPlanUnit(ctx, scanID, file, roots, decoded)...)
		}
	}
	return vulns, len(seen)
}

// TrackScopedRules counts the results rules as executing, and as executed
// those that loaded and failed on no unit, so the scan's count of rules that
// failed to execute has the others. When a unit could not be inspected, no
// results rule ran on it, so none counts as executed. It counts nothing when no
// Inspect call inspected a plan or a root module.
//
// It is called once, after every Inspect call of the scan: the parsers of a
// scan inspect their files one call each, and the results rules run on the
// units of all of them, so a count per call would count each rule once per
// parser, and a rule could count as executed before it failed on a unit of a
// later call.
//
// The signal is per scan, not per unit: a failed unit fails every rule on it
// alike, so no count can say a rule ran on some plans and not on the others.
// Which unit failed is in its error, under "unit <path>", and in its gap.
func (c *Inspector) TrackScopedRules() {
	c.failedQueriesMu.Lock()
	defer c.failedQueriesMu.Unlock()
	if !c.scopedRan {
		return
	}
	c.scopedRan = false
	for i := range c.scopedQueries {
		q := &c.scopedQueries[i]
		c.tracker.TrackQueryExecuting(q.Aggregation)
		if _, failed := c.failedQueries[q.Query]; !failed && !c.unitFailed {
			c.tracker.TrackQueryExecution(q.Aggregation)
		}
	}
}

// inspectPlanUnit decodes one plan, evaluates every results rule on its payload
// and returns the findings at their lines: those of the plan, or of the
// configuration for an instance the root module of the plan gave its Origin
// (mergeRoot), whose units decoded holds. A finding on a merged instance is
// the finding the root gives on it: routed to the module call reaching it as
// the root's are, and with its identity, so that the two merge
// (model.MergeDuplicates). A finding that stays on the plan is named as main
// names a resource of a plan, by its module path, name and key. Each carries
// the change action of its instance. The inventory lists the instances of the
// plan, at their lines of the plan, before the merge. The unit, its payload
// and its index are local, so they are released when it returns. A panic
// anywhere in it drops the unit's findings and fails the unit; the scan goes
// on with the next.
func (c *Inspector) inspectPlanUnit(
	ctx context.Context, scanID string, file *model.FileMetadata, roots *scopedRoots, decoded map[string]*decodedRoot,
) (vulns []model.Vulnerability) {
	defer c.recoverUnit(ctx, "the plan", file.FilePath, &vulns)
	failures := make([]error, len(c.scopedRules))
	defer c.recordRuleFailures(failures)
	data := []byte(file.OriginalData)
	// A plan that fails to decode, such as one of a format_version the
	// decoder refuses, gives a unit with a gap for every type, and an error of
	// the scan. The inventory is still written: like main, which lists nothing
	// of a plan, it has no row of that file.
	u, root, err := decodePlan(data)
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Err(err).Msgf("could not decode the plan %s", file.FilePath)
		c.recordUnitFailure(file.FilePath, err)
		u, root = wholeGap(), nil
	}
	su := &scopedUnit{
		name: file.FilePath, u: u,
		root: filepath.Dir(file.FilePath), source: model.TerraformSourceTFPlan, failures: failures,
		locate: func(targets []plan.Target) ([]place, error) {
			places := make([]place, len(targets))
			var inPlan []plan.Target
			var at []int
			for i, t := range targets {
				if merged(t.Instance) {
					places[i] = configPlace(roots.byPath, config.Locate(t.Instance, t.Path))
					continue
				}
				inPlan, at = append(inPlan, t), append(at, i)
			}
			lines, err := plan.Lines(data, inPlan)
			for k, line := range lines {
				places[at[k]] = place{file: file, line: line}
			}
			return places, err
		},
	}
	c.inventoryUnit(ctx, su)
	planPath, err := c.fsys.Abs(file.FilePath)
	if err != nil {
		planPath = filepath.Clean(file.FilePath)
	}
	// A plan read alone has no calls, but its findings are still filtered as
	// a legacy plan finding is.
	roots.find(ctx, c)
	su.router = roots.router
	// A merged plan's resources are those of the root module it merges with,
	// as main's plan mapping resolves them (planmap.PlanScope.RootDir).
	if calls, dir, ok := c.mergeRoot(ctx, planPath, su.u, root, roots, decoded); ok {
		su.calls, su.root = calls, dir
	}
	// The change of each address of the plan, as main reads it
	// (jsonParser.ReadPlanChanges): the change of its current object, of a
	// deposed one when it has no other.
	read, ok := jsonParser.ReadPlanChanges(data)
	if !ok {
		// The plan decoded, so its findings stand: they lack the change action.
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Msgf("could not read the resource changes of plan %s", file.FilePath)
	}
	changes := make(map[string]jsonParser.PlanChange, len(read))
	for _, ch := range read {
		if _, listed := changes[ch.Address]; !listed || ch.Deposed == "" {
			changes[ch.Address] = ch
		}
	}
	su.finish = func(f *scopedFinding, v *model.Vulnerability) {
		change := changes[f.inst.Addr.String()]
		v.ChangeAction, v.ChangeImporting = change.Action, change.Importing
		if !merged(f.inst) {
			v.ResourceName = jsonParser.FormatResourceKeyWithIndex(
				strings.TrimPrefix(f.inst.Addr.ModulePath()+"."+f.inst.Addr.Name, "."), keyIndex(f.inst.Addr.Key))
		}
	}
	return c.evaluateUnit(ctx, scanID, su)
}

// merged reports whether inst, an instance of a plan, took its Origin from the
// root module of the plan (plan.Merge).
func merged(inst *unit.Instance) bool {
	return inst.Origin.Range.Filename != ""
}

// keyIndex is the key k of an instance as a plan writes its index: a number
// or a string, nil for none.
func keyIndex(k *cty.Value) any {
	switch {
	case k == nil || !k.IsKnown() || k.IsNull():
		return nil
	case k.Type() == cty.Number:
		f, _ := k.AsBigFloat().Float64()
		return f
	case k.Type() == cty.String:
		return k.AsString()
	}
	return nil
}

// recoverUnit, deferred, turns a panic in the inspection of the unit name, of
// the kind what, into a failure of the unit with no findings.
func (c *Inspector) recoverUnit(ctx context.Context, what, name string, vulns *[]model.Vulnerability) {
	if r := recover(); r != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Interface("panic", r).Msgf("recovered from panic while inspecting %s %s", what, name)
		// An error of the scan, and an inventory that may miss the unit's
		// resources, since the panic may have come before they were listed
		// or after some were.
		c.recordUnitFailure(name, fmt.Errorf("panic while inspecting %s: %v", what, r))
		if c.inventory != nil {
			c.inventory.Fail(inventory.FailureDocumentsPanic)
		}
		*vulns = nil
	}
}

// evaluateUnit evaluates every results rule on the payload of su and returns
// the findings at their lines. Its callers call it only with results rules
// loaded.
func (c *Inspector) evaluateUnit(ctx context.Context, scanID string, su *scopedUnit) []model.Vulnerability {
	if c.collectUnits != nil {
		c.collectUnits(su)
		return nil
	}
	pu, ok := c.projectUnit(su)
	if !ok {
		return nil
	}
	return c.unitFindings(ctx, scanID, pu, c.evalUnitRules(ctx, pu))
}

// projectedUnit is a unit with its payload and its instances by address.
type projectedUnit struct {
	su    *scopedUnit
	input ast.Value
	byID  map[string]*unit.Instance
}

// projectUnit builds the payload of su, or records why it could not.
func (c *Inspector) projectUnit(su *scopedUnit) (*projectedUnit, bool) {
	input, err := projectValue(su.u)
	if err != nil {
		c.recordUnitFailure(su.name, err)
		return nil, false
	}
	byID := make(map[string]*unit.Instance, len(su.u.Instances))
	for _, inst := range su.u.Instances {
		byID[inst.Addr.String()] = inst
	}
	return &projectedUnit{su: su, input: input, byID: byID}, true
}

// evalUnitRules evaluates the results rules on pu, by the rule's index.
func (c *Inspector) evalUnitRules(ctx context.Context, pu *projectedUnit) [][]scopedFinding {
	su := pu.su
	found := make([][]scopedFinding, len(c.scopedRules))
	if su.serial {
		_ = utils.CPUBound(ctx, func() error {
			for i := range c.scopedBatches {
				c.evalScopedBatch(ctx, &c.scopedBatches[i], pu.input, pu.byID, found, su.failures)
			}
			return nil
		})
	} else {
		_ = utils.ForEach(ctx, c.scopedBatches, utils.PoolOptions{Workers: c.numWorkers, CPUBound: true},
			func(ctx context.Context, b queryBatch, _ int) error {
				c.evalScopedBatch(ctx, &b, pu.input, pu.byID, found, su.failures)
				return nil
			})
	}
	return found
}

// unitFindings builds the vulnerabilities of found, the findings of the
// results rules on pu.
func (c *Inspector) unitFindings(ctx context.Context, scanID string, pu *projectedUnit, found [][]scopedFinding) []model.Vulnerability {
	su := pu.su
	var findings []scopedFinding
	var targets []plan.Target
	for _, fs := range found {
		for _, f := range fs {
			findings = append(findings, f)
			targets = append(targets, plan.Target{Instance: f.inst, Path: f.path})
		}
	}
	places, err := su.locate(targets)
	if err != nil {
		c.recordUnitFailure(su.name, err)
		return nil
	}
	vulns := make([]model.Vulnerability, 0, len(findings))
	var resources []*tfeval.ResolvedResource
	for i := range findings {
		file := places[i].file
		v := c.scopedVulnerability(ctx, scanID, file, &findings[i], max(places[i].line, 1), su.source)
		v.ResourceOccurrences = scopedOccurrences(su.root, file, findings[i].inst)
		if su.finish != nil {
			su.finish(&findings[i], &v)
		}
		if c.droppedByPathFilters(ctx, file, &v) || droppedInSource(ctx, file, &v) {
			continue
		}
		attachFix(ctx, su, &findings[i], file, &v)
		vulns = append(vulns, v)
		if su.router != nil {
			resources = append(resources, su.calls[findings[i].inst])
		}
	}
	if su.router != nil {
		// A finding in a module is reported at the root call reaching it, as
		// a legacy rule's is.
		vulns = su.router.Route(ctx, c.ruleConfigs, vulns, resources)
	}
	return vulns
}

// attachFix sets the fix of v, the finding of f in file, when f proposes one
// and su renders it; a fix su cannot render leaves v without one.
func attachFix(ctx context.Context, su *scopedUnit, f *scopedFinding, file *model.FileMetadata, v *model.Vulnerability) {
	if f.fix == nil || su.fix == nil {
		return
	}
	fix, err := su.fix(f, file)
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Info().Err(err).Msgf("the fix of %s on %s", f.rule.query.Query, v.SearchKey)
	}
	v.Fix = fix
}

// droppedInSource applies the scanner's comments in file to v, as the legacy
// path does to its findings (sourceComments, suppressDisabledInFile,
// suppressByIgnoreLines): a file with the whole-file ignore drops v, which it
// reports, the file's disable directive suppresses it, and so does an
// ignore-line or ignore-block comment over its line. Main leaves a file of its
// own whole-file ignore out of its payload (model.FileMetadatas.Combine); a
// unit decodes every file of its root module, so a finding there is dropped
// here.
func droppedInSource(ctx context.Context, file *model.FileMetadata, v *model.Vulnerability) bool {
	commands, ignoreLines, dropped := sourceComments(ctx, file, v)
	if _, ignored := commands["ignore"]; ignored && !dropped {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Dropping finding in ignored file %s", v.FileName)
		return true
	}
	if dropped {
		return true
	}
	suppressDisabledInFile(ctx, file, commands, v)
	suppressByIgnoreLines(ctx, v, ignoreLines)
	return false
}

// wholeGap is the unit of a plan or root module that could not be decoded:
// every type is a gap.
func wholeGap() *unit.Unit {
	return &unit.Unit{Gaps: unit.Gaps{Types: map[string]bool{"*": true}}}
}

// decodePlan is plan.DecodeRoot and projectValue project.Value; tests replace
// them to plant a panic.
var (
	decodePlan   = plan.DecodeRoot
	projectValue = project.Value
)

// evalScopedBatch evaluates the rules of b, by their index in scopedRules, on a
// unit's input and sets the findings and the failure of each in found and
// failures, by its index. A batch that errs, panics or is undefined evaluates
// each of its rules alone, so each has its own findings and error.
func (c *Inspector) evalScopedBatch(
	ctx context.Context, b *queryBatch, input ast.Value, byID map[string]*unit.Instance,
	found [][]scopedFinding, failures []error,
) {
	if b.prepared != nil {
		if rs, _, err := evalBatchSafely(ctx, queryBatch{prepared: b.prepared, payload: input}); err == nil && len(rs) == 1 {
			for k, i := range b.queryIDs {
				results := rego.ResultSet{{Bindings: rego.Vars{"result": rs[0].Bindings[batchVar(k)]}}}
				found[i], failures[i] = scopedFindings(&c.scopedRules[i], results, byID)
			}
			return
		}
	}
	for _, i := range b.queryIDs {
		r := &c.scopedRules[i]
		rs, _, err := evalBatchSafely(ctx, queryBatch{prepared: &r.prepared, payload: input})
		if err != nil {
			found[i], failures[i] = nil, err
			continue
		}
		found[i], failures[i] = scopedFindings(r, rs, byID)
	}
}

// scopedFindings returns the findings of the results rs of r on a unit and the
// rule's failure: the first item that names no instance of the unit.
func scopedFindings(r *scopedRule, rs rego.ResultSet, byID map[string]*unit.Instance) (findings []scopedFinding, failure error) {
	items, err := resultItems(rs)
	if errors.Is(err, ErrNoResult) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		m, _ := item.(map[string]any)
		id, _ := m["id"].(string)
		inst := byID[id]
		// A path is an array, [] for the resource itself: null says nowhere.
		path, isPath := m["path"].([]any)
		if inst == nil || !isPath {
			if failure == nil {
				failure = fmt.Errorf("%w: %v is not the format of a resource of the unit", ErrInvalidResult, item)
			}
			continue
		}
		findings = append(findings, scopedFinding{rule: r, inst: inst, path: path, fix: m["remediation"]})
	}
	return findings, failure
}

// recordRuleFailures records the failure of each results rule, by its index in
// scopedRules, of one unit.
func (c *Inspector) recordRuleFailures(failures []error) {
	for i, err := range failures {
		if err != nil {
			c.recordFailure(c.scopedRules[i].query.Query, err)
		}
	}
}

// recordUnitFailure records an error of the unit name, the path of its plan or
// root module, under "unit <name>", and that a unit failed.
func (c *Inspector) recordUnitFailure(name string, err error) {
	c.recordFailure("unit "+name, err)
	c.failedQueriesMu.Lock()
	defer c.failedQueriesMu.Unlock()
	c.unitFailed = true
}

// recordFailure keeps the first error of name.
func (c *Inspector) recordFailure(name string, err error) {
	c.failedQueriesMu.Lock()
	defer c.failedQueriesMu.Unlock()
	if _, ok := c.failedQueries[name]; !ok {
		c.failedQueries[name] = err
	}
}

// findingPlatform is the platform of a Terraform finding as a legacy rule's
// metadata names it, which the identity of a finding reads: the call chain of a
// finding in a module tells its callers apart only on that platform
// (model.FindingIdentity).
const findingPlatform = "Terraform"

// scopedVulnerability builds the finding of f on line of file, of the unit
// decoded from tfSource. Its rule's metadata names it as main's vulnerability
// builder reads a legacy rule's, with the same defaults.
func (c *Inspector) scopedVulnerability(
	ctx context.Context, scanID string, file *model.FileMetadata, f *scopedFinding, line int, tfSource string,
) model.Vulnerability {
	q := &f.rule.query
	log := logger.FromContext(ctx)
	metaOr := func(key, def string) string {
		return getStringFromMap(ctx, key, def, "", q.Metadata, &log)
	}
	meta := func(key string) string {
		s, _ := q.Metadata[key].(string)
		return s
	}
	queryID, legacyQueryID, legacyQueryIDs := queryIDsFromMetadata(ctx, q)
	if legacyQueryID == DefaultQueryID {
		legacyQueryID = ""
	}
	typ := scopedResourceType(&f.inst.Addr)
	located := lineAlone(line)
	if tfSource == model.TerraformSourceHCL {
		// The location of line in file, as main's detector gives the
		// line a legacy rule's search key detects (detector.DetectLine.LocateLine), so
		// that a results finding has the same SARIF region as a legacy one: in HCL the
		// block holding the line, and the point at which its fix goes, which for a
		// block header, where the finding on a missing attribute is, is the end of the
		// block; in JSON the line. A file its detector does not hold has the line
		// alone.
		// Only the findings of a root module are located so: a plan's are on lines of
		// the plan, or, merged with its root, of files the parser of another service
		// holds, which may release their content meanwhile (model.FileMetadata
		// ReleasePostEvalData); a merged finding is reported as the finding of the root
		// it merges with (model.MergeDuplicates), at the root's location.
		if got, ok := c.detector.LocateLine(ctx, file, line); ok && got.Line == line {
			located = got
		}
	}
	return model.Vulnerability{
		ScanID:                scanID,
		FileID:                file.ID,
		FileName:              file.FilePath,
		QueryName:             metaOr("queryName", DefaultQueryName),
		QueryID:               queryID,
		DefaultRuleID:         meta("defaultRuleId"),
		LegacyQueryID:         legacyQueryID,
		LegacyQueryIDs:        legacyQueryIDs,
		Experimental:          getBoolFromMap(ctx, "experimental", DefaultExperimental, "", q.Metadata, &log),
		QueryURI:              metaOr("descriptionUrl", DefaultQueryURI),
		Category:              meta("category"),
		Description:           meta("descriptionText"),
		DescriptionID:         metaOr("descriptionID", DefaultQueryDescriptionID),
		Severity:              getSeverity(strings.ToUpper(meta("severity"))),
		Platform:              findingPlatform,
		CWE:                   meta("cwe"),
		CloudProvider:         meta("cloudProvider"),
		Line:                  line,
		VulnerabilityLocation: located.VulnerablilityLocation,
		RemediationLocation:   located.RemediationLocation,
		BlockLocation:         located.BlockLocation,
		VulnLines:             located.VulnLines,
		LineWithVulnerability: located.LineWithVulnerability,
		ResourceSource:        located.ResourceSource,
		FileSource:            located.FileSource,
		ResourceType:          typ,
		ResourceName:          f.inst.Addr.Name,
		SearchKey:             scopedSearchKey(f.inst, f.path),
		TerraformSource:       tfSource,
		Frameworks:            f.rule.frameworks,
	}
}

// scopedResourceType is the resource type of a finding on the instance at
// addr, as a legacy rule's finding names it, which its fingerprint reads: a
// data source's type with "data.", and a declaration's kind alone, variable,
// output or module, without the "terraform." of its pseudo type.
func scopedResourceType(addr *unit.Addr) string {
	switch {
	case addr.Mode == unit.Data:
		return "data." + addr.Type
	case addr.Declaration():
		return strings.TrimPrefix(addr.Type, "terraform.")
	}
	return addr.Type
}

// scopedOccurrences is the resource a finding on inst in file stands for, of
// the root module root, which the resource filters of the router match: none
// for a declaration, which is no resource, as for a legacy finding on one. A
// representative's address leaves out its unknown keys and is incomplete, as
// main's address of an instance with unknown keys
// (tfeval.ResolvedResource.PartialAddress), so that a filter matches it by its
// declaration alone. It is no row of the inventory, so it links no finding to
// one.
func scopedOccurrences(root string, file *model.FileMetadata, inst *unit.Instance) []*model.ResourceOccurrence {
	if inst.Addr.Declaration() {
		return nil
	}
	known := func(k *cty.Value) *cty.Value {
		if k != nil && !k.IsKnown() {
			return nil
		}
		return k
	}
	addr := inst.Addr
	addr.Module = make([]unit.Step, len(inst.Addr.Module))
	for i, s := range inst.Addr.Module {
		addr.Module[i] = unit.Step{Name: s.Name, Key: known(s.Key)}
	}
	addr.Key = known(addr.Key)
	full := addr.String()
	local := unit.Addr{Mode: addr.Mode, Type: addr.Type, Name: addr.Name, Key: addr.Key}
	return []*model.ResourceOccurrence{{
		Platform:     platforms.Terraform,
		ResourceType: addr.Type,
		ResourceName: addr.Name,
		File:         file.FilePath,
		Terraform: &model.TerraformResourceOccurrence{
			Root:       root,
			Address:    full,
			ModuleCall: strings.TrimSuffix(strings.TrimSuffix(full, local.String()), "."),
			Complete:   !inst.Addr.Maybe(),
		},
	}}
}

// lineAlone is the location of line at its first column.
func lineAlone(line int) model.VulnerabilityLines {
	at := model.ResourceLocation{Start: model.ResourceLine{Line: line, Col: 1}, End: model.ResourceLine{Line: line, Col: 1}}
	return model.VulnerabilityLines{VulnerablilityLocation: at, RemediationLocation: at, VulnLines: &[]model.CodeLine{}}
}

// scopedSearchKey is the address of inst and path, as in aws_s3_bucket.b.tags["a/b"][0].
func scopedSearchKey(inst *unit.Instance, path []any) string {
	var b strings.Builder
	b.WriteString(inst.Addr.String())
	for _, step := range path {
		switch s := step.(type) {
		case string:
			if hclsyntax.ValidIdentifier(s) {
				b.WriteString("." + s)
			} else {
				// Spelled as the addresses of instances spell their keys.
				key, _ := address.FormatIndexKey(cty.StringVal(s))
				b.WriteString(key)
			}
		default:
			if i, ok := unit.StepIndex(s); ok {
				b.WriteString("[" + strconv.Itoa(i) + "]")
			} else {
				fmt.Fprintf(&b, "[%v]", s)
			}
		}
	}
	return b.String()
}

// inventoryUnit reports the managed and data instances of su to the inventory,
// once per address of its plan file or root module, at the line of their
// value. Outputs are not resources. A row main's evaluation already gave for
// the root is not given again.
func (c *Inspector) inventoryUnit(ctx context.Context, su *scopedUnit) {
	if c.inventory == nil {
		return
	}
	var instances []*unit.Instance
	var targets []plan.Target
	for _, inst := range su.u.Instances {
		key := c.inventoryKey(su.name, inst.Addr.String())
		// A representative is no address Terraform plans, and a declaration
		// no resource.
		if inst.Addr.Declaration() || inst.Addr.Maybe() {
			continue
		}
		if _, seen := c.inventoried.LoadOrStore(key, true); seen {
			continue
		}
		instances = append(instances, inst)
		targets = append(targets, plan.Target{Instance: inst})
	}
	places, err := su.locate(targets)
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Warn().Err(err).Msgf("inventory: could not locate the resources of %s", su.name)
		c.inventory.Fail(inventory.FailureDocumentsPanic)
		return
	}
	for i, inst := range instances {
		file := places[i].file
		addr := inst.Addr.String()
		kind := tfSectionResource
		if inst.Addr.Mode == unit.Data {
			kind = tffindings.DataRoot
		}
		local := unit.Addr{Mode: inst.Addr.Mode, Type: inst.Addr.Type, Name: inst.Addr.Name, Key: inst.Addr.Key}
		row := ProjectInventoryResource(&model.ResourceOccurrence{
			StructuralPath: model.SourcePath{{Key: kind}, {Key: inst.Addr.Type}, {Key: inst.Addr.Name}},
			Platform:       platforms.Terraform,
			ResourceType:   inst.Addr.Type,
			ResourceName:   inst.Addr.Name,
			File:           file.FilePath,
			Source:         model.ResourceLocation{Start: model.ResourceLine{Line: places[i].line}},
			Terraform: &model.TerraformResourceOccurrence{
				Root:       su.root,
				Address:    addr,
				ModuleCall: strings.TrimSuffix(strings.TrimSuffix(addr, local.String()), "."),
				Complete:   true,
			},
		})
		c.inventory.AddResource(&row)
	}
}
