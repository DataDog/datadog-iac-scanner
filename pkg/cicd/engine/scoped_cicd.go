/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package cicdengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/shell"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"gopkg.in/yaml.v3"
)

const (
	typeWorkflow        = "github_workflow"
	typeJob             = "github_job"
	typeStep            = "github_step"
	typeService         = "github_service"
	typeAction          = "github_action"
	typeDependabotUpd   = "dependabot_update"
	defaultShellBash    = "bash"
	defaultShellSh      = "sh"
	scopeWorkflow       = "workflow"
	scopeComposite      = "composite_action"
	permissionsDefault  = "default"
	keyAction           = "action"
	keyComposite        = "composite"
	keyIndex            = "index"
	keySteps            = "steps"
	keyJobs             = "jobs"
	keyServices         = "services"
	keyID               = "id"
	keyHasPermissions   = "has_permissions"
	keyContexts         = "contexts"
	keyBareIdentifiers  = "bare_identifiers"
	keyPipelines        = "pipelines"
	keyScopes           = "scopes"
	keyParsed           = "parsed"
	keyComplete         = "complete"
	keyCalls            = "calls"
	astDerefExpr        = "dereference_expression"
	astIndexExpr        = "index_expression"
	astSubscriptExpr    = "subscript_expression"
	astIdentifier       = "identifier"
	astString           = "string"
	astStringLiteral    = "string_literal"
	astNumber           = "number"
	flagDashE           = "-e"
	keyPipefail         = "pipefail"
	fullSHALength       = 40
	sha256HexLength     = 64
	maxMatrixRows       = 256
	keyExpressions      = "expressions"
	keyTriggers         = "triggers"
	keyTriggerConfigs   = "trigger_configs"
	keyEffectivePerms   = "effective_permissions"
	keyEffectiveShell   = "effective_shell"
	keyEffectiveCache   = "effective_cache_mode"
	keyEffectiveEnv     = "effective_env"
	keyUses             = "uses"
	keyImage            = "image"
	keyName             = "name"
	keyValue            = "value"
	keyKnown            = "known"
	keyRaw              = "raw"
	keyScope            = "scope"
	keyOrder            = "order"
	keyDeferred         = "deferred"
	keyKind             = "kind"
	keyCall             = "call"
	keyPath             = "path"
	keyHasExpression    = "has_expression"
	keyPermissions      = "permissions"
	keyCacheMode        = "cache-mode"
	defaultAdjacentLine = 3
)

// BuildCICDScopedUnit projects one CI/CD YAML document into a canonical
// engine.ScopedUnit using the strict YAML parser, GitHub Actions expression
// parser, and pkg/parser/shell analyzer.
func BuildCICDScopedUnit(ctx context.Context, file *model.FileMetadata, repoPath string) (*engine.ScopedUnit, error) {
	if file == nil || isNonGitHubCIFile(file.FilePath) {
		return nil, nil
	}
	if file.OriginalData == "" {
		return nil, nil
	}

	docs, err := decodeYAMLDocuments([]byte(file.OriginalData))
	if err != nil {
		return nil, err
	}
	docIdx := selectYAMLDocumentIndex(docs, file)
	if docIdx < 0 || docIdx >= len(docs) {
		return nil, nil
	}
	doc := docs[docIdx].data
	if len(doc) == 0 {
		return nil, nil
	}

	unit := &engine.ScopedUnit{
		ID:        scopedUnitID(file.FilePath, repoPath, docIdx, len(docs)),
		Platform:  platforms.CICD,
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource),
	}

	switch {
	case hasDependabotUpdates(doc):
		projectDependabot(ctx, file, unit, doc)
	case isCompositeAction(doc):
		projectCompositeAction(ctx, file, unit, doc)
	case isWorkflow(doc):
		projectGitHubWorkflow(ctx, file, unit, doc)
	default:
		return nil, nil
	}

	if len(unit.ByID) == 0 {
		return nil, nil
	}
	if len(docs) > 1 {
		prefix := fmt.Sprintf("doc[%d].", docIdx)
		for _, res := range unit.ByID {
			res.Name = prefix + res.Name
		}
	}
	return unit, nil
}

type decodedYAMLDoc struct {
	line int
	data map[string]any
}

func selectYAMLDocumentIndex(docs []decodedYAMLDoc, file *model.FileMetadata) int {
	if file.YAMLSourceLine > 0 {
		for i := range docs {
			if docs[i].line == file.YAMLSourceLine {
				return i
			}
		}
		return -1
	}
	return file.SourceDocumentIndex
}

// decodeYAMLDocuments parses a YAML stream into non-skipped root mapping
// documents using yaml.Node directly so duplicate mapping keys keep last-key-wins
// semantics and nested sequences are preserved without Ansible wrapping.
func decodeYAMLDocuments(data []byte) ([]decodedYAMLDoc, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []decodedYAMLDoc
	for {
		var docNode yaml.Node
		err := dec.Decode(&docNode)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if yamlParser.IsSkippedDocument(&docNode, false) {
			continue
		}
		root := &docNode
		if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
			root = root.Content[0]
		}
		var m map[string]any
		if root.Kind == yaml.MappingNode {
			if converted, ok := yamlNodeToGo(root, make(map[*yaml.Node]bool), 0).(map[string]any); ok {
				m = converted
			}
		}
		docs = append(docs, decodedYAMLDoc{line: root.Line, data: m})
	}
	return docs, nil
}

const maxYAMLNodeDepth = 128

func yamlNodeToGo(node *yaml.Node, active map[*yaml.Node]bool, depth int) any {
	if node == nil || depth > maxYAMLNodeDepth {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil
		}
		return yamlNodeToGo(node.Content[0], active, depth+1)
	case yaml.AliasNode:
		if node.Alias == nil || active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		val := yamlNodeToGo(node.Alias, active, depth+1)
		delete(active, node.Alias)
		return val
	case yaml.MappingNode:
		return yamlMappingToGo(node, active, depth+1)
	case yaml.SequenceNode:
		out := make([]any, len(node.Content))
		for i, elem := range node.Content {
			out[i] = yamlNodeToGo(elem, active, depth+1)
		}
		return out
	case yaml.ScalarNode:
		var val any
		if err := node.Decode(&val); err != nil {
			return node.Value
		}
		return val
	default:
		return nil
	}
}

func yamlMappingToGo(node *yaml.Node, active map[*yaml.Node]bool, depth int) map[string]any {
	out := make(map[string]any, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		kNode, vNode := node.Content[i], node.Content[i+1]
		if kNode.Tag == "!!merge" && kNode.Value == "<<" {
			applyYAMLMerge(out, vNode, active, depth)
			continue
		}
		key := kNode.Value
		if kNode.Kind != yaml.ScalarNode {
			key = fmt.Sprint(yamlNodeToGo(kNode, active, depth))
		}
		out[key] = yamlNodeToGo(vNode, active, depth)
	}
	return out
}

func applyYAMLMerge(dst map[string]any, vNode *yaml.Node, active map[*yaml.Node]bool, depth int) {
	mergeMap := func(m map[string]any) {
		for k, v := range m {
			if _, exists := dst[k]; !exists {
				dst[k] = v
			}
		}
	}
	switch v := yamlNodeToGo(vNode, active, depth).(type) {
	case map[string]any:
		mergeMap(v)
	case []any:
		for _, elem := range v {
			if m, ok := elem.(map[string]any); ok {
				mergeMap(m)
			}
		}
	}
}

// isNonGitHubCIFile excludes explicit GitLab and Azure Pipelines entrypoints
// while allowing both canonical .github/action paths and content-detected
// GitHub workflows/actions/Dependabot configs (such as positive.yaml fixtures).
func isNonGitHubCIFile(filePath string) bool {
	switch provider.Entrypoint(filePath) {
	case provider.GitLab, provider.Azure:
		return true
	default:
		return false
	}
}

func hasDependabotUpdates(doc map[string]any) bool {
	updates, ok := doc["updates"].([]any)
	return ok && len(updates) > 0
}

func isCompositeAction(doc map[string]any) bool {
	runs, ok := doc["runs"].(map[string]any)
	if !ok {
		return false
	}
	using, _ := runs["using"].(string)
	return using == keyComposite
}

func isWorkflow(doc map[string]any) bool {
	if _, ok := doc[keyJobs].(map[string]any); ok {
		return true
	}
	if _, ok := doc["on"]; ok {
		return true
	}
	return false
}

func projectDependabot(ctx context.Context, file *model.FileMetadata, unit *engine.ScopedUnit, doc map[string]any) {
	updates, _ := doc["updates"].([]any)
	for i, raw := range updates {
		upd, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		attrs := sanitizeMap(upd, nil)
		exprs, unknowns := extractResourceExpressions(ctx, attrs, false)
		computed := map[string]any{
			keyIndex: i,
		}
		if len(exprs) > 0 {
			computed[keyExpressions] = exprs
		}
		basePath := model.SourcePath{{Key: "updates"}, {IsIndex: true, Index: i}}
		res := &engine.ScopedResource{
			ID:       fmt.Sprintf("dependabot.update[%d]", i),
			Attrs:    attrs,
			Computed: computed,
			Unknowns: unknowns,
			Type:     typeDependabotUpd,
			Name:     fmt.Sprintf("update-%d", i),
			FileID:   file.ID,
			Locate:   newCICDScopedLocator(file, basePath),
		}
		addResource(unit, typeDependabotUpd, res)
	}
}

func projectCompositeAction(ctx context.Context, file *model.FileMetadata, unit *engine.ScopedUnit, doc map[string]any) {
	runs, _ := doc["runs"].(map[string]any)
	actionName, _ := doc[keyName].(string)
	if actionName == "" {
		actionName = keyAction
	}

	actionAttrs := sanitizeMap(doc, nil)
	if cleanedRuns, ok := actionAttrs["runs"].(map[string]any); ok {
		delete(cleanedRuns, keySteps)
	}
	actionExprs, actionUnknowns := extractResourceExpressions(ctx, actionAttrs, false)
	actionComputed := map[string]any{
		"using": keyComposite,
	}
	if len(actionExprs) > 0 {
		actionComputed[keyExpressions] = actionExprs
	}

	actionRes := &engine.ScopedResource{
		ID:       keyAction,
		Attrs:    actionAttrs,
		Computed: actionComputed,
		Unknowns: actionUnknowns,
		Type:     typeAction,
		Name:     actionName,
		FileID:   file.ID,
		Locate:   newCICDScopedLocator(file, nil),
	}
	addResource(unit, typeAction, actionRes)

	steps, _ := runs[keySteps].([]any)
	for i, rawStep := range steps {
		stepMap, ok := rawStep.(map[string]any)
		if !ok {
			continue
		}
		basePath := model.SourcePath{{Key: "runs"}, {Key: keySteps}, {IsIndex: true, Index: i}}
		stepRes := buildStepResource(ctx, file, stepMap, &stepBuildContext{
			id:            fmt.Sprintf("action.step[%d]", i),
			scope:         scopeComposite,
			index:         i,
			basePath:      basePath,
			parentEnv:     nil,
			triggers:      []any{},
			trigCfg:       map[string]any{},
			effPerms:      permissionsDefault,
			effShell:      "",
			explicitShell: false,
			effCache:      "",
		})
		addRef(stepRes, typeStep, actionRes, typeAction, keyAction)
		addResource(unit, typeStep, stepRes)
	}
}

type workflowContext struct {
	triggers          []any
	triggerConfigs    map[string]any
	hasPermissions    bool
	workflowPerms     any
	workflowCacheMode string
	workflowShell     string
	hasWorkflowShell  bool
	workflowEnv       map[string]any
}

func projectGitHubWorkflow(ctx context.Context, file *model.FileMetadata, unit *engine.ScopedUnit, doc map[string]any) {
	triggers, triggerConfigs := parseTriggers(doc["on"])
	wfShell, hasWfShell := cicd.GitHubDefaultShell(doc)
	wfPerms, hasWfPerms := normalizePermissions(doc[keyPermissions])
	wfCache, _ := doc[keyCacheMode].(string)
	wfEnv := buildScopedEnv(ctx, doc["env"], scopeWorkflow)

	wfCtx := workflowContext{
		triggers:          triggers,
		triggerConfigs:    triggerConfigs,
		hasPermissions:    hasWfPerms,
		workflowPerms:     wfPerms,
		workflowCacheMode: wfCache,
		workflowShell:     wfShell,
		hasWorkflowShell:  hasWfShell,
		workflowEnv:       wfEnv,
	}

	rawJobs, _ := doc[keyJobs].(map[string]any)
	jobKeys := sortedJobKeys(rawJobs)

	allJobsHavePerms := len(jobKeys) > 0
	anyJobHasPerms := false
	for _, jk := range jobKeys {
		jm, ok := rawJobs[jk].(map[string]any)
		if !ok {
			continue
		}
		if _, has := normalizePermissions(jm[keyPermissions]); has {
			anyJobHasPerms = true
		} else {
			allJobsHavePerms = false
		}
	}

	wfName, _ := doc[keyName].(string)
	if wfName == "" {
		wfName = scopeWorkflow
	}
	wfAttrs := sanitizeMap(doc, map[string]bool{keyJobs: true})
	wfExprs, wfUnknowns := extractResourceExpressions(ctx, wfAttrs, false)
	wfComputed := map[string]any{
		keyTriggers:                 triggers,
		keyTriggerConfigs:           triggerConfigs,
		keyHasPermissions:           hasWfPerms,
		"all_jobs_have_permissions": allJobsHavePerms,
		"any_job_has_permissions":   anyJobHasPerms,
	}
	if wfCache != "" {
		wfComputed["cache_mode"] = wfCache
	}
	if len(wfExprs) > 0 {
		wfComputed[keyExpressions] = wfExprs
	}

	wfRes := &engine.ScopedResource{
		ID:       scopeWorkflow,
		Attrs:    wfAttrs,
		Computed: wfComputed,
		Unknowns: wfUnknowns,
		Type:     typeWorkflow,
		Name:     wfName,
		FileID:   file.ID,
		Locate:   newCICDScopedLocator(file, nil),
	}
	addResource(unit, typeWorkflow, wfRes)

	jobResources := make(map[string]*engine.ScopedResource, len(jobKeys))
	for _, jk := range jobKeys {
		jm, ok := rawJobs[jk].(map[string]any)
		if !ok {
			continue
		}
		jobRes := projectJob(ctx, file, unit, wfRes, &wfCtx, jk, jm)
		jobResources[jk] = jobRes
	}

	// Link job.needs edges once all job resources exist.
	for _, jk := range jobKeys {
		jm, ok := rawJobs[jk].(map[string]any)
		if !ok {
			continue
		}
		from := jobResources[jk]
		for _, dep := range parseJobNeeds(jm["needs"]) {
			if target := jobResources[dep]; target != nil {
				addRef(from, typeJob, target, typeJob, "needs")
			}
		}
	}
}

func projectJob(
	ctx context.Context,
	file *model.FileMetadata,
	unit *engine.ScopedUnit,
	wfRes *engine.ScopedResource,
	wfCtx *workflowContext,
	jobKey string,
	jm map[string]any,
) *engine.ScopedResource {
	jobID := fmt.Sprintf("job[%q]", jobKey)
	basePath := model.SourcePath{{Key: keyJobs}, {Key: jobKey}}

	jobPerms, hasJobPerms := normalizePermissions(jm[keyPermissions])
	effPerms := any(permissionsDefault)
	if hasJobPerms {
		effPerms = jobPerms
	} else if wfCtx.hasPermissions {
		effPerms = wfCtx.workflowPerms
	}

	effCache := wfCtx.workflowCacheMode
	if jc, ok := jm[keyCacheMode].(string); ok && jc != "" {
		effCache = jc
	}

	effShell, explicitShell := resolveJobShell(jm, wfCtx)
	jobEnv := mergeScopedEnv(wfCtx.workflowEnv, buildScopedEnv(ctx, jm["env"], "job"))
	jobMatrix := extractJobMatrixRows(jm)

	jobAttrs := sanitizeMap(jm, map[string]bool{keySteps: true, keyServices: true})
	jobExprs, jobUnknowns := extractResourceExpressions(ctx, jobAttrs, true)

	jobComputed := map[string]any{
		keyID:             jobKey,
		keyTriggers:       wfCtx.triggers,
		keyTriggerConfigs: wfCtx.triggerConfigs,
		keyHasPermissions: hasJobPerms,
		keyEffectivePerms: effPerms,
		keyEffectiveShell: effShell,
		keyEffectiveCache: effCache,
	}
	if usesRaw, ok := jm[keyUses].(string); ok && usesRaw != "" {
		jobComputed["is_reusable_call"] = true
		jobComputed[keyUses] = parseUsesRef(usesRaw)
	}
	if runsOn, present := jm["runs-on"]; present {
		jobComputed["runner"] = parseRunner(ctx, runsOn, jobMatrix)
	}
	if img := extractContainerImage(ctx, jm["container"], jobMatrix); img != nil {
		jobComputed["container_image"] = img
	}
	if len(jobExprs) > 0 {
		jobComputed[keyExpressions] = jobExprs
	}

	jobRes := &engine.ScopedResource{
		ID:       jobID,
		Attrs:    jobAttrs,
		Computed: jobComputed,
		Unknowns: jobUnknowns,
		Type:     typeJob,
		Name:     jobKey,
		FileID:   file.ID,
		Locate:   newCICDScopedLocator(file, basePath),
	}
	addRef(jobRes, typeJob, wfRes, typeWorkflow, scopeWorkflow)
	addResource(unit, typeJob, jobRes)

	projectJobServices(ctx, file, unit, jobRes, jobKey, jobID, jm[keyServices], jobMatrix)
	projectJobSteps(ctx, file, unit, jobRes, wfCtx, jobKey, jobID, jm[keySteps], jobEnv, effPerms, effShell, explicitShell, effCache)

	return jobRes
}

func projectJobServices(
	ctx context.Context,
	file *model.FileMetadata,
	unit *engine.ScopedUnit,
	jobRes *engine.ScopedResource,
	jobKey, jobID string,
	raw any,
	jobMatrix []matrixRow,
) {
	rawSvcs, ok := raw.(map[string]any)
	if !ok {
		return
	}
	for _, sk := range sortedMapKeys(rawSvcs) {
		sm, ok := rawSvcs[sk].(map[string]any)
		if !ok {
			continue
		}
		svcAttrs := sanitizeMap(sm, nil)
		svcExprs, svcUnknowns := extractResourceExpressions(ctx, svcAttrs, false)
		svcComputed := map[string]any{
			keyName:  sk,
			"job_id": jobKey,
		}
		if img := extractContainerImage(ctx, sm, jobMatrix); img != nil {
			svcComputed[keyImage] = img
		}
		if len(svcExprs) > 0 {
			svcComputed[keyExpressions] = svcExprs
		}
		svcPath := model.SourcePath{{Key: keyJobs}, {Key: jobKey}, {Key: keyServices}, {Key: sk}}
		svcRes := &engine.ScopedResource{
			ID:       fmt.Sprintf("%s.service[%q]", jobID, sk),
			Attrs:    svcAttrs,
			Computed: svcComputed,
			Unknowns: svcUnknowns,
			Type:     typeService,
			Name:     fmt.Sprintf("%s.%s", jobKey, sk),
			FileID:   file.ID,
			Locate:   newCICDScopedLocator(file, svcPath),
		}
		addRef(svcRes, typeService, jobRes, typeJob, "job")
		addResource(unit, typeService, svcRes)
	}
}

func projectJobSteps(
	ctx context.Context,
	file *model.FileMetadata,
	unit *engine.ScopedUnit,
	jobRes *engine.ScopedResource,
	wfCtx *workflowContext,
	jobKey, jobID string,
	raw any,
	jobEnv map[string]any,
	effPerms any,
	effShell string,
	explicitShell bool,
	effCache string,
) {
	rawSteps, ok := raw.([]any)
	if !ok {
		return
	}
	for i, rawStep := range rawSteps {
		stepMap, ok := rawStep.(map[string]any)
		if !ok {
			continue
		}
		stepPath := model.SourcePath{{Key: keyJobs}, {Key: jobKey}, {Key: keySteps}, {IsIndex: true, Index: i}}
		stepRes := buildStepResource(ctx, file, stepMap, &stepBuildContext{
			id:            fmt.Sprintf("%s.step[%d]", jobID, i),
			scope:         scopeWorkflow,
			jobID:         jobKey,
			index:         i,
			basePath:      stepPath,
			parentEnv:     jobEnv,
			triggers:      wfCtx.triggers,
			trigCfg:       wfCtx.triggerConfigs,
			effPerms:      effPerms,
			effShell:      effShell,
			explicitShell: explicitShell,
			effCache:      effCache,
		})
		addRef(stepRes, typeStep, jobRes, typeJob, "job")
		addResource(unit, typeStep, stepRes)
	}
}

type stepBuildContext struct {
	id            string
	scope         string
	jobID         string
	index         int
	basePath      model.SourcePath
	parentEnv     map[string]any
	triggers      []any
	trigCfg       map[string]any
	effPerms      any
	effShell      string
	explicitShell bool
	effCache      string
}

func buildStepResource(
	ctx context.Context,
	file *model.FileMetadata,
	stepMap map[string]any,
	sctx *stepBuildContext,
) *engine.ScopedResource {
	attrs := sanitizeMap(stepMap, nil)
	exprs, unknowns := extractResourceExpressions(ctx, attrs, true)

	effShell := sctx.effShell
	explicitShell := sctx.explicitShell
	if declared, present := stepMap["shell"]; present {
		effShell, _ = declared.(string)
		explicitShell = true
	}
	effEnv := mergeScopedEnv(sctx.parentEnv, buildScopedEnv(ctx, stepMap["env"], "step"))

	computed := map[string]any{
		keyScope:          sctx.scope,
		keyIndex:          sctx.index,
		keyTriggers:       sctx.triggers,
		keyTriggerConfigs: sctx.trigCfg,
		keyEffectivePerms: sctx.effPerms,
		keyEffectiveShell: effShell,
		keyEffectiveCache: sctx.effCache,
	}
	if sctx.jobID != "" {
		computed["job_id"] = sctx.jobID
	}
	if len(effEnv) > 0 {
		computed[keyEffectiveEnv] = effEnv
	}
	if usesRaw, ok := stepMap[keyUses].(string); ok && usesRaw != "" {
		computed[keyUses] = parseUsesRef(usesRaw)
	}
	if len(exprs) > 0 {
		computed[keyExpressions] = exprs
	}
	if script, ok := stepMap["run"].(string); ok {
		computed["shell"] = analyzeRunShell(ctx, script, effShell, explicitShell)
	}

	// Always include the step index in Name so repeated step names within a
	// job or composite action remain distinct in line-free CICD fingerprints.
	resName := fmt.Sprintf("action.step[%d]", sctx.index)
	if sctx.jobID != "" {
		resName = fmt.Sprintf("%s.step[%d]", sctx.jobID, sctx.index)
	}

	return &engine.ScopedResource{
		ID:       sctx.id,
		Attrs:    attrs,
		Computed: computed,
		Unknowns: unknowns,
		Type:     typeStep,
		Name:     resName,
		FileID:   file.ID,
		Locate:   newCICDScopedLocator(file, sctx.basePath),
	}
}

func resolveJobShell(jm map[string]any, wfCtx *workflowContext) (string, bool) {
	if s, ok := cicd.GitHubDefaultShell(jm); ok {
		return s, true
	}
	if wfCtx.hasWorkflowShell {
		return wfCtx.workflowShell, true
	}
	if jm["container"] != nil {
		return defaultShellSh, false
	}
	return cicd.GitHubRunnerShell(jm["runs-on"]), false
}

func parseTriggers(raw any) (triggers []any, configs map[string]any) {
	triggers = []any{}
	configs = map[string]any{}
	switch v := raw.(type) {
	case string:
		if v != "" {
			triggers = append(triggers, v)
			configs[v] = map[string]any{}
		}
	case []any:
		seen := make(map[string]bool, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" && !seen[s] {
				seen[s] = true
				triggers = append(triggers, s)
				configs[s] = map[string]any{}
			}
		}
	case map[string]any:
		keys := sortedMapKeys(v)
		for _, k := range keys {
			triggers = append(triggers, k)
			if cfg, ok := v[k].(map[string]any); ok {
				configs[k] = sanitizeMap(cfg, nil)
			} else {
				configs[k] = map[string]any{}
			}
		}
	}
	return triggers, configs
}

func normalizePermissions(raw any) (any, bool) {
	if raw == nil {
		return nil, false
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil, false
		}
		return v, true
	case map[string]any:
		return sanitizeMap(v, nil), true
	default:
		return nil, false
	}
}

func parseJobNeeds(raw any) []string {
	switch v := raw.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

type matrixRow struct {
	scalars map[string]string
	lists   map[string][]string
}

func newMatrixRow() matrixRow {
	return matrixRow{
		scalars: make(map[string]string),
		lists:   make(map[string][]string),
	}
}

func (r *matrixRow) clone() matrixRow {
	out := matrixRow{
		scalars: make(map[string]string, len(r.scalars)),
		lists:   make(map[string][]string, len(r.lists)),
	}
	for k, v := range r.scalars {
		out.scalars[k] = v
	}
	for k, v := range r.lists {
		out.lists[k] = slices.Clone(v)
	}
	return out
}

func (r *matrixRow) mergeFrom(other *matrixRow) {
	for k, v := range other.scalars {
		r.scalars[k] = v
	}
	for k, v := range other.lists {
		r.lists[k] = slices.Clone(v)
	}
}

func (r *matrixRow) empty() bool {
	return len(r.scalars) == 0 && len(r.lists) == 0
}

func extractJobMatrixRows(jm map[string]any) []matrixRow {
	strategy, ok := jm["strategy"].(map[string]any)
	if !ok {
		return nil
	}
	matrix, ok := strategy["matrix"].(map[string]any)
	if !ok || len(matrix) == 0 {
		return nil
	}

	rows := buildMatrixCartesianRows(matrix)
	rows = filterMatrixExcludes(rows, matrix["exclude"])
	rows = applyMatrixIncludes(rows, matrix["include"])
	if len(rows) == 0 {
		return nil
	}
	return rows
}

func buildMatrixCartesianRows(matrix map[string]any) []matrixRow {
	var axisKeys []string
	axes := make(map[string][]matrixRow)
	for _, k := range sortedMapKeys(matrix) {
		if k == "include" || k == "exclude" {
			continue
		}
		entries := matrixAxisEntries(k, matrix[k])
		if len(entries) > 0 {
			axisKeys = append(axisKeys, k)
			axes[k] = entries
		}
	}
	if len(axisKeys) == 0 {
		return nil
	}
	rows := []matrixRow{newMatrixRow()}
	for _, k := range axisKeys {
		next := make([]matrixRow, 0, min(len(rows)*len(axes[k]), maxMatrixRows))
	axisLoop:
		for i := range rows {
			for j := range axes[k] {
				if len(next) >= maxMatrixRows {
					break axisLoop
				}
				merged := rows[i].clone()
				merged.mergeFrom(&axes[k][j])
				next = append(next, merged)
			}
		}
		rows = next
	}
	return rows
}

func matrixAxisEntries(field string, raw any) []matrixRow {
	fieldLower := strings.ToLower(field)
	switch v := raw.(type) {
	case []any:
		out := make([]matrixRow, 0, len(v))
		for _, elem := range v {
			if m := flattenMatrixEntry(fieldLower, elem); !m.empty() {
				out = append(out, m)
			}
		}
		return out
	default:
		if m := flattenMatrixEntry(fieldLower, v); !m.empty() {
			return []matrixRow{m}
		}
		return nil
	}
}

func flattenMatrixEntry(prefix string, raw any) matrixRow {
	out := newMatrixRow()
	var flatten func(p string, v any)
	flatten = func(p string, v any) {
		switch val := v.(type) {
		case map[string]any:
			for _, k := range sortedMapKeys(val) {
				next := strings.ToLower(k)
				if p != "" {
					next = p + "." + next
				}
				flatten(next, val[k])
			}
		case []any:
			if p == "" {
				return
			}
			var items []string
			for _, elem := range val {
				if s, ok := matrixScalarString(elem); ok {
					items = append(items, s)
				}
			}
			if len(items) > 0 {
				out.lists[p] = items
			}
		default:
			if s, ok := matrixScalarString(v); ok && p != "" {
				out.scalars[p] = s
			}
		}
	}
	flatten(prefix, raw)
	return out
}

func matrixScalarString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case int:
		return strconv.Itoa(val), true
	case int64:
		return strconv.FormatInt(val, 10), true
	case uint64:
		return strconv.FormatUint(val, 10), true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(val), true
	default:
		return "", false
	}
}

func filterMatrixExcludes(rows []matrixRow, rawExclude any) []matrixRow {
	excludes, ok := rawExclude.([]any)
	if !ok || len(excludes) == 0 || len(rows) == 0 {
		return rows
	}
	var patterns []matrixRow
	for _, item := range excludes {
		if m := flattenMatrixEntry("", item); !m.empty() {
			patterns = append(patterns, m)
		}
	}
	if len(patterns) == 0 {
		return rows
	}
	kept := make([]matrixRow, 0, len(rows))
	for i := range rows {
		if !matchesAnyMatrixPattern(&rows[i], patterns) {
			kept = append(kept, rows[i])
		}
	}
	return kept
}

func matchesAnyMatrixPattern(row *matrixRow, patterns []matrixRow) bool {
	for i := range patterns {
		if matchesMatrixPattern(row, &patterns[i]) {
			return true
		}
	}
	return false
}

func matchesMatrixPattern(row, pat *matrixRow) bool {
	for k, v := range pat.scalars {
		rv, ok := row.scalars[k]
		if !ok || rv != v {
			return false
		}
	}
	for k, v := range pat.lists {
		rv, ok := row.lists[k]
		if !ok || !slices.Equal(rv, v) {
			return false
		}
	}
	return true
}

func applyMatrixIncludes(rows []matrixRow, rawInclude any) []matrixRow {
	includes, ok := rawInclude.([]any)
	if !ok || len(includes) == 0 {
		return rows
	}
	baseCount := len(rows)
	for _, item := range includes {
		inc := flattenMatrixEntry("", item)
		if inc.empty() {
			continue
		}
		mergedAny := false
		for i := range baseCount {
			if includeMatchesRow(&rows[i], &inc) {
				rows[i].mergeFrom(&inc)
				mergedAny = true
			}
		}
		if !mergedAny && len(rows) < maxMatrixRows {
			rows = append(rows, inc)
		}
	}
	return rows
}

func includeMatchesRow(row, inc *matrixRow) bool {
	for k, v := range inc.scalars {
		if rv, exists := row.scalars[k]; exists && rv != v {
			return false
		}
	}
	for k, v := range inc.lists {
		if rv, exists := row.lists[k]; exists && !slices.Equal(rv, v) {
			return false
		}
	}
	return true
}

func pureMatrixField(ctx context.Context, m cicd.ExpressionMatch) (string, bool) {
	parsed := cicd.ParseExpression(ctx, m)
	if !parsed.ParseOK || len(parsed.AST.Children) != 1 {
		return "", false
	}
	root := &parsed.AST.Children[0]
	if root.Type == "expression" && len(root.Children) == 1 {
		root = &root.Children[0]
	}
	ctxPath, ok := normalizeContextChain(root)
	if !ok {
		return "", false
	}
	field, ok := strings.CutPrefix(ctxPath, "matrix.")
	return field, ok && field != ""
}

func expandMatrixTemplate(ctx context.Context, tmpl string, rows []matrixRow) []string {
	if len(rows) == 0 || !strings.Contains(tmpl, "${{") {
		return nil
	}
	matches := cicd.ExtractExpressionsFromString(tmpl)
	if len(matches) == 0 {
		return nil
	}
	// If the entire template is a single pure matrix expression, also expand list-valued fields (e.g. runner label arrays).
	if len(matches) == 1 && strings.TrimSpace(tmpl) == matches[0].Full {
		if field, ok := pureMatrixField(ctx, matches[0]); ok {
			return expandSingleMatrixField(field, rows)
		}
		return nil
	}
	type binding struct {
		full  string
		field string
	}
	bindings := make([]binding, 0, len(matches))
	for _, m := range matches {
		field, ok := pureMatrixField(ctx, m)
		if !ok {
			return nil
		}
		bindings = append(bindings, binding{full: m.Full, field: field})
	}
	var results []string
	seen := make(map[string]struct{})
	for i := range rows {
		expanded := tmpl
		allFound := true
		for _, b := range bindings {
			val, ok := rows[i].scalars[b.field]
			if !ok {
				allFound = false
				break
			}
			expanded = strings.ReplaceAll(expanded, b.full, val)
		}
		if !allFound {
			continue
		}
		if _, dup := seen[expanded]; !dup {
			seen[expanded] = struct{}{}
			results = append(results, expanded)
		}
	}
	return results
}

func expandSingleMatrixField(field string, rows []matrixRow) []string {
	var results []string
	seen := make(map[string]struct{})
	add := func(s string) {
		if s == "" {
			return
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			results = append(results, s)
		}
	}
	for i := range rows {
		if v, ok := rows[i].scalars[field]; ok {
			add(v)
		}
		for _, item := range rows[i].lists[field] {
			add(item)
		}
	}
	return results
}

func collectStringLabels(raw any, add func(string)) {
	switch v := raw.(type) {
	case string:
		add(v)
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok {
				add(s)
			}
		}
	}
}

func parseRunner(ctx context.Context, raw any, rows []matrixRow) map[string]any {
	labels := []any{}
	var matrixLabels []string
	group := ""
	hasExpr := false

	addLabel := func(s string) {
		if s == "" {
			return
		}
		labels = append(labels, s)
		if !strings.Contains(s, "${{") {
			return
		}
		hasExpr = true
		for _, exp := range expandMatrixTemplate(ctx, s, rows) {
			if !slices.Contains(matrixLabels, exp) {
				matrixLabels = append(matrixLabels, exp)
			}
		}
	}

	if obj, ok := raw.(map[string]any); ok {
		if g, ok := obj["group"].(string); ok {
			group = g
			if strings.Contains(g, "${{") {
				hasExpr = true
			}
		}
		collectStringLabels(obj["labels"], addLabel)
	} else {
		collectStringLabels(raw, addLabel)
	}

	out := map[string]any{
		"labels":         labels,
		keyHasExpression: hasExpr,
	}
	if group != "" {
		out["group"] = group
	}
	if len(matrixLabels) > 0 {
		out["matrix_labels"] = stringsToAny(matrixLabels)
	}
	return out
}

func parseUsesRef(raw string) map[string]any {
	out := map[string]any{
		keyRaw:        raw,
		"is_full_sha": false,
		"is_pinned":   false,
		"is_local":    false,
		"is_docker":   false,
	}
	switch {
	case strings.HasPrefix(raw, "docker://"):
		beforeAt, ref, hasAt := strings.Cut(raw, "@")
		img := parseContainerImageRef(strings.TrimPrefix(raw, "docker://"))
		out[keyKind] = "docker"
		out["is_docker"] = true
		out[keyAction] = beforeAt
		if hasAt {
			out["ref"] = ref
		}
		out[keyImage] = img
		out["is_pinned"] = img["is_digest_pinned"]
		return out
	case strings.HasPrefix(raw, "./"):
		out[keyKind] = "local"
		out["is_local"] = true
		out[keyAction] = raw
		out[keyPath] = raw
		return out
	}

	beforeAt, ref, hasAt := strings.Cut(raw, "@")
	parts := strings.Split(beforeAt, "/")
	if len(parts) < 2 || parts[0] == "" || parts[0] == "." || parts[0] == ".." {
		out[keyKind] = "unknown"
		out[keyAction] = beforeAt
		if hasAt {
			out["ref"] = ref
			pinned := isFullSHA(ref)
			out["is_full_sha"] = pinned
			out["is_pinned"] = pinned
		}
		return out
	}

	out[keyKind] = "repository"
	out["owner"] = parts[0]
	out["repo"] = parts[1]
	out[keyAction] = beforeAt
	if len(parts) > 2 {
		segs := parts[2:]
		out[keyPath] = strings.Join(segs, "/")
		out["path_segments"] = stringsToAny(segs)
	} else {
		out[keyPath] = ""
		out["path_segments"] = []any{}
	}
	if hasAt {
		out["ref"] = ref
		pinned := isFullSHA(ref)
		out["is_full_sha"] = pinned
		out["is_pinned"] = pinned
	} else {
		out["ref"] = ""
	}
	return out
}

func isHexString(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return true
}

func isFullSHA(ref string) bool {
	return isHexString(ref, fullSHALength)
}

func isSHA256Digest(digest string) bool {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	return ok && isHexString(hexPart, sha256HexLength)
}

func extractContainerImage(ctx context.Context, container any, rows []matrixRow) map[string]any {
	raw := ""
	switch v := container.(type) {
	case string:
		raw = v
	case map[string]any:
		raw, _ = v[keyImage].(string)
	}
	if raw == "" {
		return nil
	}
	img := parseContainerImageRef(raw)
	if expanded := expandMatrixTemplate(ctx, raw, rows); len(expanded) > 0 {
		mImgs := make([]any, 0, len(expanded))
		for _, exp := range expanded {
			mImgs = append(mImgs, parseContainerImageRef(exp))
		}
		img["matrix_images"] = mImgs
	}
	return img
}

func parseContainerImageRef(raw string) map[string]any {
	hasExpr := strings.Contains(raw, "${{")
	digest := ""
	nameAndTag := raw
	if before, after, ok := strings.Cut(raw, "@"); ok {
		nameAndTag = before
		digest = after
	}
	tag := ""
	imgName := nameAndTag
	lastColon := strings.LastIndex(nameAndTag, ":")
	lastSlash := strings.LastIndex(nameAndTag, "/")
	if lastColon > lastSlash {
		imgName = nameAndTag[:lastColon]
		tag = nameAndTag[lastColon+1:]
	}
	return map[string]any{
		keyRaw:             raw,
		keyName:            imgName,
		"tag":              tag,
		"digest":           digest,
		"is_digest_pinned": !hasExpr && isSHA256Digest(digest),
		keyHasExpression:   hasExpr,
	}
}

func buildScopedEnv(ctx context.Context, raw any, scope string) map[string]any {
	envMap, ok := raw.(map[string]any)
	if !ok || len(envMap) == 0 {
		return nil
	}
	out := make(map[string]any, len(envMap))
	for _, k := range sortedMapKeys(envMap) {
		val := envMap[k]
		entry := map[string]any{
			keyScope: scope,
		}
		if s, ok := val.(string); ok {
			entry[keyValue] = s
			matches := cicd.ExtractExpressionsFromString(s)
			if len(matches) > 0 {
				exprs := make([]any, 0, len(matches))
				for _, m := range matches {
					exprs = append(exprs, projectParsedExpression(cicd.ParseExpression(ctx, m), nil))
				}
				entry[keyExpressions] = exprs
			}
		} else {
			entry[keyValue] = sanitizeValue(val)
		}
		out[k] = entry
	}
	return out
}

func mergeScopedEnv(base, overlay map[string]any) map[string]any {
	if len(base) == 0 && len(overlay) == 0 {
		return nil
	}
	out := make(map[string]any, len(base)+len(overlay))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}

func extractResourceExpressions(ctx context.Context, attrs map[string]any, allowImplicitIf bool) (exprs []any, unknowns map[string]any) {
	if rootUnk, ok := walkResourceExpressions(ctx, attrs, nil, allowImplicitIf, &exprs).(map[string]any); ok {
		unknowns = rootUnk
	}
	return exprs, unknowns
}

func walkResourceExpressions(ctx context.Context, val any, curPath []any, allowImplicitIf bool, exprs *[]any) any {
	switch v := val.(type) {
	case map[string]any:
		return walkResourceExprMap(ctx, v, curPath, allowImplicitIf, exprs)
	case []any:
		return walkResourceExprSlice(ctx, v, curPath, allowImplicitIf, exprs)
	case string:
		return walkResourceExprString(ctx, v, curPath, allowImplicitIf, exprs)
	}
	return nil
}

func walkResourceExprMap(ctx context.Context, m map[string]any, curPath []any, allowImplicitIf bool, exprs *[]any) any {
	var unkMap map[string]any
	for _, k := range sortedMapKeys(m) {
		nextPath := append(slices.Clone(curPath), k)
		if childUnk := walkResourceExpressions(ctx, m[k], nextPath, allowImplicitIf, exprs); childUnk != nil {
			if unkMap == nil {
				unkMap = make(map[string]any)
			}
			unkMap[k] = childUnk
		}
	}
	if len(unkMap) > 0 {
		return unkMap
	}
	return nil
}

func walkResourceExprSlice(ctx context.Context, s, curPath []any, allowImplicitIf bool, exprs *[]any) any {
	var unkArr []any
	for i, elem := range s {
		nextPath := append(slices.Clone(curPath), i)
		if childUnk := walkResourceExpressions(ctx, elem, nextPath, allowImplicitIf, exprs); childUnk != nil {
			if unkArr == nil {
				unkArr = make([]any, len(s))
			}
			unkArr[i] = childUnk
		}
	}
	if unkArr != nil {
		return unkArr
	}
	return nil
}

func walkResourceExprString(ctx context.Context, s string, curPath []any, allowImplicitIf bool, exprs *[]any) any {
	matches := cicd.ExtractExpressionsFromString(s)
	if len(matches) > 0 {
		for _, m := range matches {
			parsed := cicd.ParseExpression(ctx, m)
			*exprs = append(*exprs, projectParsedExpression(parsed, curPath))
		}
		return true
	}
	if allowImplicitIf && len(curPath) == 1 && curPath[0] == "if" && strings.TrimSpace(s) != "" {
		m := cicd.ExpressionMatch{Expression: strings.TrimSpace(s), Terminated: true}
		parsed := cicd.ParseExpression(ctx, m)
		*exprs = append(*exprs, projectParsedExpression(parsed, curPath))
		if !parsed.ConstantReducible {
			return true
		}
	}
	return nil
}

func projectParsedExpression(parsed *cicd.ParsedExpression, exprPath []any) map[string]any {
	contexts, bareIdents, calls := extractExpressionFacts(&parsed.AST)
	out := map[string]any{
		keyRaw:                   parsed.Raw,
		"parse_ok":               parsed.ParseOK,
		keyContexts:              stringsToAny(contexts),
		keyBareIdentifiers:       stringsToAny(bareIdents),
		keyCalls:                 calls,
		"has_secrets_expansion":  parsed.HasSecretsExpansion,
		"has_dynamic_secret_key": parsed.HasDynamicSecretKey,
		"constant_reducible":     parsed.ConstantReducible,
	}
	if len(exprPath) > 0 {
		out[keyPath] = exprPath
	}
	return out
}

type exprFactsCollector struct {
	seenCtx    map[string]struct{}
	seenIdent  map[string]struct{}
	contexts   []string
	bareIdents []string
	calls      []any
}

func (ec *exprFactsCollector) addCtx(s string) {
	s = strings.ToLower(s)
	if s == "" {
		return
	}
	if _, ok := ec.seenCtx[s]; !ok {
		ec.seenCtx[s] = struct{}{}
		ec.contexts = append(ec.contexts, s)
	}
}

func (ec *exprFactsCollector) addIdent(s string) {
	s = strings.ToLower(s)
	if s == "" {
		return
	}
	if _, ok := ec.seenIdent[s]; !ok {
		ec.seenIdent[s] = struct{}{}
		ec.bareIdents = append(ec.bareIdents, s)
	}
}

func (ec *exprFactsCollector) walk(n *cicd.ASTNode, insideCallName bool) {
	if n == nil {
		return
	}
	switch n.Type {
	case astDerefExpr, astIndexExpr, astSubscriptExpr:
		if ctxPath, ok := normalizeContextChain(n); ok {
			ec.addCtx(ctxPath)
			return
		}
		if wildcardPath, ok := normalizeDynamicContextChain(n); ok {
			ec.addCtx(wildcardPath)
		}
		ec.walkChainSubexpressions(n)
		return
	case astIdentifier:
		if !insideCallName {
			ec.addIdent(n.Value)
		}
		return
	case "function_call", "call_expression":
		ec.calls = append(ec.calls, projectExprCall(n))
		for i := range n.Children {
			isFuncName := i == 0 && n.Children[i].Type == astIdentifier
			ec.walk(&n.Children[i], isFuncName)
		}
		return
	}
	for i := range n.Children {
		ec.walk(&n.Children[i], false)
	}
}

func (ec *exprFactsCollector) walkChainSubexpressions(n *cicd.ASTNode) {
	if n == nil {
		return
	}
	switch n.Type {
	case astDerefExpr:
		if len(n.Children) > 0 {
			ec.walkChainSubexpressions(&n.Children[0])
		}
	case astIndexExpr, astSubscriptExpr:
		if len(n.Children) > 0 {
			ec.walkChainSubexpressions(&n.Children[0])
		}
		for i := 1; i < len(n.Children); i++ {
			ec.walk(&n.Children[i], false)
		}
	case astIdentifier:
		// Root of a subscript/deref chain is a context root, not a bare identifier.
	default:
		ec.walk(n, false)
	}
}

func extractExpressionFacts(root *cicd.ASTNode) (contexts, bareIdents []string, calls []any) {
	ec := exprFactsCollector{
		seenCtx:   make(map[string]struct{}),
		seenIdent: make(map[string]struct{}),
		calls:     []any{},
	}
	ec.walk(root, false)
	return ec.contexts, ec.bareIdents, ec.calls
}

// normalizeContextChain converts dot, string-literal, numeric, and wildcard
// bracket access chains rooted at an identifier into a canonical lowercase
// dot-separated context path (e.g. "github.event.commits.0.author.name").
func normalizeContextChain(n *cicd.ASTNode) (string, bool) {
	return normalizeContextChainMode(n, false)
}

// normalizeDynamicContextChain is like normalizeContextChain but also replaces
// dynamic index expressions (e.g. secrets[matrix.key], github.event[env.F])
// with a wildcard segment (`*`) so the accessed context root is never dropped.
func normalizeDynamicContextChain(n *cicd.ASTNode) (string, bool) {
	return normalizeContextChainMode(n, true)
}

func normalizeContextChainMode(n *cicd.ASTNode, allowDynamic bool) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type {
	case astIdentifier:
		return strings.ToLower(n.Value), n.Value != ""
	case "parenthesized_expression":
		if len(n.Children) != 1 {
			return "", false
		}
		return normalizeContextChainMode(&n.Children[0], allowDynamic)
	case astDerefExpr:
		if len(n.Children) == 0 {
			return "", false
		}
		base, ok := normalizeContextChainMode(&n.Children[0], allowDynamic)
		if !ok {
			return "", false
		}
		prop, ok := derefPropertySegment(n)
		if !ok {
			return "", false
		}
		return base + "." + prop, true
	case astIndexExpr, astSubscriptExpr:
		if len(n.Children) < 2 {
			return "", false
		}
		base, ok := normalizeContextChainMode(&n.Children[0], allowDynamic)
		if !ok {
			return "", false
		}
		if seg, ok := staticIndexSegment(&n.Children[1]); ok {
			return base + "." + seg, true
		}
		if allowDynamic {
			return base + ".*", true
		}
		return "", false
	default:
		return "", false
	}
}

func derefPropertySegment(n *cicd.ASTNode) (string, bool) {
	if len(n.Children) == 1 {
		if rest, hasStar := strings.CutSuffix(strings.TrimSpace(n.Value), "*"); hasStar &&
			strings.HasSuffix(strings.TrimSpace(rest), ".") {
			return "*", true
		}
		return "", false
	}
	prop := strings.ToLower(n.Children[len(n.Children)-1].Value)
	return prop, prop != ""
}

func staticIndexSegment(n *cicd.ASTNode) (string, bool) {
	if n == nil {
		return "", false
	}
	if key, ok := unquoteExprString(n); ok && key != "" {
		return strings.ToLower(key), true
	}
	if n.Type == astNumber && n.Value != "" {
		return n.Value, true
	}
	if n.Value == "*" || (n.Type == "ERROR" && strings.TrimSpace(n.Value) == "*") {
		return "*", true
	}
	return "", false
}

func unquoteExprString(n *cicd.ASTNode) (string, bool) {
	if n == nil {
		return "", false
	}
	if n.Type != astString && n.Type != astStringLiteral && n.Type != "string_content" {
		return "", false
	}
	raw := n.Value
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return strings.ReplaceAll(raw[1:len(raw)-1], "''", "'"), true
	}
	return raw, true
}

func projectExprCall(callNode *cicd.ASTNode) map[string]any {
	funcName := ""
	args := []any{}
	for i := range callNode.Children {
		ch := &callNode.Children[i]
		if ch.Type == astIdentifier && funcName == "" {
			funcName = strings.ToLower(ch.Value)
		} else if ch.Type == "argument_list" {
			for j := range ch.Children {
				arg := &ch.Children[j]
				if arg.Type == "," {
					continue
				}
				argCtxs, argIdents, _ := extractExpressionFacts(arg)
				args = append(args, map[string]any{
					keyRaw:             arg.Value,
					"is_literal":       isExprLiteral(arg.Type),
					keyContexts:        stringsToAny(argCtxs),
					keyBareIdentifiers: stringsToAny(argIdents),
				})
			}
		}
	}
	return map[string]any{
		keyName: funcName,
		"args":  args,
	}
}

func isExprLiteral(nodeType string) bool {
	switch nodeType {
	case astString, astStringLiteral, astNumber, "boolean", "true", "false", "null":
		return true
	default:
		return false
	}
}

type exprPlaceholder struct {
	token    string
	orig     string
	contexts []string
}

func analyzeRunShell(ctx context.Context, script, effectiveShell string, explicitShell bool) map[string]any {
	masked, placeholders, hasUnterminated := maskGitHubExpressions(ctx, script)
	if hasUnterminated {
		return map[string]any{
			keyCalls:     []any{},
			keyPipelines: []any{},
			keyScopes:    []any{},
			keyParsed:    false,
			keyComplete:  false,
		}
	}
	argv := githubShellArgv(effectiveShell, explicitShell)
	var facts *shell.Facts
	if len(argv) == 0 {
		facts = shell.Analyze(masked, "")
	} else {
		facts = shell.AnalyzeShell(masked, argv)
	}
	return shellFactsToMap(facts, placeholders)
}

// githubShellArgv maps GitHub Actions' shell selection to the actual argv the
// runner invokes: an explicitly configured built-in `bash` keyword runs with
// `-eo pipefail`, while the implicit Linux/macOS default runs `bash -e`.
// An empty shell stays empty so composite actions without `shell:` or an
// explicitly empty default remain unparsed rather than assuming Bash.
func githubShellArgv(effectiveShell string, explicitShell bool) []string {
	fields := strings.Fields(effectiveShell)
	if len(fields) == 0 {
		return nil
	}
	if len(fields) == 1 && fields[0] == defaultShellBash {
		if explicitShell {
			return []string{fields[0], "-eo", keyPipefail}
		}
		return []string{fields[0], flagDashE}
	}
	return fields
}

func maskGitHubExpressions(ctx context.Context, script string) (masked string, placeholders []exprPlaceholder, hasUnterminated bool) {
	matches := cicd.ExtractExpressionsFromString(script)
	if len(matches) == 0 {
		return script, nil, false
	}
	prefix := "__DDGHAEXPR"
	for strings.Contains(script, prefix) {
		prefix += "X"
	}
	var b strings.Builder
	b.Grow(len(script) + len(matches)*16)
	placeholders = make([]exprPlaceholder, 0, len(matches))
	last := 0
	for i, m := range matches {
		if !m.Terminated {
			hasUnterminated = true
		}
		if m.FullSpan.Start < last {
			continue
		}
		b.WriteString(script[last:m.FullSpan.Start])
		tok := fmt.Sprintf("%s_%d__", prefix, i)
		b.WriteString(tok)
		parsed := cicd.ParseExpression(ctx, m)
		ctxs, _, _ := extractExpressionFacts(&parsed.AST)
		placeholders = append(placeholders, exprPlaceholder{token: tok, orig: m.Full, contexts: ctxs})
		last = m.FullSpan.End
	}
	b.WriteString(script[last:])
	return b.String(), placeholders, hasUnterminated
}

func containsAnyPlaceholder(s string, placeholders []exprPlaceholder) bool {
	for _, p := range placeholders {
		if strings.Contains(s, p.token) {
			return true
		}
	}
	return false
}

func restoreValuePlaceholders(v *shell.Value, placeholders []exprPlaceholder) []string {
	if len(placeholders) == 0 {
		return nil
	}
	text := v.Text
	if !v.Known {
		if v.Raw != "" {
			text = v.Raw
		} else {
			text = v.Pattern
		}
	}
	var exprCtxs []string
	replaced := false
	for _, p := range placeholders {
		if strings.Contains(text, p.token) {
			text = strings.ReplaceAll(text, p.token, p.orig)
			replaced = true
			for _, c := range p.contexts {
				if !slices.Contains(exprCtxs, c) {
					exprCtxs = append(exprCtxs, c)
				}
			}
		}
	}
	if replaced {
		v.Known = false
		v.Text = ""
		v.Pattern = ""
		v.Raw = text
		v.ExactVar = ""
	}
	if len(v.Vars) > 0 {
		cleaned := make([]string, 0, len(v.Vars))
		for _, varName := range v.Vars {
			if !containsAnyPlaceholder(varName, placeholders) {
				cleaned = append(cleaned, varName)
			}
		}
		v.Vars = cleaned
	}
	if v.ExactVar != "" && containsAnyPlaceholder(v.ExactVar, placeholders) {
		v.ExactVar = ""
	}
	return exprCtxs
}

func buildScopePipelineLookup(f *shell.Facts) func(int) (int, int) {
	pipeByScope := make(map[int]int, len(f.Pipelines))
	for i, pl := range f.Pipelines {
		pipeByScope[pl.Scope] = i
	}
	scopeByID := make(map[int]shell.Scope, len(f.Scopes))
	stageIndexByScope := make(map[int]int)
	stageCountByPipe := make(map[int]int)
	for _, sc := range f.Scopes {
		scopeByID[sc.ID] = sc
		if sc.Kind == shell.ScopePipelineStage {
			stageIndexByScope[sc.ID] = stageCountByPipe[sc.Parent]
			stageCountByPipe[sc.Parent]++
		}
	}
	return func(scopeID int) (pipeIdx, stageIdx int) {
		stageIdx = -1
		for cur := scopeID; cur >= 0; {
			sc, ok := scopeByID[cur]
			if !ok {
				break
			}
			switch sc.Kind {
			case shell.ScopeCommandSubstitution, shell.ScopeProcessSubstitution, shell.ScopeFunction:
				return -1, -1
			case shell.ScopePipelineStage:
				if stageIdx < 0 {
					stageIdx = stageIndexByScope[sc.ID]
				}
			}
			if idx, ok := pipeByScope[cur]; ok {
				return idx, stageIdx
			}
			if sc.Parent == cur {
				break
			}
			cur = sc.Parent
		}
		return -1, -1
	}
}

func shellFactsToMap(f *shell.Facts, placeholders []exprPlaceholder) map[string]any {
	findPipeline := buildScopePipelineLookup(f)

	complete := f.Complete
	envMayChange := f.EnvironmentMayChange
	calls := make([]any, 0, len(f.Calls))
	for i := range f.Calls {
		pipeIdx, stageIdx := findPipeline(f.Calls[i].Scope)
		cm, dynExec, dynExpanded := shellCallToMap(&f.Calls[i], pipeIdx, stageIdx, placeholders)
		if dynExec {
			complete = false
			envMayChange = true
		}
		if dynExpanded {
			complete = false
		}
		calls = append(calls, cm)
	}

	pipelines := make([]any, 0, len(f.Pipelines))
	for i, pl := range f.Pipelines {
		pipelines = append(pipelines, map[string]any{
			keyID:       i,
			keyScope:    pl.Scope,
			"shell":     pl.Shell,
			keyPipefail: pl.Pipefail,
			keyKnown:    pl.Known,
			keyDeferred: pl.Deferred,
		})
	}

	scopes := make([]any, 0, len(f.Scopes))
	for _, sc := range f.Scopes {
		scopes = append(scopes, map[string]any{
			keyID:    sc.ID,
			"parent": sc.Parent,
			keyKind:  string(sc.Kind),
		})
	}

	out := map[string]any{
		keyCalls:     calls,
		keyPipelines: pipelines,
		keyScopes:    scopes,
		keyParsed:    f.Parsed,
		keyComplete:  complete,
	}
	if envMayChange {
		out["environment_may_change"] = true
	}
	return out
}

func shellCallToMap(
	c *shell.Invocation,
	pipelineIdx, pipelineStage int,
	placeholders []exprPlaceholder,
) (cm map[string]any, dynExec, dynExpanded bool) {
	var skip map[int]struct{}
	if len(c.ExpandedArgs) > 0 {
		skip = make(map[int]struct{}, len(c.ExpandedArgs))
		for _, idx := range c.ExpandedArgs {
			skip[idx] = struct{}{}
		}
	}
	execVal := c.Executable
	execCtxs := restoreValuePlaceholders(&execVal, placeholders)
	callName := c.Name
	if !execVal.Known {
		callName = ""
		if c.Executable.Known {
			dynExec = true
		}
	}
	args := make([]any, 0, len(c.Arguments))
	for i := range c.Arguments {
		if _, expanded := skip[i]; expanded {
			argVal := c.Arguments[i]
			restoreValuePlaceholders(&argVal, placeholders)
			if !argVal.Known && c.Arguments[i].Known {
				dynExpanded = true
			}
			continue
		}
		argVal := c.Arguments[i]
		argCtxs := restoreValuePlaceholders(&argVal, placeholders)
		args = append(args, shellValueToMap(&argVal, argCtxs))
	}
	cm = map[string]any{
		keyName:       callName,
		"executable":  shellValueToMap(&execVal, execCtxs),
		"arguments":   args,
		keyScope:      c.Scope,
		keyOrder:      c.Order,
		"function":    c.Function,
		keyDeferred:   c.Deferred,
		"conditional": c.Conditional,
	}
	if pipelineIdx >= 0 {
		cm["pipeline"] = pipelineIdx
		if pipelineStage >= 0 {
			cm["pipeline_stage"] = pipelineStage
		}
	}
	if len(c.Redirects) > 0 {
		cm["redirects"] = shellRedirectsToAny(c.Redirects, placeholders)
	}
	if len(c.Wrappers) > 0 {
		cm["wrappers"] = stringsToAny(c.Wrappers)
	}
	if c.DynamicArguments {
		cm["dynamic_arguments"] = true
	}
	if len(c.Guards) > 0 {
		cm["guards"] = shellGuardsToAny(c.Guards)
	}
	return cm, dynExec, dynExpanded
}

func shellRedirectsToAny(redirects []shell.Redirect, placeholders []exprPlaceholder) []any {
	redirs := make([]any, 0, len(redirects))
	for i := range redirects {
		r := &redirects[i]
		targetVal := r.Target
		targetCtxs := restoreValuePlaceholders(&targetVal, placeholders)
		rm := map[string]any{
			"operator": r.Operator,
			"target":   shellValueToMap(&targetVal, targetCtxs),
		}
		if r.FD != "" {
			rm["fd"] = r.FD
		}
		if targetVal.ExactVar != "" {
			rm["target_var"] = targetVal.ExactVar
		}
		if r.Hdoc != nil {
			hdocVal := *r.Hdoc
			hdocCtxs := restoreValuePlaceholders(&hdocVal, placeholders)
			rm["hdoc"] = shellValueToMap(&hdocVal, hdocCtxs)
		}
		redirs = append(redirs, rm)
	}
	return redirs
}

func shellGuardsToAny(guards []shell.Guard) []any {
	out := make([]any, 0, len(guards))
	for _, g := range guards {
		out = append(out, map[string]any{
			keyKind: string(g.Kind),
			keyCall: g.Call,
		})
	}
	return out
}

func shellValueToMap(v *shell.Value, exprCtxs []string) map[string]any {
	text := v.Text
	if !v.Known {
		if v.Pattern != "" {
			text = v.Pattern
		} else {
			text = v.Raw
		}
	}
	m := map[string]any{
		keyValue: v.Text,
		"text":   text,
		keyKnown: v.Known,
	}
	if v.Raw != "" {
		m[keyRaw] = v.Raw
	}
	if v.Pattern != "" {
		m["pattern"] = v.Pattern
	}
	if len(v.Vars) > 0 {
		m["vars"] = stringsToAny(v.Vars)
	}
	if v.ExactVar != "" {
		m["exact_var"] = v.ExactVar
	}
	if len(exprCtxs) > 0 {
		m["expr_contexts"] = stringsToAny(exprCtxs)
	}
	return m
}

func newCICDScopedLocator(file *model.FileMetadata, basePath model.SourcePath) engine.ScopedLocator {
	return func(
		ctx context.Context,
		findingPath []any,
		d *detector.DetectLine,
	) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
		extra := anyPathToSourcePath(findingPath)
		full := make(model.SourcePath, 0, len(basePath)+len(extra))
		full = append(full, basePath...)
		full = append(full, extra...)

		if d != nil {
			// Try the exact path first, then gracefully walk up prefixes if the
			// finding anchors an absent attribute (e.g. ["permissions"] or ["cooldown", "default-days"]).
			for end := len(full); end >= len(basePath); end-- {
				if lines, err := d.DetectPath(ctx, file, full[:end]); err == nil && lines.Line > 0 {
					return lines, file, nil
				}
			}
		}

		// Fallback to line 1 of the file if DetectPath is unavailable.
		lines := file.Lines()
		line := 1
		if file.YAMLSourceLine > 0 {
			line = file.YAMLSourceLine
		}
		lineText := ""
		if line-1 < len(lines) {
			lineText = lines[line-1]
		}
		loc := model.ResourceLocation{
			Start: model.ResourceLine{Line: line, Col: 1},
			End:   model.ResourceLine{Line: line, Col: len(lineText) + 1},
		}
		return model.VulnerabilityLines{
			Line:                   line,
			LineWithVulnerability:  lineText,
			VulnLines:              detector.GetAdjacentVulnLines(line-1, defaultAdjacentLine, lines),
			ResolvedFile:           file.FilePath,
			BlockLocation:          loc,
			VulnerablilityLocation: loc,
		}, file, nil
	}
}

func anyPathToSourcePath(pathSegs []any) model.SourcePath {
	if len(pathSegs) == 0 {
		return nil
	}
	sp := make(model.SourcePath, 0, len(pathSegs))
	for _, seg := range pathSegs {
		switch s := seg.(type) {
		case string:
			sp = append(sp, model.PathSegment{Key: s})
		case json.Number:
			if n, err := s.Int64(); err == nil {
				sp = append(sp, model.PathSegment{IsIndex: true, Index: int(n)})
			}
		case float64:
			sp = append(sp, model.PathSegment{IsIndex: true, Index: int(s)})
		case int:
			sp = append(sp, model.PathSegment{IsIndex: true, Index: s})
		}
	}
	return sp
}

func sanitizeMap(src map[string]any, omit map[string]bool) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		if isInternalKey(k) || omit[k] {
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(val any) any {
	switch v := val.(type) {
	case map[string]any:
		return sanitizeMap(v, nil)
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = sanitizeValue(elem)
		}
		return out
	default:
		return val
	}
}

func isInternalKey(k string) bool {
	return k == "_dd_lines" || k == "_kics_lines"
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if isInternalKey(k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedJobKeys(m map[string]any) []string {
	return sortedMapKeys(m)
}

func addResource(unit *engine.ScopedUnit, schemaType string, res *engine.ScopedResource) {
	unit.Resources[schemaType] = append(unit.Resources[schemaType], res)
	unit.ByID[res.ID] = res
}

func addRef(from *engine.ScopedResource, fromType string, to *engine.ScopedResource, targetType, attrPath string) {
	if from == nil || to == nil {
		return
	}
	if from.Refs == nil {
		from.Refs = make(map[string]map[string][]string)
	}
	if from.Refs[targetType] == nil {
		from.Refs[targetType] = make(map[string][]string)
	}
	from.Refs[targetType][attrPath] = append(from.Refs[targetType][attrPath], to.ID)

	if to.ReferencedBy == nil {
		to.ReferencedBy = make(map[string]map[string][]string)
	}
	if to.ReferencedBy[fromType] == nil {
		to.ReferencedBy[fromType] = make(map[string][]string)
	}
	to.ReferencedBy[fromType][attrPath] = append(to.ReferencedBy[fromType][attrPath], from.ID)
}

func stringsToAny(src []string) []any {
	out := make([]any, len(src))
	for i, s := range src {
		out[i] = s
	}
	return out
}

func scopedUnitID(filePath, repoPath string, docIdx, totalDocs int) string {
	base := filepath.ToSlash(filepath.Clean(filePath))
	if repoPath != "" {
		if rel, err := filepath.Rel(repoPath, filePath); err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
			base = filepath.ToSlash(rel)
		}
	}
	if totalDocs > 1 {
		return base + "#" + strconv.Itoa(docIdx)
	}
	return base
}
