/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package terraform

import (
	"bytes"
	"context"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/converter"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/hclcache"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/localdata"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/gocty"
)

// jsonDataReference matches a read of the data namespace anywhere in JSON
// configuration, whatever spacing or wrapping the template expression uses. A
// false positive only costs an extra render pass.
var jsonDataReference = regexp.MustCompile(`\bdata\s*\.`)

// localDataMarkers are cheap content gates before parsing; the parser still
// matches block types exactly.
var localDataMarkers = func() [][]byte {
	types := localdata.Types()
	out := make([][]byte, len(types))
	for i, typ := range types {
		out[i] = []byte(typ)
	}
	return out
}()

// localDataBlock is a data block of a type localdata renders.
type localDataBlock struct {
	typ, name string
	source    localdata.Source
	body      hcl.Body
	src       []byte
	json      bool
	readsData bool
}

// renderDataSources renders the data sources of a directory that Terraform
// computes from configuration alone into the data variable, so the resources
// referencing their attributes read the rendered value. The locals reading
// data are evaluated again, with localVars as var (see dirInputVariables).
func renderDataSources(
	ctx context.Context, fsys vfs.FS, currentPath string, inputVariables converter.VariableMap, localVars cty.Value,
	allow map[string]struct{}, keep string,
) converter.VariableMap {
	contextLogger := logger.FromContext(ctx)
	blocks, decls := collectLocalDataFiles(ctx, fsys, currentPath, allow, keep)
	if len(blocks) == 0 {
		return inputVariables
	}
	locals := decls.all()
	readsData := false
	for i := range blocks {
		readsData = readsData || blocks[i].readsData
	}
	// A block reading its own result has no value Terraform would compute,
	// and each pass would feed it its previous result: it is left unrendered.
	blocks = dropCyclicData(ctx, currentPath, blocks, locals)
	// Locals that read data only resolve after a data pass, so keep their
	// expressions and refresh them when data grows.
	assignments := dataDependentLocals(locals)
	// The refresh keeps only the locals reading nothing but var, data, path
	// and declared locals, and that set depends only on the directory, so it
	// is filtered once here instead of on every pass. The scope values are
	// never read by the filter, only their names.
	var (
		evalCtx     localEvalContext
		refreshable []localAssignment
	)
	if len(assignments) > 0 {
		evalCtx = newLocalEvalContext(fsys, currentPath)
		scope := map[string]cty.Value{varReference: cty.DynamicVal, terraformDataIdentifier: cty.DynamicVal}
		if evalCtx.path != cty.NilVal {
			scope[pathReference] = evalCtx.path
		}
		refreshable = refreshableLocals(assignments, locals, scope, evalCtx.funcs)
	}
	var rendered map[string]map[string]map[string]string
	// Each pass exposes one more link of a dependency chain through data or
	// locals, so a chain can be at most as long as the blocks plus locals.
	for pass := 0; pass <= len(blocks)+len(assignments); pass++ {
		next := renderLocalData(ctx, blocks, inputVariables)
		data, err := gocty.ToCtyValue(next, cty.Map(cty.Map(cty.Map(cty.String))))
		if err != nil {
			contextLogger.Error().Msgf("Error trying to convert data sources to cty value: %s", err)
			return inputVariables
		}
		inputVariables["data"] = data
		localsChanged := false
		if len(refreshable) > 0 {
			localsChanged = refreshLocals(inputVariables, localVars, locals, refreshable, evalCtx)
		}
		if rendered != nil && reflect.DeepEqual(rendered, next) && !localsChanged {
			break
		}
		rendered = next
		if !readsData && !localsChanged {
			break
		}
	}
	return inputVariables
}

// collectLocalDataFiles reads the configuration files of dir for the data
// blocks localdata renders and the locals assignments, in file order. An
// unreadable file is skipped.
func collectLocalDataFiles(
	ctx context.Context, fsys vfs.FS, dir string, allow map[string]struct{}, keep string,
) (blocks []localDataBlock, decls localDeclarations) {
	contextLogger := logger.FromContext(ctx)
	for _, tfFile := range hclConfigFiles(ctx, fsys, dir, allow, keep) {
		content, readErr := tfmodules.ReadConfigFile(ctx, fsys, tfFile, "")
		if readErr != nil {
			contextLogger.Debug().Msgf("Error trying to read file %s for data source.", tfFile)
			continue
		}
		wantsData := fileMayDeclareLocalData(content)
		wantsLocals := bytes.Contains(content, localsMarker)
		if !wantsData && !wantsLocals {
			continue
		}
		fileBlocks, fileLocals := parseLocalDataFile(ctx, content, tfFile, wantsData, wantsLocals)
		blocks = append(blocks, fileBlocks...)
		decls.add(tfFile, fileLocals)
	}
	return blocks, decls
}

// dropCyclicData returns blocks without those in a data reference cycle,
// which are then read as written.
func dropCyclicData(ctx context.Context, dir string, blocks []localDataBlock, locals []localAssignment) []localDataBlock {
	reads := make(map[string][]hcl.Traversal, len(blocks))
	for i := range blocks {
		key := DataKey(blocks[i].typ, blocks[i].name)
		reads[key] = append(reads[key], BodyTraversals(blocks[i].body)...)
	}
	localReads := make(map[string][]hcl.Traversal, len(locals))
	for _, local := range locals {
		localReads[local.name] = local.expr.Variables()
	}
	cyclic := DataCycles(reads, localReads)
	if len(cyclic) == 0 {
		return blocks
	}
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msgf("data reference cycle in %s; the blocks are read as written", dir)
	kept := blocks[:0:0]
	for i := range blocks {
		if !cyclic[DataKey(blocks[i].typ, blocks[i].name)] {
			kept = append(kept, blocks[i])
		}
	}
	return kept
}

// DataKey names a data block in the graph DataCycles reads.
func DataKey(typ, name string) string {
	return terraformDataIdentifier + "." + typ + "." + name
}

// DataCycles returns the data blocks, named by DataKey, that read their own
// result, directly or through other data blocks and locals. Terraform rejects
// such a cycle. Evaluating one anyway feeds the block its previous result on
// every pass, and a function such as jsonencode nests that result once more,
// so its size doubles with each pass. reads gives the traversals each block's
// configuration reads, locals those of each local. A constant type and name
// select one block. A constant type with no single name selects every block of
// that type, and a data reference that does not name a type selects every data
// block: evaluation reads that whole object, which includes the block being
// rendered. A local reference that does not name one local selects every
// local, for the same reason. Inside a dynamic block's content the iterator
// name shadows a local of that name.
func DataCycles(reads, locals map[string][]hcl.Traversal) map[string]bool {
	byType := make(map[string][]string, len(reads))
	allData := make([]string, 0, len(reads))
	for key := range reads {
		allData = append(allData, key)
		if typ, ok := dataKeyType(key); ok {
			byType[typ] = append(byType[typ], key)
		}
	}
	allLocals := make([]string, 0, len(locals))
	for name := range locals {
		allLocals = append(allLocals, "local."+name)
	}
	edges := make(map[string][]string, len(reads)+len(locals))
	for key, traversals := range reads {
		edges[key] = dataEdges(traversals, byType, allData, allLocals)
	}
	for name, traversals := range locals {
		edges["local."+name] = dataEdges(traversals, byType, allData, allLocals)
	}
	var cyclic map[string]bool
	for key := range reads {
		if reachesItself(edges, key) {
			if cyclic == nil {
				cyclic = map[string]bool{}
			}
			cyclic[key] = true
		}
	}
	return cyclic
}

// BodyTraversals returns the traversals a block body reads: those of its
// attributes and nested blocks, or, for a JSON body, of its attributes, which
// hold its nested blocks as objects.
func BodyTraversals(body hcl.Body) []hcl.Traversal {
	if native, ok := body.(*hclsyntax.Body); ok {
		return nativeBodyTraversals(nil, native)
	}
	attrs, _ := body.JustAttributes()
	var out []hcl.Traversal
	for _, attr := range attrs {
		out = append(out, attr.Expr.Variables()...)
	}
	return out
}

func nativeBodyTraversals(out []hcl.Traversal, body *hclsyntax.Body) []hcl.Traversal {
	return bodyTraversals(out, body, nil)
}

// bodyTraversals walks body. shadowed holds the dynamic iterator names in
// scope, which hide a local of the same name inside their content.
func bodyTraversals(out []hcl.Traversal, body *hclsyntax.Body, shadowed []string) []hcl.Traversal {
	for _, attr := range body.Attributes {
		out = appendUnshadowed(out, attr.Expr.Variables(), shadowed)
	}
	for _, block := range body.Blocks {
		out = blockTraversals(out, block, shadowed)
	}
	return out
}

func blockTraversals(out []hcl.Traversal, block *hclsyntax.Block, shadowed []string) []hcl.Traversal {
	if !dynamicblock.Is(block) {
		return bodyTraversals(out, block.Body, shadowed)
	}
	for name, attr := range block.Body.Attributes {
		// iterator names the loop variable. It is not a read of that value.
		if name == "iterator" {
			continue
		}
		out = appendUnshadowed(out, attr.Expr.Variables(), shadowed)
	}
	inContent := make([]string, len(shadowed)+1)
	copy(inContent, shadowed)
	inContent[len(shadowed)] = dynamicblock.IteratorName(block)
	for _, inner := range block.Body.Blocks {
		if inner.Type == "content" {
			out = bodyTraversals(out, inner.Body, inContent)
			continue
		}
		out = blockTraversals(out, inner, shadowed)
	}
	return out
}

func appendUnshadowed(out, traversals []hcl.Traversal, shadowed []string) []hcl.Traversal {
	for _, traversal := range traversals {
		if slices.Contains(shadowed, traversal.RootName()) {
			continue
		}
		out = append(out, traversal)
	}
	return out
}

// staticStepName returns the name an attribute or a constant string index
// gives a reference step.
func staticStepName(step hcl.Traverser) (string, bool) {
	switch s := step.(type) {
	case hcl.TraverseAttr:
		return s.Name, true
	case hcl.TraverseIndex:
		if s.Key.IsKnown() && !s.Key.IsNull() && s.Key.Type() == cty.String {
			return s.Key.AsString(), true
		}
	}
	return "", false
}

// cycleStepName is a step evaluation can slice out of a root object. An empty
// index or one containing "." is excluded: evaluation reads the whole object
// for those, so they must not select a single block.
func cycleStepName(step hcl.Traverser) (string, bool) {
	name, ok := staticStepName(step)
	if !ok || name == "" || strings.ContainsAny(name, ".\x00") {
		return "", false
	}
	return name, true
}

func dataKeyType(key string) (string, bool) {
	rest, ok := strings.CutPrefix(key, terraformDataIdentifier+".")
	if !ok {
		return "", false
	}
	typ, _, ok := strings.Cut(rest, ".")
	return typ, ok && typ != ""
}

// dataEdges returns the data blocks and locals the traversals read. byType,
// allData and allLocals are the blocks and locals in this scope; a reference
// evaluation cannot narrow selects all of them.
func dataEdges(traversals []hcl.Traversal, byType map[string][]string, allData, allLocals []string) []string {
	var out []string
	for _, traversal := range traversals {
		out = appendTraversalEdges(out, traversal, byType, allData, allLocals)
	}
	return out
}

func appendTraversalEdges(out []string, traversal hcl.Traversal, byType map[string][]string, allData, allLocals []string) []string {
	switch traversal.RootName() {
	case blockTypeLocalReference:
		if name, ok := specificLocal(traversal); ok {
			return append(out, "local."+name)
		}
		return append(out, allLocals...)
	case terraformDataIdentifier:
		switch kind, typ, name := classifyData(traversal); kind {
		case dataOne:
			return append(out, DataKey(typ, name))
		case dataType:
			return append(out, byType[typ]...)
		case dataAll:
			return append(out, allData...)
		}
	}
	return out
}

type dataRefKind int

const (
	dataOne dataRefKind = iota + 1
	dataType
	dataAll
)

// classifyData reports how much of data a traversal reads. A constant type and
// name is one block. A constant type whose name is missing or not a single
// step is every block of that type. Anything else that still roots at data is
// every data block.
func classifyData(traversal hcl.Traversal) (kind dataRefKind, typ, name string) {
	if len(traversal) < 2 {
		return dataAll, "", ""
	}
	typ, ok := cycleStepName(traversal[1])
	if !ok {
		return dataAll, "", ""
	}
	if len(traversal) < 3 {
		return dataType, typ, ""
	}
	name, ok = cycleStepName(traversal[2])
	if !ok {
		return dataType, typ, ""
	}
	return dataOne, typ, name
}

func specificLocal(traversal hcl.Traversal) (string, bool) {
	if len(traversal) < 2 {
		return "", false
	}
	return cycleStepName(traversal[1])
}

// reachesItself reports whether a path of at least one edge leads from start
// back to start.
func reachesItself(edges map[string][]string, start string) bool {
	seen := map[string]bool{}
	stack := append([]string(nil), edges[start]...)
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node == start {
			return true
		}
		if seen[node] {
			continue
		}
		seen[node] = true
		stack = append(stack, edges[node]...)
	}
	return false
}

func renderLocalData(
	ctx context.Context, blocks []localDataBlock, inputVariables converter.VariableMap,
) map[string]map[string]map[string]string {
	evalCtx := &hcl.EvalContext{Variables: inputVariables, Functions: functions.TerraformFuncs}
	out := map[string]map[string]map[string]string{}
	for i := range blocks {
		b := &blocks[i]
		eval := (&partial.Renderer{Ctx: evalCtx, Source: partial.BytesSource(b.src)}).Render
		if b.json {
			eval = jsonEval(evalCtx, b.src)
		}
		attrs := b.source(ctx, b.body, eval)
		if attrs == nil {
			continue
		}
		if out[b.typ] == nil {
			out[b.typ] = map[string]map[string]string{}
		}
		out[b.typ][b.name] = attrs
	}
	return out
}

// jsonEval evaluates JSON configuration expressions, rendering what does not
// resolve from its source text.
func jsonEval(evalCtx *hcl.EvalContext, src []byte) localdata.EvalFunc {
	var eval localdata.EvalFunc
	eval = func(expr hcl.Expression) (cty.Value, bool) {
		if inner, vars, ok := partial.Unbind(expr); ok {
			return jsonEval(partial.Scope(evalCtx, vars), src)(inner)
		}
		v, diags := expr.Value(evalCtx)
		if !diags.HasErrors() && v.IsWhollyKnown() {
			return v, true
		}
		items, listDiags := hcl.ExprList(expr)
		if listDiags.HasErrors() {
			if rendered, ok := renderJSONTemplate(expr, evalCtx, src); ok {
				return rendered, true
			}
			return cty.StringVal(wrapJSONRange(expr.Range(), "", src)), true
		}
		if len(items) == 0 {
			return cty.EmptyTupleVal, true
		}
		elems := make([]cty.Value, len(items))
		for i, item := range items {
			elems[i], _ = eval(item)
		}
		return cty.TupleVal(elems), true
	}
	return eval
}

// renderJSONTemplate renders a JSON string holding a template, keeping the
// parts that do not resolve as text apart from those that do.
func renderJSONTemplate(expr hcl.Expression, evalCtx *hcl.EvalContext, src []byte) (cty.Value, bool) {
	r := expr.Range()
	if r.Start.Byte < 0 || r.End.Byte > len(src) || r.Start.Byte >= r.End.Byte {
		return cty.NilVal, false
	}
	unquoted, err := strconv.Unquote(strings.TrimSpace(string(src[r.Start.Byte:r.End.Byte])))
	if err != nil || !strings.Contains(unquoted, "${") {
		return cty.NilVal, false
	}
	quoted := []byte(strconv.Quote(unquoted))
	parsed, diags := hclsyntax.ParseExpression(quoted, "", hcl.InitialPos)
	if diags.HasErrors() {
		return cty.NilVal, false
	}
	return (&partial.Renderer{Ctx: evalCtx, Source: partial.BytesSource(quoted)}).Render(parsed)
}

// localsMarker is a cheap content gate before parsing for locals blocks.
var localsMarker = []byte(blockTypeLocals)

// parseLocalDataFile parses a configuration file once for the local data
// blocks it declares and the locals it assigns.
func parseLocalDataFile(
	ctx context.Context, content []byte, tfFile string, wantsData, wantsLocals bool,
) (blocks []localDataBlock, locals []localAssignment) {
	if tfpath.IsJSONConfig(tfFile) {
		return jsonLocalDataFile(ctx, content, tfFile, wantsData, wantsLocals)
	}
	parsedFile, diags := hclcache.ParseConfig(ctx, content, tfFile)
	if parsedFile == nil || diags.HasErrors() {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Error trying to parse file %s for data source.", tfFile)
		return nil, nil
	}
	body, ok := parsedFile.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil
	}
	if wantsLocals {
		locals = localAssignmentsFromBody(body)
	}
	if !wantsData {
		return nil, locals
	}
	for _, block := range body.Blocks {
		if block.Type != terraformDataIdentifier || len(block.Labels) < 2 {
			continue
		}
		source, ok := localdata.Lookup(block.Labels[0])
		if !ok {
			continue
		}
		blocks = append(blocks, localDataBlock{
			typ:       block.Labels[0],
			name:      block.Labels[1],
			source:    source,
			body:      block.Body,
			src:       content,
			readsData: bodyReadsData(block.Body),
		})
	}
	return blocks, locals
}

func bodyReadsData(body *hclsyntax.Body) bool {
	reads := false
	_ = hclsyntax.VisitAll(body, func(node hclsyntax.Node) hcl.Diagnostics {
		if expr, ok := node.(*hclsyntax.ScopeTraversalExpr); ok && expr.Traversal.RootName() == terraformDataIdentifier {
			reads = true
		}
		return nil
	})
	return reads
}

func jsonLocalDataFile(
	ctx context.Context, src []byte, filename string, wantsData, wantsLocals bool,
) (blocks []localDataBlock, locals []localAssignment) {
	parsed, diags := hcljson.Parse(src, filename)
	if diags.HasErrors() {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Error trying to parse file %s for data source.", filename)
		return nil, nil
	}
	content, _, _ := parsed.Body.PartialContent(jsonConfigSchema)
	if content == nil {
		return nil, nil
	}
	readsData := jsonDataReference.Match(src)
	for _, block := range content.Blocks {
		switch {
		case block.Type == blockTypeLocals && wantsLocals:
			locals = append(locals, jsonLocalAssignments(block.Body)...)
		case block.Type == terraformDataIdentifier && wantsData && len(block.Labels) >= 2:
			source, ok := localdata.Lookup(block.Labels[0])
			if !ok {
				continue
			}
			blocks = append(blocks, localDataBlock{
				typ:       block.Labels[0],
				name:      block.Labels[1],
				source:    source,
				body:      block.Body,
				src:       src,
				json:      true,
				readsData: readsData,
			})
		}
	}
	return blocks, locals
}

// fileMayDeclareLocalData is a fast precheck before parsing. A literal
// substring match covers the common case; lexing handles block type labels
// spelled with escapes that do not appear verbatim in source bytes.
func fileMayDeclareLocalData(content []byte) bool {
	for _, marker := range localDataMarkers {
		if bytes.Contains(content, marker) {
			return true
		}
	}
	if !bytes.Contains(content, []byte(`\u`)) && !bytes.Contains(content, []byte(`\U`)) {
		return false
	}
	return scanForLocalDataBlock(content)
}

func scanForLocalDataBlock(content []byte) bool {
	tokens, diags := hclsyntax.LexConfig(content, "", hcl.InitialPos)
	if diags.HasErrors() {
		return false
	}
	for i := 0; i < len(tokens); i++ {
		if tokens[i].Type != hclsyntax.TokenIdent || string(tokens[i].Bytes) != terraformDataIdentifier {
			continue
		}
		label, next := decodeQuotedBlockLabel(tokens, i+1)
		if _, ok := localdata.Lookup(label); ok {
			return true
		}
		i = next
	}
	return false
}

func decodeQuotedBlockLabel(tokens hclsyntax.Tokens, start int) (label string, next int) {
	for start < len(tokens) {
		switch tokens[start].Type {
		case hclsyntax.TokenNewline, hclsyntax.TokenComment:
			start++
		case hclsyntax.TokenOQuote:
			goto parseQuoted
		default:
			return "", start
		}
	}
	return "", start

parseQuoted:
	var b strings.Builder
	for j := start + 1; j < len(tokens); j++ {
		switch tokens[j].Type {
		case hclsyntax.TokenCQuote:
			return b.String(), j
		case hclsyntax.TokenQuotedLit:
			s, litDiags := hclsyntax.ParseStringLiteralToken(tokens[j])
			if litDiags.HasErrors() {
				return "", j
			}
			b.WriteString(s)
		default:
			return "", j
		}
	}
	return "", start
}
