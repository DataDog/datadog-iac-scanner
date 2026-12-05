/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package shell

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	cdCommand       = "cd"
	sourceCommand   = "source"
	shellSetCommand = "set"
	evalCommand     = "eval"
	opDupOut        = ">&"
	opDupIn         = "<&"
	opAppendAll     = "&>>"
	opAppend        = ">>"

	maxShellDepth  = 16
	maxFactNodes   = 50000
	maxFactNesting = 256
	// maxScriptBytes caps cumulative bytes parsed by mvdan.cc/sh/v3/syntax.
	// Keeping it at 128 KiB bounds worst-case parser recursion depth regardless
	// of shell syntax (deep arithmetic, heredoc-wrapped parens, unary chains).
	maxScriptBytes = 128 << 10
)

// stmtOutcome separates the call whose success establishes that a statement
// succeeded from the call whose failure establishes that it failed.
// For `A && B`, success proves B succeeded, but failure may come from A or B.
// For `A || B`, failure proves B failed, but success may come from A or B.
type stmtOutcome struct {
	successCall int
	failureCall int
}

var noOutcome = stmtOutcome{successCall: -1, failureCall: -1}

type pipelineStage struct {
	stmt    *syntax.Stmt
	pipeAll bool
}

type factBuilder struct {
	result    *Facts
	nodes     int
	bytes     int
	options   map[int]shellOptions
	functions map[int]map[string]bool
	envFD     map[string]Redirect
	// nested is the span of the argument holding the nested script being walked.
	nested *Span
}

// Analyze parses a shell script using a shell specification string (e.g. "sh",
// "bash -o pipefail", "/usr/bin/bash") and projects scanner-owned command facts.
func Analyze(script, shellSpec string) *Facts {
	fields := strings.Fields(shellSpec)
	if len(fields) == 0 {
		builder := newFactBuilder()
		builder.diagnostic("unsupported shell: " + shellSpec)
		return builder.finish()
	}
	return AnalyzeShell(script, fields)
}

// AnalyzeShell parses a shell script while retaining explicit shell option
// state from argv (e.g. []string{"/bin/bash", "-eo", "pipefail", "-c"}).
func AnalyzeShell(script string, argv []string) *Facts {
	if len(argv) == 0 {
		return AnalyzeShell(script, []string{sh})
	}
	builder := newFactBuilder()
	values := make([]Value, len(argv))
	for i, arg := range argv {
		values[i] = Value{Text: arg, Known: true}
	}
	if unwrapped, _, ok := unwrap(values, false); ok && len(unwrapped) > 0 {
		values = unwrapped
	}
	shellArg := values[0].Text
	initial := shellOptions{shell: normalizeShell(shellArg), known: true}
	builder.options[0] = parseShellArgv(initial, values).options
	builder.script(script, shellArg, 0, false, false, 0)
	return builder.finish()
}

// AnalyzeArgv preserves exec-form arguments literally, then recognizes known
// wrappers and explicit shell -c scripts. No shell expansion is applied to argv.
func AnalyzeArgv(argv []string) *Facts {
	builder := newFactBuilder()
	values := make([]Value, len(argv))
	for i, arg := range argv {
		values[i] = Value{Text: arg, Known: true}
	}
	builder.call(values, nil, Span{}, 0, false, false, 0, false)
	return builder.finish()
}

func newFactBuilder() *factBuilder {
	return &factBuilder{
		result:    &Facts{Calls: []Invocation{}, Scopes: []Scope{{ID: 0, Parent: -1, Kind: ScopeScript}}, Complete: true},
		functions: make(map[int]map[string]bool),
		options:   map[int]shellOptions{0: {known: true}},
	}
}

func (b *factBuilder) finish() *Facts {
	b.result.PackageCommands = packageCommands(b.result.Calls)
	return b.result
}

func isShellBuiltinCall(call *Invocation, shellForm bool) bool {
	if !shellForm || call.Function || !call.Executable.Known || call.Executable.Text != call.Name {
		return false
	}
	for _, wrapper := range call.Wrappers {
		if wrapper != commandBuiltin {
			return false
		}
	}
	return true
}

func environmentChangingCommand(name string) bool {
	switch name {
	case ".", sourceCommand, evalCommand, cdCommand, "export", "unset", shellSetCommand,
		"read", "mapfile", "readarray", "getopts":
		return true
	default:
		return false
	}
}

func (b *factBuilder) nodeSpan(node syntax.Node) Span {
	if b.nested != nil {
		return *b.nested
	}
	return rawSpan(node)
}

func rawSpan(node syntax.Node) Span {
	return Span{Start: int(node.Pos().Offset()), End: int(node.End().Offset())}
}

func (b *factBuilder) diagnostic(message string) {
	b.result.Complete = false
	for _, existing := range b.result.Diagnostics {
		if existing == message {
			return
		}
	}
	b.result.Diagnostics = append(b.result.Diagnostics, message)
}

func (b *factBuilder) scope(parent int, kind ScopeKind) int {
	id := len(b.result.Scopes)
	b.result.Scopes = append(b.result.Scopes, Scope{ID: id, Parent: parent, Kind: kind})
	b.options[id] = b.options[parent]
	return id
}

func (b *factBuilder) script(script, shellName string, scope int, deferred, conditional bool, depth int) bool {
	if depth >= maxShellDepth || b.bytes+len(script) > maxScriptBytes {
		b.diagnostic("shell analysis limit reached")
		return false
	}
	variant, ok := shellLangVariant(shellName)
	if !ok {
		b.diagnostic("unsupported shell: " + shellName)
		return false
	}
	b.bytes += len(script)
	file, err := syntax.NewParser(syntax.Variant(variant)).Parse(strings.NewReader(script), "")
	if err != nil {
		b.diagnostic("invalid shell syntax")
		if variant != syntax.LangPOSIX {
			return false
		}
		if b.bytes+len(script) > maxScriptBytes {
			b.diagnostic("shell analysis limit reached")
			return false
		}
		// Best-effort fallback for bashisms (e.g. `&>log`) written under default /bin/sh.
		b.bytes += len(script)
		file, err = syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
		if err != nil {
			return false
		}
	}
	if depth == 0 {
		b.result.Parsed = true
	}
	b.walkStmts(file.Stmts, script, scope, deferred, conditional, depth, 0)
	return true
}

func (b *factBuilder) walkStmts(
	stmts []*syntax.Stmt, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	last := noOutcome
	for _, stmt := range stmts {
		last = b.walkStmt(stmt, source, scope, deferred, conditional, depth, nesting)
	}
	return last
}

func (b *factBuilder) walkStmt(stmt *syntax.Stmt, source string, scope int, deferred, conditional bool, depth, nesting int) stmtOutcome {
	if stmt == nil {
		return noOutcome
	}
	if b.nodes >= maxFactNodes || nesting > maxFactNesting {
		b.diagnostic("shell analysis limit reached")
		return noOutcome
	}
	b.nodes++
	stmtScope := scope
	if stmt.Background || stmt.Coprocess {
		stmtScope = b.scope(scope, ScopeBackground)
	}
	for _, redir := range stmt.Redirs {
		b.walkSubstitutions(redir, source, stmtScope, deferred, conditional, depth, nesting+1)
	}
	if len(stmt.Redirs) > 0 {
		prevFD := b.envFD
		nextFD := cloneFDMap(prevFD, len(stmt.Redirs))
		applyRedirectList(nextFD, extractRedirects(stmt.Redirs, source))
		b.envFD = nextFD
		defer func() { b.envFD = prevFD }()
	}
	last := b.walkCmd(stmt.Cmd, source, stmtScope, deferred, conditional, depth, nesting+1)
	if stmt.Background || stmt.Coprocess || stmt.Negated {
		return noOutcome
	}
	return last
}

func cloneFDMap(src map[string]Redirect, extra int) map[string]Redirect {
	dst := make(map[string]Redirect, len(src)+extra)
	for k := range src {
		dst[k] = src[k]
	}
	return dst
}

func extractRedirects(redirs []*syntax.Redirect, source string) []Redirect {
	out := make([]Redirect, 0, len(redirs))
	for _, r := range redirs {
		if r == nil {
			continue
		}
		op := r.Op.String()
		fd := defaultRedirectFD(op)
		explicitFD := false
		if r.N != nil && r.N.Value != "" {
			fd = canonicalFD(r.N.Value)
			explicitFD = true
		}
		redir := Redirect{
			Operator:   op,
			FD:         fd,
			ExplicitFD: explicitFD,
		}
		if r.Word != nil {
			redir.Target = wordValue(r.Word, sliceSpan(source, rawSpan(r.Word)))
			redir.TargetVar = redir.Target.ExactVar
		}
		if r.Hdoc != nil {
			quoted := wordHasQuotesOrEscapes(r.Word)
			hv := hdocValue(r.Hdoc, sliceSpan(source, rawSpan(r.Hdoc)), quoted)
			redir.Hdoc = &hv
		}
		out = append(out, redir)
	}
	return out
}

func sliceSpan(source string, span Span) string {
	if span.Start >= 0 && span.End <= len(source) && span.Start <= span.End {
		return source[span.Start:span.End]
	}
	return ""
}

func defaultRedirectFD(op string) string {
	if strings.HasPrefix(op, "<") {
		return "0"
	}
	return "1"
}

func canonicalFD(val string) string {
	trimmed := strings.TrimLeft(val, "0")
	if trimmed == "" {
		return "0"
	}
	return trimmed
}

func isASCIIUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func applyRedirectList(byFD map[string]Redirect, list []Redirect) {
	for i := range list {
		r := list[i]
		if isBothOutErrRedirect(&r) {
			singleOp := ">"
			if r.Operator == opAppendAll {
				singleOp = opAppend
			}
			r1 := r
			r1.FD = "1"
			r1.Operator = singleOp
			r1.ExplicitFD = true
			r2 := r
			r2.FD = "2"
			r2.Operator = singleOp
			r2.ExplicitFD = true
			byFD["1"] = r1
			byFD["2"] = r2
			continue
		}
		fd := r.FD
		if fd == "" {
			fd = defaultRedirectFD(r.Operator)
		}
		if _, exists := byFD[fd]; exists && isNoopRedirect(fd, &r) {
			continue
		}
		if (r.Operator == opDupOut || r.Operator == opDupIn) && r.Target.Known && isASCIIUint(r.Target.Text) {
			if src, ok := byFD[canonicalFD(r.Target.Text)]; ok {
				dup := src
				dup.FD = fd
				byFD[fd] = dup
				continue
			}
		}
		r.FD = fd
		byFD[fd] = r
	}
}

func isBothOutErrRedirect(r *Redirect) bool {
	if strings.HasPrefix(r.Operator, "&") {
		return true
	}
	// Bash `>&file` (without explicit FD and non-numeric/non-`-` target) redirects stdout+stderr.
	if r.Operator != opDupOut || r.ExplicitFD {
		return false
	}
	return !r.Target.Known || (!isASCIIUint(r.Target.Text) && r.Target.Text != "-")
}

func isNoopRedirect(fd string, r *Redirect) bool {
	if !r.Target.Known {
		return false
	}
	if (r.Operator == opDupOut || r.Operator == opDupIn) && isASCIIUint(r.Target.Text) && canonicalFD(r.Target.Text) == fd {
		return true
	}
	return fd == "1" && (r.Target.Text == "/dev/stdout" || r.Target.Text == "/dev/fd/1")
}

func orderedRedirectsByFD(byFD map[string]Redirect) []Redirect {
	if len(byFD) == 0 {
		return nil
	}
	order := []string{"1", "0", "2"}
	var extra []string
	for fd := range byFD {
		if fd != "1" && fd != "0" && fd != "2" {
			extra = append(extra, fd)
		}
	}
	slices.Sort(extra)
	order = append(order, extra...)
	out := make([]Redirect, 0, len(byFD))
	for _, fd := range order {
		if r, ok := byFD[fd]; ok {
			out = append(out, r)
		}
	}
	return out
}

func (b *factBuilder) walkCmd(cmd syntax.Command, source string, scope int, deferred, conditional bool, depth, nesting int) stmtOutcome {
	if cmd == nil {
		return noOutcome
	}
	switch node := cmd.(type) {
	case *syntax.BinaryCmd:
		return b.walkBinaryCmd(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.IfClause:
		return b.walkIf(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.WhileClause:
		return b.walkWhile(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.ForClause:
		return b.walkFor(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.CaseClause:
		return b.walkCase(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.Subshell:
		subScope := b.scope(scope, ScopeSubshell)
		b.walkStmts(node.Stmts, source, subScope, deferred, conditional, depth, nesting+1)
		return noOutcome
	case *syntax.Block:
		return b.walkStmts(node.Stmts, source, scope, deferred, conditional, depth, nesting+1)
	case *syntax.FuncDecl:
		b.defineFunction(node, scope, conditional)
		fnScope := b.scope(scope, ScopeFunction)
		prevFD := b.envFD
		b.envFD = nil
		b.walkStmt(node.Body, source, fnScope, true, conditional, depth, nesting+1)
		b.envFD = prevFD
		return noOutcome
	case *syntax.CallExpr:
		return b.walkCallExpr(node, source, scope, deferred, conditional, depth, nesting)
	case *syntax.DeclClause:
		b.result.EnvironmentMayChange = true
		for _, assign := range node.Args {
			b.recordAssign(assign, source, scope)
			b.walkSubstitutions(assign, source, scope, deferred, conditional, depth, nesting+1)
		}
		return noOutcome
	case *syntax.TimeClause:
		return b.walkStmt(node.Stmt, source, scope, deferred, conditional, depth, nesting+1)
	case *syntax.CoprocClause:
		coprocScope := b.scope(scope, ScopeCoprocess)
		b.walkStmt(node.Stmt, source, coprocScope, deferred, conditional, depth, nesting+1)
		return noOutcome
	default:
		b.walkSubstitutions(node, source, scope, deferred, conditional, depth, nesting+1)
		return noOutcome
	}
}

func (b *factBuilder) walkBinaryCmd(
	node *syntax.BinaryCmd, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
		pipeScope := b.scope(scope, ScopePipeline)
		options := b.options[pipeScope]
		b.result.Pipelines = append(b.result.Pipelines, Pipeline{
			Scope: pipeScope, Shell: options.shell, Pipefail: options.pipefail,
			Known: options.known, Deferred: deferred, Span: b.nodeSpan(node),
		})
		stages := collectPipelineStages(node)
		prevFD := b.envFD
		for idx, st := range stages {
			stageScope := b.scope(pipeScope, ScopePipelineStage)
			stageFD := cloneFDMap(prevFD, 0)
			if idx > 0 {
				delete(stageFD, "0")
			}
			if idx < len(stages)-1 {
				delete(stageFD, "1")
				if st.pipeAll {
					delete(stageFD, "2")
				}
			}
			b.envFD = stageFD
			b.walkStmt(st.stmt, source, stageScope, deferred, conditional, depth, nesting+1)
		}
		b.envFD = prevFD
		return noOutcome
	}
	left := b.walkStmt(node.X, source, scope, deferred, conditional, depth, nesting+1)
	firstRight := len(b.result.Calls)
	right := b.walkStmt(node.Y, source, scope, deferred, true, depth, nesting+1)
	guardKind := GuardSuccess
	guardCall := left.successCall
	if node.Op == syntax.OrStmt {
		guardKind = GuardFailure
		guardCall = left.failureCall
	}
	if guardCall >= 0 {
		for i := firstRight; i < len(b.result.Calls); i++ {
			b.result.Calls[i].Guards = append(b.result.Calls[i].Guards, Guard{Kind: guardKind, Call: guardCall})
		}
	}
	if node.Op == syntax.OrStmt {
		return stmtOutcome{successCall: -1, failureCall: right.failureCall}
	}
	successCall := right.successCall
	if successCall < 0 {
		successCall = left.successCall
	}
	return stmtOutcome{successCall: successCall, failureCall: -1}
}

func collectPipelineStages(node *syntax.BinaryCmd) []pipelineStage {
	var stages []pipelineStage
	stages = append(stages, pipelineStage{stmt: node.Y, pipeAll: false})
	for {
		pipeAll := node.Op == syntax.PipeAll
		left, ok := node.X.Cmd.(*syntax.BinaryCmd)
		if !ok || (left.Op != syntax.Pipe && left.Op != syntax.PipeAll) {
			stages = append(stages, pipelineStage{stmt: node.X, pipeAll: pipeAll})
			break
		}
		stages = append(stages, pipelineStage{stmt: left.Y, pipeAll: pipeAll})
		node = left
	}
	slices.Reverse(stages)
	return stages
}

func (b *factBuilder) walkConditionalScope(scope int, fn func(condScope int)) stmtOutcome {
	parent := scope
	condScope := b.scope(scope, ScopeConditional)
	initial := b.options[parent]
	fn(condScope)
	if initial != b.options[condScope] {
		initial.known = false
		b.options[parent] = initial
	}
	return noOutcome
}

func (b *factBuilder) walkIf(node *syntax.IfClause, source string, scope int, deferred, conditional bool, depth, nesting int) stmtOutcome {
	return b.walkConditionalScope(scope, func(condScope int) {
		initial := b.options[condScope]
		conditionOptions := initial
		changed := false
		for cur, first := node, true; cur != nil; cur, first = cur.Else, false {
			condConditional := true
			if first {
				condConditional = conditional
			}
			b.options[condScope] = conditionOptions
			b.walkStmts(cur.Cond, source, condScope, deferred, condConditional, depth, nesting+1)
			conditionOptions = b.options[condScope]
			b.walkStmts(cur.Then, source, condScope, deferred, true, depth, nesting+1)
			if conditionOptions != initial || b.options[condScope] != initial {
				changed = true
			}
		}
		if changed {
			tainted := initial
			tainted.known = false
			b.options[condScope] = tainted
		}
	})
}

func (b *factBuilder) walkWhile(
	node *syntax.WhileClause, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	return b.walkConditionalScope(scope, func(condScope int) {
		b.walkStmts(node.Cond, source, condScope, deferred, conditional, depth, nesting+1)
		b.walkStmts(node.Do, source, condScope, deferred, true, depth, nesting+1)
	})
}

func (b *factBuilder) walkFor(
	node *syntax.ForClause, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	if _, ok := node.Loop.(*syntax.WordIter); ok {
		b.result.EnvironmentMayChange = true
	}
	return b.walkConditionalScope(scope, func(condScope int) {
		if node.Loop != nil {
			b.walkSubstitutions(node.Loop, source, condScope, deferred, conditional, depth, nesting+1)
		}
		b.walkStmts(node.Do, source, condScope, deferred, true, depth, nesting+1)
	})
}

func (b *factBuilder) walkCase(
	node *syntax.CaseClause, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	return b.walkConditionalScope(scope, func(condScope int) {
		if node.Word != nil {
			b.walkSubstitutions(node.Word, source, condScope, deferred, conditional, depth, nesting+1)
		}
		for _, item := range node.Items {
			for _, pattern := range item.Patterns {
				b.walkSubstitutions(pattern, source, condScope, deferred, true, depth, nesting+1)
			}
			b.walkStmts(item.Stmts, source, condScope, deferred, true, depth, nesting+1)
		}
	})
}

func (b *factBuilder) walkCallExpr(
	node *syntax.CallExpr, source string, scope int, deferred, conditional bool, depth, nesting int,
) stmtOutcome {
	if len(node.Assigns) > 0 {
		b.result.EnvironmentMayChange = true
		for _, assign := range node.Assigns {
			b.recordAssign(assign, source, scope)
			b.walkSubstitutions(assign, source, scope, deferred, conditional, depth, nesting+1)
		}
	}
	for _, arg := range node.Args {
		b.walkSubstitutions(arg, source, scope, deferred, conditional, depth, nesting+1)
	}
	if len(node.Args) == 0 {
		return noOutcome
	}
	last := len(b.result.Calls)
	values := make([]Value, 0, len(node.Args))
	spans := make([]Span, 0, len(node.Args))
	for i, arg := range node.Args {
		span := rawSpan(arg)
		raw := ""
		if span.Start >= 0 && span.End <= len(source) && span.Start <= span.End {
			raw = source[span.Start:span.End]
		}
		if i == 0 && raw == "[" {
			// `[` is a POSIX builtin command name, not a glob pattern.
			values = append(values, Value{Text: "[", Known: true})
		} else {
			values = append(values, wordValue(arg, raw))
		}
		spans = append(spans, span)
	}
	b.call(values, spans, b.nodeSpan(node), scope, deferred, conditional, depth, true)
	if last >= len(b.result.Calls) {
		return noOutcome
	}
	return stmtOutcome{successCall: last, failureCall: last}
}

// walkSubstitutions walks command and process substitutions (and expression-level
// variable assignments) nested inside words, assignments, redirects, and
// arithmetic/test expressions while enforcing nesting and node budgets.
func (b *factBuilder) walkSubstitutions(root syntax.Node, source string, scope int, deferred, conditional bool, depth, nesting int) {
	if root == nil {
		return
	}
	walkNesting := nesting
	syntax.Walk(root, func(node syntax.Node) bool {
		if node == nil {
			walkNesting--
			return true
		}
		if b.nodes >= maxFactNodes || walkNesting > maxFactNesting {
			b.diagnostic("shell analysis limit reached")
			return false
		}
		b.nodes++
		if b.inspectSubNode(node, source, scope, deferred, conditional, depth, walkNesting) {
			return false
		}
		walkNesting++
		return true
	})
}

func (b *factBuilder) inspectSubNode(
	node syntax.Node, source string, scope int, deferred, conditional bool, depth, walkNesting int,
) (stop bool) {
	switch sub := node.(type) {
	case *syntax.CmdSubst:
		subScope := b.scope(scope, ScopeCommandSubstitution)
		prevFD := b.envFD
		b.envFD = nil
		b.walkStmts(sub.Stmts, source, subScope, deferred, conditional, depth, walkNesting+1)
		b.envFD = prevFD
		return true
	case *syntax.ProcSubst:
		subScope := b.scope(scope, ScopeProcessSubstitution)
		prevFD := b.envFD
		b.envFD = nil
		b.walkStmts(sub.Stmts, source, subScope, deferred, conditional, depth, walkNesting+1)
		b.envFD = prevFD
		return true
	case *syntax.ParamExp:
		if sub.Exp != nil && (sub.Exp.Op == syntax.AssignUnset || sub.Exp.Op == syntax.AssignUnsetOrNull) {
			b.result.EnvironmentMayChange = true
		}
	case *syntax.BinaryArithm:
		if isArithmAssignOp(sub.Op) {
			b.result.EnvironmentMayChange = true
		}
	case *syntax.UnaryArithm:
		if sub.Op == syntax.Inc || sub.Op == syntax.Dec {
			b.result.EnvironmentMayChange = true
		}
	}
	return false
}

func isArithmAssignOp(op syntax.BinAritOperator) bool {
	switch op {
	case syntax.Assgn, syntax.AddAssgn, syntax.SubAssgn, syntax.MulAssgn, syntax.QuoAssgn,
		syntax.RemAssgn, syntax.AndAssgn, syntax.OrAssgn, syntax.XorAssgn, syntax.ShlAssgn, syntax.ShrAssgn:
		return true
	default:
		return false
	}
}

func (b *factBuilder) call(values []Value, spans []Span, span Span, scope int, deferred, conditional bool, depth int, shellForm bool) {
	if len(values) == 0 {
		return
	}
	if b.nested != nil {
		spans = nil
	}
	function := shellForm && values[0].Known && b.isFunction(scope, values[0].Text)
	words, chain, ok := values, []string{}, true
	if !function {
		words, chain, ok = unwrap(values, shellForm)
		if ok && len(chain) > 0 {
			b.recordWrapperAssignments(values[:len(values)-len(words)], scope)
		}
	}
	redirs := orderedRedirectsByFD(b.envFD)
	if !ok {
		b.result.Calls = append(b.result.Calls, Invocation{
			Name: path.Base(values[0].Text), Executable: values[0], Arguments: values[1:], Redirects: redirs, Scope: scope,
			Deferred: deferred, Conditional: conditional, Order: len(b.result.Calls), DynamicArguments: true,
			Span: span, ArgumentSpans: argumentSpans(spans, len(values)-1),
		})
		b.diagnostic("unresolved command wrapper")
		return
	}
	call := Invocation{
		Executable: words[0], Arguments: words[1:], Redirects: redirs, Wrappers: chain, Scope: scope,
		Order: len(b.result.Calls), Deferred: deferred, Conditional: conditional, Function: function,
		Span: span, ArgumentSpans: argumentSpans(spans, len(words)-1),
	}
	for _, wrapper := range chain {
		if wrapper == xargsCommand {
			call.DynamicArguments = true
			b.diagnostic("xargs supplies unknown stdin arguments")
		}
	}
	if words[0].Known {
		call.Name = path.Base(words[0].Text)
	} else {
		b.diagnostic("dynamic executable")
	}
	builtin := isShellBuiltinCall(&call, shellForm)
	b.recordCallEffects(&call, words, scope, deferred, conditional, builtin)
	callIdx := len(b.result.Calls)
	b.result.Calls = append(b.result.Calls, call)
	if function {
		b.diagnostic("shell function invocation is not expanded")
		return
	}
	if builtin && isDynamicShellStateBuiltin(call.Name) {
		b.diagnostic("dynamic shell state is not evaluated")
		return
	}
	b.nestedScript(callIdx, words, call.Name, scope, deferred, conditional, depth)
	b.findExecCalls(callIdx, words, call.Name, scope, deferred, conditional, depth)
}

func (b *factBuilder) recordCallEffects(call *Invocation, words []Value, scope int, deferred, conditional, builtin bool) {
	if call.Name == cdCommand && builtin {
		call.CDPath = cdOperand(call.Arguments, call.DynamicArguments)
	}
	if !call.Executable.Known || call.Function || (builtin && environmentChangingCommand(call.Name)) {
		b.result.EnvironmentMayChange = true
	}
	if call.Name == shellSetCommand && !deferred && builtin {
		options := parseShellArgv(b.options[scope], words).options
		if conditional {
			options.known = false
		}
		b.options[scope] = options
	}
}

func isDynamicShellStateBuiltin(name string) bool {
	switch name {
	case "alias", "unalias", evalCommand, sourceCommand, ".":
		return true
	default:
		return false
	}
}

func (b *factBuilder) recordAssign(assign *syntax.Assign, source string, scope int) {
	if assign == nil || assign.Name == nil || assign.Value == nil {
		return
	}
	span := rawSpan(assign.Value)
	raw := ""
	if span.Start >= 0 && span.End <= len(source) && span.Start <= span.End {
		raw = source[span.Start:span.End]
	}
	b.result.Assignments = append(b.result.Assignments, Assignment{
		Name:  assign.Name.Value,
		Value: wordValue(assign.Value, raw),
		Scope: scope,
	})
}

func (b *factBuilder) recordWrapperAssignments(prefix []Value, scope int) {
	for _, v := range prefix {
		if !v.Known || strings.HasPrefix(v.Text, "-") {
			continue
		}
		if name, val, ok := strings.Cut(v.Text, "="); ok && name != "" {
			b.result.Assignments = append(b.result.Assignments, Assignment{
				Name:  name,
				Value: Value{Text: val, Known: true},
				Scope: scope,
			})
		}
	}
}

func (b *factBuilder) nestedScript(callIdx int, words []Value, name string, scope int, deferred, conditional bool, depth int) {
	if !isScriptShell(name) && name != suCommand {
		return
	}
	resolved := resolveShellNestedScript(words, name)
	if !resolved.found {
		if resolved.unknownOption {
			b.diagnostic("dynamic nested shell script")
		}
		return
	}
	if resolved.unknownOption || !resolved.script.Known {
		b.diagnostic("dynamic nested shell script")
		return
	}
	childScope := b.scope(scope, ScopeShellScript)
	b.options[childScope] = resolved.options
	if b.nested == nil {
		call := b.result.Calls[callIdx]
		nested := call.Span
		if resolved.spanArgIndex >= 0 && resolved.spanArgIndex < len(call.ArgumentSpans) {
			nested = call.ArgumentSpans[resolved.spanArgIndex]
		}
		b.nested = &nested
		defer func() { b.nested = nil }()
	}
	if b.script(resolved.script.Text, resolved.shellName, childScope, deferred, conditional, depth+1) && resolved.spanArgIndex >= 0 {
		b.result.Calls[callIdx].ExpandedArgs = append(b.result.Calls[callIdx].ExpandedArgs, resolved.spanArgIndex)
	}
}

var findValueFlags = map[string]int{
	"-name": 1, "-iname": 1, "-path": 1, "-ipath": 1, "-wholename": 1,
	"-iwholename": 1, "-regex": 1, "-iregex": 1, "-lname": 1, "-ilname": 1,
	"-type": 1, "-xtype": 1, "-perm": 1, "-user": 1, "-group": 1,
	"-uid": 1, "-gid": 1, "-size": 1, "-mtime": 1, "-atime": 1,
	"-ctime": 1, "-mmin": 1, "-amin": 1, "-cmin": 1, "-newer": 1,
	"-anewer": 1, "-cnewer": 1, "-maxdepth": 1, "-mindepth": 1,
	"-fstype": 1, "-inum": 1, "-links": 1, "-samefile": 1,
	"-printf": 1, "-fprintf": 2, "-fprint": 1, "-fprint0": 1, "-fls": 1,
	"-regextype": 1, "-context": 1, "-files0-from": 1,
}

const findPlaceholder = "{}"

func isFindPlaceholder(v *Value) bool {
	return (v.Known && v.Text == findPlaceholder) || (!v.Known && v.Pattern == findPlaceholder)
}

func findExecEnd(args []Value, start int) int {
	for end := start; end < len(args); end++ {
		if !args[end].Known {
			continue
		}
		if args[end].Text == ";" || (args[end].Text == "+" && end > start && isFindPlaceholder(&args[end-1])) {
			return end
		}
	}
	return len(args)
}

func (b *factBuilder) findExecCalls(callIdx int, words []Value, name string, scope int, deferred, _ bool, depth int) {
	if name != "find" {
		return
	}
	args := words[1:]
	for i := 0; i < len(args); i++ {
		if !args[i].Known {
			continue
		}
		if skip := findValueFlags[args[i].Text]; skip > 0 {
			i += skip
			continue
		}
		if args[i].Text != "-exec" && args[i].Text != "-execdir" {
			continue
		}
		if depth >= maxShellDepth {
			b.diagnostic("shell analysis limit reached")
			return
		}
		start := i + 1
		end := findExecEnd(args, start)
		if end >= len(args) || end <= start {
			b.diagnostic("unresolved find -exec")
			break
		}
		for idx := start; idx < end; idx++ {
			b.result.Calls[callIdx].ExpandedArgs = append(b.result.Calls[callIdx].ExpandedArgs, idx)
		}
		execScope := b.scope(scope, ScopeConditional)
		b.call(args[start:end], nil, b.result.Calls[callIdx].Span, execScope, deferred, true, depth+1, false)
		i = end
	}
}

// argumentSpans keeps the spans of the last count words, the arguments left
// once wrappers are removed.
func argumentSpans(spans []Span, count int) []Span {
	if spans == nil || count > len(spans) {
		return nil
	}
	return spans[len(spans)-count:]
}

func (b *factBuilder) isFunction(scope int, name string) bool {
	for scope >= 0 {
		if b.functions[scope][name] {
			return true
		}
		if b.result.Scopes[scope].Kind == ScopeShellScript {
			return false
		}
		scope = b.result.Scopes[scope].Parent
	}
	return false
}

func (b *factBuilder) defineFunction(node *syntax.FuncDecl, scope int, conditional bool) {
	if conditional {
		b.diagnostic("conditional function definition")
	}
	if node.Name == nil {
		return
	}
	if b.functions[scope] == nil {
		b.functions[scope] = map[string]bool{}
	}
	b.functions[scope][node.Name.Value] = true
}
