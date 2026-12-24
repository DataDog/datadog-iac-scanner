package helm

import (
	"path"
	"slices"
	"sort"
	"strings"
	"text/template/parse"

	"helm.sh/helm/v3/pkg/chart"
)

// unknownValues are the values of a render that the repository does not
// deploy (see unknowns): the maps it created empty and what a CI or lint
// values file set. It tells which actions and tests of the templates read
// them, directly, through a variable, or through what they include or
// evaluate with tpl. A read of a path is unknown when the path is in an
// unknown value, or holds one.
type unknownValues struct {
	unknown *renderUnknowns
	// trees are the parsed templates and defines, by the name Helm knows them.
	trees map[string][]*parse.Tree
	// helpers caches whether a template read under a scope reads unknowns.
	helpers map[string]bool
	busy    map[string]bool
	// sources are the strings tpl may evaluate: the values and chart files
	// that hold an action.
	sources []string
	ch      *chart.Chart
	vals    map[string]interface{}
}

// The template functions and the field that read values.
const (
	includeFunc = "include"
	tplFunc     = "tpl"
	valuesField = "Values"
)

// newUnknownValues returns what reads the unknown values of vals for the
// rendered chart ch, or nil when there is none.
func newUnknownValues(ch *chart.Chart, vals map[string]interface{}, unknown *renderUnknowns) *unknownValues {
	if unknown.empty() {
		return nil
	}
	u := &unknownValues{unknown: unknown, trees: map[string][]*parse.Tree{}, helpers: map[string]bool{},
		busy: map[string]bool{}, ch: ch, vals: vals}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
		for _, t := range c.Templates {
			if t == nil {
				continue
			}
			if trees, ok := parseTemplates(path.Join(c.ChartFullPath(), t.Name), string(t.Data)); ok {
				for name, tree := range trees {
					u.trees[name] = append(u.trees[name], tree)
				}
			}
		}
	}
	walk(ch)
	return u
}

// hits reports whether reading p reads an unknown value.
func (u *unknownValues) hits(p valuesPath) bool {
	if u.unknown.defaults != nil && !holds(u.unknown.defaults, p) {
		return true
	}
	for _, c := range u.unknown.paths {
		n := min(len(c), len(p))
		if slices.Equal(c[:n], p[:n]) {
			return true
		}
	}
	return false
}

// helper reports whether the template Helm knows as name, called from a
// template whose values are at scope, reads unknowns. A template that calls
// itself again adds nothing.
func (u *unknownValues) helper(name string, scope valuesPath) bool {
	key := name + "\x00" + strings.Join(scope, "\x00")
	if tainted, ok := u.helpers[key]; ok {
		return tainted
	}
	if u.busy[key] {
		return false
	}
	u.busy[key] = true
	tainted := false
	for _, t := range u.trees[name] {
		if u.evaluator(scope, t.Root).list(t.Root) {
			tainted = true
			break
		}
	}
	delete(u.busy, key)
	u.helpers[key] = tainted
	return tainted
}

// anyHelper reports whether a template whose name is not known may read
// unknowns: whether any does.
func (u *unknownValues) anyHelper(scope valuesPath) bool {
	names := mapKeys(u.trees)
	sort.Strings(names)
	for _, name := range names {
		if u.helper(name, scope) {
			return true
		}
	}
	return false
}

// tplSource reports whether a string tpl may evaluate, of the values or of a
// chart file, reads unknowns.
func (u *unknownValues) tplSource(scope valuesPath) bool {
	if u.sources == nil {
		u.sources = templateStrings(u.ch, u.vals)
	}
	key := "\x00tpl\x00" + strings.Join(scope, "\x00")
	if tainted, ok := u.helpers[key]; ok {
		return tainted
	}
	u.helpers[key] = false
	tainted := false
	for _, s := range u.sources {
		trees, ok := parseTemplates(valuesTemplate, s)
		if !ok {
			continue
		}
		for _, t := range trees {
			if u.evaluator(scope, t.Root).list(t.Root) {
				tainted = true
			}
		}
		if tainted {
			break
		}
	}
	u.helpers[key] = tainted
	return tainted
}

// templateStrings returns the strings with an action of the values of ch, of
// its dependencies and of vals, and of their files: what tpl may evaluate.
func templateStrings(ch *chart.Chart, vals map[string]interface{}) []string {
	sources := []string{}
	var add func(v interface{})
	add = func(v interface{}) {
		switch x := v.(type) {
		case string:
			if strings.Contains(x, "{{") {
				sources = append(sources, x)
			}
		case map[string]interface{}:
			for _, e := range x {
				add(e)
			}
		case []interface{}:
			for _, e := range x {
				add(e)
			}
		}
	}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		add(c.Values)
		for _, f := range c.Files {
			if f != nil {
				add(string(f.Data))
			}
		}
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
	}
	walk(ch)
	add(vals)
	return sources
}

// evaluator returns the evaluator of the template whose body is root, read
// under scope, with the variables it declares from unknowns.
func (u *unknownValues) evaluator(scope valuesPath, root *parse.ListNode) *taintEval {
	e := &taintEval{u: u, scope: scope, vars: map[string]bool{}}
	// A variable is unknown when one of its declarations reads unknowns,
	// whatever the order they run in.
	for changed := true; changed; {
		changed = false
		walkPipes(root, func(p *parse.PipeNode) {
			if len(p.Decl) == 0 || !e.pipe(p) {
				return
			}
			for _, v := range p.Decl {
				if len(v.Ident) > 0 && !e.vars[v.Ident[0]] {
					e.vars[v.Ident[0]] = true
					changed = true
				}
			}
		})
	}
	return e
}

// walkPipes calls f with each pipeline of the actions and tests under node.
func walkPipes(node parse.Node, f func(*parse.PipeNode)) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n != nil {
			for _, c := range n.Nodes {
				walkPipes(c, f)
			}
		}
	case *parse.ActionNode:
		f(n.Pipe)
	case *parse.IfNode:
		walkBranchPipes(&n.BranchNode, f)
	case *parse.RangeNode:
		walkBranchPipes(&n.BranchNode, f)
	case *parse.WithNode:
		walkBranchPipes(&n.BranchNode, f)
	case *parse.TemplateNode:
		if n.Pipe != nil {
			f(n.Pipe)
		}
	}
}

func walkBranchPipes(b *parse.BranchNode, f func(*parse.PipeNode)) {
	if b.Pipe != nil {
		f(b.Pipe)
	}
	walkPipes(b.List, f)
	walkPipes(b.ElseList, f)
}

// taintEval tells whether the actions of one template read unknowns.
type taintEval struct {
	u     *unknownValues
	scope valuesPath
	vars  map[string]bool
}

// list reports whether anything under list reads unknowns.
func (e *taintEval) list(list *parse.ListNode) bool {
	if list == nil {
		return false
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.ActionNode:
			if e.pipe(n.Pipe) {
				return true
			}
		case *parse.TemplateNode:
			if e.template(n) {
				return true
			}
		case *parse.IfNode:
			if e.branch(&n.BranchNode) {
				return true
			}
		case *parse.RangeNode:
			if e.branch(&n.BranchNode) {
				return true
			}
		case *parse.WithNode:
			if e.branch(&n.BranchNode) {
				return true
			}
		}
	}
	return false
}

func (e *taintEval) branch(b *parse.BranchNode) bool {
	return e.pipe(b.Pipe) || e.list(b.List) || e.list(b.ElseList)
}

func (e *taintEval) template(n *parse.TemplateNode) bool {
	return e.u.helper(n.Name, e.scope) || e.pipe(n.Pipe)
}

func (e *taintEval) pipe(p *parse.PipeNode) bool {
	if p == nil {
		return false
	}
	for _, c := range p.Cmds {
		if e.command(c) {
			return true
		}
	}
	return false
}

func (e *taintEval) command(c *parse.CommandNode) bool {
	if len(c.Args) == 0 {
		return false
	}
	if p, ok := e.readPath(c); ok && e.u.hits(absoluteValuesPath(e.scope, p)) {
		return true
	}
	if ident, ok := c.Args[0].(*parse.IdentifierNode); ok {
		switch ident.Ident {
		case includeFunc:
			if len(c.Args) < 2 {
				return e.u.anyHelper(e.scope)
			}
			if name, ok := c.Args[1].(*parse.StringNode); ok {
				if e.u.helper(name.Text, e.scope) {
					return true
				}
			} else if e.u.anyHelper(e.scope) {
				return true
			}
		case tplFunc:
			if e.u.tplSource(e.scope) {
				return true
			}
		}
	}
	for _, a := range c.Args {
		if e.node(a) {
			return true
		}
	}
	return false
}

func (e *taintEval) node(n parse.Node) bool {
	switch x := n.(type) {
	case *parse.FieldNode, *parse.VariableNode, *parse.ChainNode:
		if v, ok := x.(*parse.VariableNode); ok && e.vars[v.Ident[0]] {
			return true
		}
		if c, ok := x.(*parse.ChainNode); ok && e.node(c.Node) {
			return true
		}
		if p, ok := e.readPath(x); ok {
			return e.u.hits(absoluteValuesPath(e.scope, p))
		}
	case *parse.PipeNode:
		return e.pipe(x)
	}
	return false
}

// readPath returns the path below .Values that node reads, if it reads one:
// a field chain through Values, from the dot or a variable, extended with the
// literal keys an index call or a chain adds.
func (e *taintEval) readPath(node parse.Node) ([]string, bool) {
	switch n := node.(type) {
	case *parse.FieldNode:
		return keysAfterValues(n.Ident)
	case *parse.VariableNode:
		return keysAfterValues(n.Ident[1:])
	case *parse.ChainNode:
		if p, ok := e.readPath(n.Node); ok {
			return append(append([]string{}, p...), n.Field...), true
		}
		return keysAfterValues(n.Field)
	case *parse.PipeNode:
		if n != nil && len(n.Cmds) == 1 {
			return e.readPath(n.Cmds[0])
		}
	case *parse.CommandNode:
		if len(n.Args) == 1 {
			return e.readPath(n.Args[0])
		}
		if ident, ok := n.Args[0].(*parse.IdentifierNode); ok && ident.Ident == "index" && len(n.Args) > 1 {
			return e.indexPath(n.Args[1], n.Args[2:])
		}
	}
	return nil, false
}

// indexPath returns the path below .Values that index of from with keys reads:
// that of from, extended with the leading literal keys.
func (e *taintEval) indexPath(from parse.Node, keys []parse.Node) ([]string, bool) {
	p, ok := e.readPath(from)
	if !ok {
		return nil, false
	}
	p = append([]string{}, p...)
	for _, a := range keys {
		s, ok := a.(*parse.StringNode)
		if !ok {
			break
		}
		p = append(p, s.Text)
	}
	return p, true
}

func keysAfterValues(ident []string) ([]string, bool) {
	for i, id := range ident {
		if id == valuesField {
			return ident[i+1:], true
		}
	}
	return nil, false
}

// fileUnknowns says, for the markers of one template, what the regions
// between them may have left out: the tests and actions reading unknowns that
// may run between two markers, by slot. Slot s is after the first s markers.
type fileUnknowns struct {
	points int
	// count[s] is how many such nodes are in a slot before s.
	count []int
	// inRange holds the ranges that hold one.
	inRange map[int]bool
	any     bool
}

// unknownNode is a test or an action that reads unknowns, where it starts and
// the ranges it runs in.
type unknownNode struct {
	offset int
	ranges []int
}

func newFileUnknowns(points []markerPoint, nodes []unknownNode) *fileUnknowns {
	f := &fileUnknowns{points: len(points), count: make([]int, len(points)+2), inRange: map[int]bool{}, any: len(nodes) > 0}
	for _, n := range nodes {
		slot := sort.Search(len(points), func(i int) bool { return points[i].offset >= n.offset })
		f.count[slot+1]++
		for _, r := range n.ranges {
			f.inRange[r] = true
		}
	}
	for s := 1; s < len(f.count); s++ {
		f.count[s] += f.count[s-1]
	}
	return f
}

// between reports whether what runs after the marker at point a and before
// the one at point b, the next written, may read unknowns: a node between
// them, or in a range that holds either, whose earlier passes may have
// written nothing. a is -1 for the start of the template and b f.points for
// its end. A pass back with no range around both may have run anything.
func (f *fileUnknowns) between(a, b int, aRanges, bRanges []int) bool {
	if b > a && f.count[b+1]-f.count[a+1] > 0 {
		return true
	}
	for _, r := range aRanges {
		if f.inRange[r] {
			return true
		}
	}
	for _, r := range bRanges {
		if f.inRange[r] {
			return true
		}
	}
	if b <= a {
		for _, r := range aRanges {
			if slices.Contains(bRanges, r) {
				return false
			}
		}
		return f.any
	}
	return false
}
