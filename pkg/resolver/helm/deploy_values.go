package helm

import (
	"reflect"
	"sort"
	"strings"
	"sync"
	"text/template/parse"

	"github.com/Masterminds/sprig/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

// globalValues is the values key whose content every chart of a release shares.
const (
	globalValues = "global"
	valuesKey    = "Values"
)

// valuePath is a path under .Values.
type valuePath []string

func (p valuePath) String() string { return ".Values." + strings.Join(p, ".") }

// withDeployTimeValues completes vals with what the templates of ch and of its
// dependencies read and a render without it cannot go on without: values that
// only a deployment supplies. Two kinds are added, and only where the chart and
// its values leave the path absent:
//
//   - the map a template reads a field of, as in .Values.global.oci.registry,
//     where Helm stops with a nil pointer. It is empty, and so is as false as
//     the absent value was wherever it is tested; the value read from it stays
//     absent, which Helm prints as nothing.
//   - the value required is given, which every installation supplies: a
//     placeholder naming it.
//   - the value a function of a concrete parameter type receives, such as
//     trunc or ternary, where Helm stops as the absent value has no type: the
//     zero value of that type, which is as false as the absent value, and
//     prints as nothing when it is a string.
//
// Nothing of the chart is rewritten and no template runs, so the render stays
// the one Helm does. vals is not modified.
func withDeployTimeValues(ch *chart.Chart, vals map[string]interface{}) (map[string]interface{}, error) {
	coalesced, err := chartutil.CoalesceValues(ch, vals)
	if err != nil {
		return nil, err
	}
	effective := underAliases(ch, coalesced)
	out := copyMap(vals)
	var visit func(c *chart.Chart, scope valuePath)
	visit = func(c *chart.Chart, scope valuePath) {
		reads := templateReads(c)
		// A template of a dependency is run with the context of whatever includes
		// it, as a helper library is: what it reads may be in the values of any
		// chart above it, so it is completed at each of them.
		for depth := len(scope); depth >= 0; depth-- {
			at := scope[:depth]
			for _, p := range reads.maps {
				if !definedBelow(effective, scope, p) {
					complete(out, effective, scoped(at, p), nil)
				}
			}
			for _, t := range reads.typed {
				if !definedBelow(effective, scope, t.path) {
					complete(out, effective, scoped(at, t.path), &leafValue{t.zero})
				}
			}
			for _, p := range reads.required {
				if !definedBelow(effective, scope, p) {
					complete(out, effective, scoped(at, p), &leafValue{p.String()})
				}
			}
		}
		for _, dep := range c.Dependencies() {
			for _, key := range valuesKeys(c, dep) {
				visit(dep, append(append(valuePath{}, scope...), key))
			}
		}
	}
	visit(ch, nil)
	return out, nil
}

// underAliases returns vals with the values of each dependency also under its
// alias, where Helm puts them when it installs, after this runs. Nothing in vals
// is modified.
func underAliases(c *chart.Chart, vals map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(vals))
	for k, v := range vals {
		out[k] = v
	}
	for _, dep := range c.Dependencies() {
		sub, ok := vals[dep.Name()].(map[string]interface{})
		if !ok {
			continue
		}
		sub = underAliases(dep, sub)
		out[dep.Name()] = sub
		for _, key := range valuesKeys(c, dep) {
			out[key] = sub
		}
	}
	return out
}

// definedBelow reports that a global value is already set by a chart between
// the root and the one at scope: Helm lets the values of the charts above it
// replace the ones it sets, so completing them there would override its own.
func definedBelow(effective map[string]interface{}, scope, p valuePath) bool {
	if len(p) == 0 || p[0] != globalValues {
		return false
	}
	for depth := 0; depth <= len(scope); depth++ {
		if lookup(effective, append(append(valuePath{}, scope[:depth]...), p...)) {
			return true
		}
	}
	return false
}

// lookup reports whether path has a non-nil value in values.
func lookup(values map[string]interface{}, path valuePath) bool {
	var cur interface{} = values
	for _, key := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return false
		}
		cur = m[key]
	}
	return cur != nil
}

// valuesKeys returns the keys the values of dep are under in those of its
// parent c: its alias for each time it is declared with one, else its name. Helm
// applies aliases when it installs, after this runs.
func valuesKeys(c, dep *chart.Chart) []string {
	var keys []string
	if c.Metadata != nil {
		for _, d := range c.Metadata.Dependencies {
			switch {
			case d.Name != dep.Name():
			case d.Alias != "":
				keys = append(keys, d.Alias)
			default:
				keys = append(keys, d.Name)
			}
		}
	}
	if len(keys) == 0 {
		keys = []string{dep.Name()}
	}
	return keys
}

// scoped returns where a path read by a chart at scope lives from the root of
// the values: a chart sees the values below its name in its parent, and the
// global ones shared by all.
func scoped(scope, p valuePath) valuePath {
	if len(p) > 0 && p[0] == globalValues {
		return p
	}
	return append(append(valuePath{}, scope...), p...)
}

// leafValue is the value a path is given itself rather than a map.
type leafValue struct{ value interface{} }

// complete makes the maps down to the parent of path exist in out where
// effective has none, and with leaf set gives the value at path itself.
func complete(out, effective map[string]interface{}, path valuePath, leaf *leafValue) {
	cur, eff := out, effective
	for i, key := range path {
		last := i == len(path)-1
		next, present := eff[key]
		switch {
		case present && next != nil && last:
			// required also stops at an empty string.
			if placeholder, ok := placeholderOf(leaf); ok && next == "" {
				cur[key] = placeholder
			}
			return
		case present && next != nil:
			nextMap, isMap := next.(map[string]interface{})
			if !isMap {
				return
			}
			eff, cur = nextMap, childMap(cur, key)
		case last:
			setAbsent(cur, key, leaf)
			return
		default:
			cur, eff = childMap(cur, key), nil
		}
	}
}

// childMap returns the map at key in m, made if there is none.
func childMap(m map[string]interface{}, key string) map[string]interface{} {
	child, ok := m[key].(map[string]interface{})
	if !ok {
		child = map[string]interface{}{}
		m[key] = child
	}
	return child
}

// setAbsent gives key, which the values have none of, the leaf or an empty map.
// A map already there stays: a field of it is read elsewhere.
func setAbsent(m map[string]interface{}, key string, leaf *leafValue) {
	if _, isMap := m[key].(map[string]interface{}); isMap {
		return
	}
	if leaf != nil {
		m[key] = fresh(leaf.value)
		return
	}
	m[key] = map[string]interface{}{}
}

// fresh returns v, a map copied, so no two paths share one a later completion
// writes into.
func fresh(v interface{}) interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return copyMap(m)
	}
	return v
}

// placeholderOf returns the leaf when it is a placeholder text.
func placeholderOf(leaf *leafValue) (string, bool) {
	if leaf == nil {
		return "", false
	}
	s, ok := leaf.value.(string)
	return s, ok && s != ""
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]interface{}); ok {
			v = copyMap(sub)
		}
		out[k] = v
	}
	return out
}

// reads are the .Values paths the templates of a chart read.
type reads struct {
	// maps are the paths a field of which is read, so that are maps for a
	// render to go on: all but the last key of a path read.
	maps []valuePath
	// required are the paths handed to required.
	required []valuePath
	// typed are the paths handed to a function of a concrete parameter type.
	typed []typedRead
}

// typedRead is a path read as the argument of a function of a concrete type.
type typedRead struct {
	path valuePath
	zero interface{}
}

func templateReads(c *chart.Chart) reads {
	var r reads
	seenMap, seenReq := map[string]bool{}, map[string]bool{}
	addMap := func(p valuePath) {
		if k := p.String(); len(p) > 0 && !seenMap[k] {
			seenMap[k] = true
			r.maps = append(r.maps, p)
		}
	}
	addReq := func(p valuePath) {
		if k := p.String(); len(p) > 0 && !seenReq[k] {
			seenReq[k] = true
			r.required = append(r.required, p)
		}
	}
	seenTyped := map[string]bool{}
	addTyped := func(p valuePath, zero interface{}) {
		if k := p.String(); len(p) > 0 && !seenTyped[k] {
			seenTyped[k] = true
			r.typed = append(r.typed, typedRead{path: p, zero: zero})
		}
	}
	for _, f := range c.Templates {
		t := parse.New(f.Name)
		t.Mode = parse.SkipFuncCheck
		trees := map[string]*parse.Tree{}
		if _, err := t.Parse(string(f.Data), "", "", trees); err != nil {
			continue
		}
		// In a fixed order, so a path read with conflicting types, which no value
		// satisfies, is given the same one every time.
		names := make([]string, 0, len(trees))
		for name := range trees {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			w := &readWalker{vars: map[string]valuePath{}, addMap: addMap, addReq: addReq, addTyped: addTyped}
			w.walk(trees[name].Root)
		}
	}
	return r
}

type readWalker struct {
	vars     map[string]valuePath
	addMap   func(valuePath)
	addReq   func(valuePath)
	addTyped func(valuePath, interface{})
}

// chainOf returns the .Values path a node reads, if it reads one.
func (w *readWalker) chainOf(n parse.Node) (valuePath, bool) {
	switch n := n.(type) {
	case *parse.FieldNode:
		if len(n.Ident) > 0 && n.Ident[0] == valuesKey {
			return valuePath(n.Ident[1:]), true
		}
	case *parse.VariableNode:
		switch {
		case len(n.Ident) > 1 && n.Ident[0] == "$" && n.Ident[1] == valuesKey:
			return valuePath(n.Ident[2:]), true
		case len(n.Ident) > 0:
			if base, ok := w.vars[n.Ident[0]]; ok {
				return append(append(valuePath{}, base...), n.Ident[1:]...), true
			}
		}
	}
	return nil, false
}

func (w *readWalker) note(n parse.Node) {
	if p, ok := w.chainOf(n); ok && len(p) > 1 {
		w.addMap(p[:len(p)-1])
	}
}

func (w *readWalker) walk(n parse.Node) {
	switch n := n.(type) {
	case nil:
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			w.walk(c)
		}
	case *parse.ActionNode:
		w.pipe(n.Pipe)
	case *parse.IfNode:
		w.pipe(n.Pipe)
		w.walk(n.List)
		w.walk(n.ElseList)
	case *parse.RangeNode:
		w.pipe(n.Pipe)
		w.walk(n.List)
		w.walk(n.ElseList)
	case *parse.WithNode:
		w.pipe(n.Pipe)
		w.walk(n.List)
		w.walk(n.ElseList)
	case *parse.TemplateNode:
		w.pipe(n.Pipe)
	}
}

func (w *readWalker) pipe(p *parse.PipeNode) {
	if p == nil {
		return
	}
	for i, cmd := range p.Cmds {
		w.command(cmd, i > 0, p.Cmds[:i])
	}
	// A variable bound to a path stands for it afterwards.
	if len(p.Decl) == 1 && len(p.Cmds) == 1 && len(p.Cmds[0].Args) == 1 {
		if path, ok := w.chainOf(p.Cmds[0].Args[0]); ok {
			w.vars[p.Decl[0].Ident[0]] = path
		}
	}
}

func (w *readWalker) command(cmd *parse.CommandNode, piped bool, before []*parse.CommandNode) {
	for _, a := range cmd.Args {
		switch a := a.(type) {
		case *parse.PipeNode:
			w.pipe(a)
		default:
			w.note(a)
		}
	}
	if len(cmd.Args) == 0 {
		return
	}
	id, ok := cmd.Args[0].(*parse.IdentifierNode)
	if !ok {
		return
	}
	w.typedArgs(id.Ident, cmd, piped, before)
	if id.Ident != "required" {
		return
	}
	// required "msg" <value>, or <value> | required "msg".
	switch {
	case len(cmd.Args) >= 3:
		if p, ok := w.chainOf(cmd.Args[2]); ok {
			w.addReq(p)
		}
	case piped && len(before) > 0 && len(before[len(before)-1].Args) == 1:
		if p, ok := w.chainOf(before[len(before)-1].Args[0]); ok {
			w.addReq(p)
		}
	}
}

// typedArgs notes the paths fn receives where it takes a concrete type.
func (w *readWalker) typedArgs(fn string, cmd *parse.CommandNode, piped bool, before []*parse.CommandNode) {
	sig := paramTypes(fn)
	if len(sig.params) == 0 {
		return
	}
	note := func(arg parse.Node, i int) {
		p, ok := w.chainOf(arg)
		if !ok || len(p) == 0 {
			return
		}
		if zero, ok := zeroOf(sig, i); ok {
			w.addTyped(p, zero)
		}
	}
	for i, a := range cmd.Args[1:] {
		note(a, i)
	}
	// The value piped in is the last argument.
	if piped && len(before) > 0 && len(before[len(before)-1].Args) == 1 {
		note(before[len(before)-1].Args[0], len(cmd.Args)-1)
	}
}

// zeroOf returns the zero value of the parameter at index i, when it is a
// string, a boolean or a number.
func zeroOf(sig funcSig, i int) (interface{}, bool) {
	var t reflect.Type
	switch {
	case sig.variadic && i >= len(sig.params)-1:
		t = sig.params[len(sig.params)-1].Elem()
	case i < len(sig.params):
		t = sig.params[i]
	default:
		return nil, false
	}
	switch t.Kind() {
	case reflect.String:
		return "", true
	case reflect.Bool:
		return false, true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return 0, true
	case reflect.Float32, reflect.Float64:
		return 0.0, true
	case reflect.Map:
		if t == reflect.TypeOf(map[string]interface{}{}) {
			return map[string]interface{}{}, true
		}
	}
	return nil, false
}

var (
	funcParamsOnce sync.Once
	funcParams     map[string]funcSig
)

// funcSig is the parameter types of a template function.
type funcSig struct {
	params   []reflect.Type
	variadic bool
}

// helmStringFuncs are the functions Helm adds to Sprig's that take a string
// first.
const tplFunc = "tpl"

var helmStringFuncs = []string{tplFunc, "fromYaml", "fromYamlArray"}

// paramTypes returns the parameter types of the template function fn, for the
// functions Helm renders with: Sprig's, and the few Helm adds.
func paramTypes(fn string) funcSig {
	funcParamsOnce.Do(func() {
		funcParams = map[string]funcSig{}
		for name, f := range sprig.TxtFuncMap() {
			t := reflect.TypeOf(f)
			if t == nil || t.Kind() != reflect.Func {
				continue
			}
			params := make([]reflect.Type, t.NumIn())
			for i := range params {
				params[i] = t.In(i)
			}
			funcParams[name] = funcSig{params: params, variadic: t.IsVariadic()}
		}
		for _, name := range helmStringFuncs {
			funcParams[name] = funcSig{params: []reflect.Type{reflect.TypeOf("")}}
		}
	})
	return funcParams[fn]
}
