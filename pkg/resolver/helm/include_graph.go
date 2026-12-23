package helm

import (
	"path"
	"strings"
	"text/template/parse"

	"helm.sh/helm/v3/pkg/chart"
)

// A template whose markers reach what another computes from its output, as a
// checksum or a test of what it renders, can change that result and still
// verify. The include graph says which top-level templates each one may
// include whole, so that no render marks the two together. Its nodes are the
// names Helm knows a template by: those of the chart's files and of the
// defines they hold.

// valuesTemplate is the node of the templates tpl may evaluate: the strings
// of the values and the chart's other files. No template has its name.
const valuesTemplate = "\x00values"

// templateRefs is what one template may call: the string literals it holds,
// read as template names, the literals of the name of each include, and
// whether it calls anything, as a template that does not parse may, or
// evaluates a template with tpl.
type templateRefs struct {
	base     string
	literals []string
	includes [][]string
	anything bool
	tpl      bool
}

// includeGraph is what the top-level templates of a chart may include.
type includeGraph struct {
	// included holds, for each template of files, the templates of files it
	// may include whole, directly or through what it calls: those it names
	// by the name Helm renders them under or by their path below their
	// chart's templates, every one when it includes a name none of whose
	// literals is a template's, and those the values and the chart's other
	// files may include when it calls tpl.
	included map[*chart.File]map[*chart.File]bool
	// defining holds the templates of files that hold a define or a block,
	// or do not parse: leaving one out of a render may leave out what others
	// call.
	defining map[*chart.File]bool
}

// includedTemplates returns the include graph of the templates of files.
func includedTemplates(ch *chart.Chart, files map[string]*chart.File, vals map[string]interface{}) includeGraph {
	refs := map[string][]templateRefs{}
	defining := map[*chart.File]bool{}
	var walk func(c *chart.Chart)
	walk = func(c *chart.Chart) {
		for _, dep := range c.Dependencies() {
			walk(dep)
		}
		base := path.Join(c.ChartFullPath(), "templates")
		for _, t := range c.Templates {
			if t != nil && addTemplateRefs(refs, path.Join(c.ChartFullPath(), t.Name), base, string(t.Data)) {
				defining[t] = true
			}
		}
		for _, f := range c.Files {
			if f != nil {
				addValueRefs(refs, base, string(f.Data))
			}
		}
		addValueRefs(refs, base, c.Values)
	}
	walk(ch)
	addValueRefs(refs, path.Join(ch.ChartFullPath(), "templates"), vals)

	callees := map[string]map[string]bool{}
	for name, defs := range refs {
		called := map[string]bool{}
		for _, r := range defs {
			r.addCallees(called, refs, files)
		}
		callees[name] = called
	}

	included := map[*chart.File]map[*chart.File]bool{}
	for name, f := range files {
		reach := map[*chart.File]bool{}
		seen := map[string]bool{name: true}
		next := []string{name}
		for len(next) > 0 {
			g := next[len(next)-1]
			next = next[:len(next)-1]
			for h := range callees[g] {
				if seen[h] {
					continue
				}
				seen[h] = true
				next = append(next, h)
				if target, ok := files[h]; ok && target != f {
					reach[target] = true
				}
			}
		}
		included[f] = reach
	}
	return includeGraph{included: included, defining: defining}
}

// addCallees adds to called the templates r may call.
func (r templateRefs) addCallees(called map[string]bool, refs map[string][]templateRefs, files map[string]*chart.File) {
	// A literal may name a template both as it is and below the chart's
	// templates: each one it names may be called.
	addCalled := func(lit string) bool {
		named := false
		for _, candidate := range []string{lit, path.Join(r.base, strings.TrimPrefix(lit, "/"))} {
			if _, ok := refs[candidate]; ok && candidate != valuesTemplate {
				called[candidate] = true
				named = true
			}
		}
		return named
	}
	anything := r.anything
	for _, lit := range r.literals {
		addCalled(lit)
	}
	for _, include := range r.includes {
		named := false
		for _, lit := range include {
			named = addCalled(lit) || named
		}
		anything = anything || !named
	}
	if anything {
		for f := range files {
			called[f] = true
		}
	}
	if r.tpl {
		called[valuesTemplate] = true
	}
}

// addTemplateRefs records what the file name and the defines it holds may
// call, and returns whether it holds any or does not parse.
func addTemplateRefs(refs map[string][]templateRefs, name, base, src string) bool {
	trees, ok := parseTemplates(name, src)
	if !ok {
		refs[name] = append(refs[name], templateRefs{base: base, anything: true})
		return true
	}
	defines := false
	for defined, t := range trees {
		defines = defines || defined != name
		r := templateRefs{base: base}
		r.walk(t.Root)
		refs[defined] = append(refs[defined], r)
	}
	if _, ok := refs[name]; !ok {
		refs[name] = nil
	}
	return defines
}

// addValueRefs records what tpl may call when it evaluates a string of v.
func addValueRefs(refs map[string][]templateRefs, base string, v interface{}) {
	switch x := v.(type) {
	case string:
		if !strings.Contains(x, "{{") {
			return
		}
		r := templateRefs{base: base}
		r.walkSource(x)
		refs[valuesTemplate] = append(refs[valuesTemplate], r)
	case map[string]interface{}:
		for _, e := range x {
			addValueRefs(refs, base, e)
		}
	case []interface{}:
		for _, e := range x {
			addValueRefs(refs, base, e)
		}
	}
}

func parseTemplates(name, src string) (map[string]*parse.Tree, bool) {
	tree := parse.New(name)
	tree.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := tree.Parse(src, "", "", trees); err != nil {
		return nil, false
	}
	return trees, true
}

// walkSource records what the template src, with the defines it holds, may
// call when tpl evaluates it. A source that does not parse calls nothing:
// tpl fails on it, and so does the render.
func (r *templateRefs) walkSource(src string) {
	trees, ok := parseTemplates(valuesTemplate, src)
	if !ok {
		return
	}
	for _, t := range trees {
		r.walk(t.Root)
	}
}

func (r *templateRefs) walk(node parse.Node) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			r.walk(c)
		}
	case *parse.ActionNode:
		r.walk(n.Pipe)
	case *parse.IfNode:
		r.walkBranch(&n.BranchNode)
	case *parse.RangeNode:
		r.walkBranch(&n.BranchNode)
	case *parse.WithNode:
		r.walkBranch(&n.BranchNode)
	case *parse.TemplateNode:
		r.literals = append(r.literals, n.Name)
		r.walk(n.Pipe)
	case *parse.PipeNode:
		if n == nil {
			return
		}
		for i, cmd := range n.Cmds {
			r.walkCommand(cmd, n.Cmds[:i])
		}
	case *parse.ChainNode:
		r.walk(n.Node)
	case *parse.StringNode:
		r.literals = append(r.literals, n.Text)
	}
}

func (r *templateRefs) walkBranch(b *parse.BranchNode) {
	r.walk(b.Pipe)
	r.walk(b.List)
	r.walk(b.ElseList)
}

// walkCommand records what a command may call; piped are the commands piped
// into it.
func (r *templateRefs) walkCommand(cmd *parse.CommandNode, piped []*parse.CommandNode) {
	for _, arg := range cmd.Args {
		r.walk(arg)
	}
	if len(cmd.Args) == 0 {
		return
	}
	ident, ok := cmd.Args[0].(*parse.IdentifierNode)
	if !ok {
		return
	}
	switch ident.Ident {
	case includeFunc:
		var name []string
		if len(cmd.Args) > 1 {
			name = stringsOf(cmd.Args[1], nil)
		} else {
			for _, c := range piped {
				name = stringsOf(c, name)
			}
		}
		r.includes = append(r.includes, name)
	case tplFunc:
		r.tpl = true
		for _, arg := range cmd.Args[1:] {
			if s, ok := arg.(*parse.StringNode); ok && strings.Contains(s.Text, "{{") {
				r.walkSource(s.Text)
			}
		}
	}
}

// stringsOf appends the string literals of node to lits.
func stringsOf(node parse.Node, lits []string) []string {
	switch n := node.(type) {
	case *parse.StringNode:
		lits = append(lits, n.Text)
	case *parse.PipeNode:
		if n != nil {
			for _, c := range n.Cmds {
				lits = stringsOf(c, lits)
			}
		}
	case *parse.CommandNode:
		for _, arg := range n.Args {
			lits = stringsOf(arg, lits)
		}
	case *parse.ChainNode:
		lits = stringsOf(n.Node, lits)
	}
	return lits
}
