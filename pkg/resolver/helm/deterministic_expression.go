package helm

import (
	"strconv"
	"strings"
	"text/template/parse"
)

// templateExpression writes an expression without exceeding the space left for
// its edit. In particular, printing an already rewritten argument into several
// certificate branches cannot allocate a larger discarded expression.
type templateExpression struct {
	text      strings.Builder
	remaining int
	exhausted bool
}

func (e *templateExpression) write(parts ...string) {
	for _, part := range parts {
		if e.exhausted || len(part) > e.remaining {
			e.exhausted = true
			return
		}
		e.text.WriteString(part)
		e.remaining -= len(part)
	}
}

func (e *templateExpression) result() string {
	if e.exhausted {
		return ""
	}
	return e.text.String()
}

func (e *templateExpression) call(fn string, args []parse.Node, extra ...parse.Node) {
	e.write("(", fn)
	for _, operands := range [][]parse.Node{args, extra} {
		for _, arg := range operands {
			e.write(" ")
			e.argument(arg)
		}
	}
	e.write(")")
}

func (e *templateExpression) argument(arg parse.Node) {
	if e.exhausted {
		return
	}
	switch n := arg.(type) {
	case *parse.PipeNode:
		e.write("(")
		e.pipeline(n)
		e.write(")")
	case *parse.ChainNode:
		e.argument(n.Node)
		e.fields(n.Field)
	case *parse.IdentifierNode:
		e.write(n.Ident)
	case *parse.VariableNode:
		e.write(n.Ident[0])
		e.fields(n.Ident[1:])
	case *parse.FieldNode:
		e.fields(n.Ident)
	case *parse.StringNode:
		e.write(n.Quoted)
	case *parse.NumberNode:
		e.write(n.Text)
	case *parse.BoolNode:
		e.write(strconv.FormatBool(n.True))
	case *parse.DotNode:
		e.write(".")
	case *parse.NilNode:
		e.write("nil")
	default:
		e.exhausted = true
	}
}

func (e *templateExpression) fields(fields []string) {
	for _, field := range fields {
		e.write(".", field)
	}
}

func (e *templateExpression) pipeline(pipe *parse.PipeNode) {
	for i, variable := range pipe.Decl {
		if i > 0 {
			e.write(", ")
		}
		e.argument(variable)
	}
	if len(pipe.Decl) > 0 {
		if pipe.IsAssign {
			e.write(" = ")
		} else {
			e.write(" := ")
		}
	}
	for i, command := range pipe.Cmds {
		if i > 0 {
			e.write(" | ")
		}
		for j, arg := range command.Args {
			if j > 0 {
				e.write(" ")
			}
			e.argument(arg)
		}
	}
}
