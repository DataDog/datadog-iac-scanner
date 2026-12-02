/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package resourcemeta

import (
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Locals are the written local value expressions of one module directory, by
// name. A reference through local.NAME is resolved to the references of its
// expression, which the language links to the attribute that uses it. A nil
// expression is a name that cannot be resolved (for example one defined twice).
type Locals map[string]hclsyntax.Expression

const (
	// maxLocalDepth bounds how many locals one reference may pass through. A
	// deeper chain is one unknown reference.
	maxLocalDepth = 16
	// localBudget bounds how many local expansions one _dd_meta may make. A
	// local referenced many times through fan-out expands exponentially
	// without it; past the budget a local is one unknown reference.
	localBudget = 4096
)

// localScope is the locals of the module plus the expansion budget of the
// object being built.
type localScope struct {
	locals Locals
	budget int
}

func newLocalScope(locals Locals) *localScope {
	return &localScope{locals: locals, budget: localBudget}
}

// LocalsOf returns the locals written in the blocks of body, for the plain
// path, which only has one file. A name defined twice is unresolvable.
func LocalsOf(body *hclsyntax.Body) Locals {
	if body == nil {
		return nil
	}
	out := make(Locals)
	for _, block := range body.Blocks {
		if block.Type != "locals" {
			continue
		}
		for name, attr := range block.Body.Attributes {
			if _, dup := out[name]; dup {
				out[name] = nil
				continue
			}
			out[name] = attr.Expr
		}
	}
	return out
}

// localName is the name of the local a traversal reads, when the chain is
// local.NAME.... The root is a module local, not a loop variable.
func (c *collector) localName(items []step) (string, bool) {
	if c.ls == nil || len(items) < 2 || items[0].kind != stepRoot || items[0].name != "local" {
		return "", false
	}
	if c.inScope("local") || items[1].kind != stepAttr {
		return "", false
	}
	return items[1].name, true
}

// narrow returns the part of expression e that a traversal with the steps rest
// reads. Literal keys and indexes select one element of an object or tuple
// constructor; anything else (a non-literal key, a splat, a function result)
// keeps the whole expression, which lists every reference it makes.
func narrow(e hclsyntax.Expression, rest []step) hclsyntax.Expression {
	for len(rest) > 0 {
		s := rest[0]
		switch x := e.(type) {
		case *hclsyntax.ObjectConsExpr:
			key, ok := stepKey(s)
			if !ok {
				return e
			}
			var next hclsyntax.Expression
			for _, item := range x.Items {
				k, literal := literalKey(item.KeyExpr)
				if !literal {
					return e
				}
				if k == key {
					next = item.ValueExpr
					break
				}
			}
			if next == nil {
				return e
			}
			e = next
		case *hclsyntax.TupleConsExpr:
			i, ok := stepIndex(s)
			if !ok || i >= len(x.Exprs) {
				return e
			}
			e = x.Exprs[i]
		default:
			return e
		}
		rest = rest[1:]
	}
	return e
}

// stepKey is the object key a step names: an attribute, or a string index.
func stepKey(s step) (string, bool) {
	switch s.kind {
	case stepAttr:
		return s.name, true
	case stepIdx:
		if str, ok := s.val.(string); ok {
			return str, true
		}
	}
	return "", false
}

// stepIndex is the tuple index a step names: a literal non-negative integer.
func stepIndex(s step) (int, bool) {
	if s.kind != stepIdx {
		return 0, false
	}
	f, ok := s.val.(float64)
	if !ok || f < 0 || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

// expandLocal returns the references of the local name. Whatever the local's
// expression reads is listed, so a local mixing a resource and a variable
// gives both. A local that is missing, cyclic, too deep, or past the budget is
// one unknown reference.
func (c *collector) expandLocal(name string, rest []step) []ref {
	ls := c.ls
	expr := ls.locals[name]
	if expr == nil || slices.Contains(c.chain, name) || len(c.chain) >= maxLocalDepth || ls.budget <= 0 {
		return []ref{{}}
	}
	ls.budget--
	sub := &collector{ls: ls, chain: append(slices.Clip(c.chain), name)}
	sub.walk(narrow(expr, rest))
	return sub.refs
}

// objectReferences returns the references document of the written attributes
// attrs of an object that is not a resource: an output (its value) or a module
// call (its arguments). Each attribute is a path, split per leaf like resource
// arguments. Equal content is shared.
func objectReferences(attrs map[string]*hclsyntax.Attribute, skip map[string]bool, locals Locals) map[string]interface{} {
	w := &walker{entries: make(map[string][]entry), seen: make(map[string]map[string]bool),
		ls: newLocalScope(locals)}
	for name, attr := range attrs {
		if skip[name] {
			continue
		}
		w.attribute(unknownval.EscapeKey(name), attr.Expr, nil)
	}
	return referencesDocument(w.result())
}

// moduleMetaArguments are the module call arguments that are not data joins.
var moduleMetaArguments = map[string]bool{
	"count": true, "for_each": true, "providers": true, "depends_on": true,
	"source": true, "version": true,
}

// attachObjectMeta adds _dd_meta with references to every output and module
// call object of doc, the written document of body. An output's references are
// those of its value; a module call's, those of its arguments. Neither has an
// address, existence or provider: rules read the references only.
func attachObjectMeta(doc map[string]interface{}, body *hclsyntax.Body, locals Locals) {
	for _, block := range body.Blocks {
		if len(block.Labels) != 1 {
			continue
		}
		var obj map[string]interface{}
		var refs map[string]interface{}
		switch block.Type {
		case "output":
			value := block.Body.Attributes["value"]
			if value == nil {
				continue
			}
			obj = asDocument(asDocument(doc["output"])[unknownval.EscapeKey(block.Labels[0])])
			refs = objectReferences(map[string]*hclsyntax.Attribute{"value": value}, nil, locals)
		case "module":
			obj = asDocument(asDocument(doc["module"])[unknownval.EscapeKey(block.Labels[0])])
			refs = objectReferences(block.Body.Attributes, moduleMetaArguments, locals)
		default:
			continue
		}
		if obj == nil {
			continue
		}
		obj[unknownval.MetaKey] = map[string]interface{}{"references": refs}
	}
}
