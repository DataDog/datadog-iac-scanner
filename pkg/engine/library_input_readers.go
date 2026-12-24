/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"github.com/open-policy-agent/opa/v1/ast"
)

// libraryInputReaders lists, per library package, its rules and functions
// that read the input documents, directly or through others. A library that
// reads them somewhere does not make every rule using it read several
// documents: only a rule calling such a function does.
type libraryInputReaders []libraryReaders

type libraryReaders struct {
	path    ast.Ref
	readers map[string]bool
}

// genericLibraryRoot is where the libraries are: other data is static.
var genericLibraryRoot = ast.MustParseRef("data.generic")

// newLibraryInputReaders analyzes the libraries' modules.
func newLibraryInputReaders(mods ...*ast.Module) libraryInputReaders {
	var out libraryInputReaders
	for _, mod := range mods {
		if mod != nil {
			out = append(out, libraryReaders{path: mod.Package.Path, readers: moduleInputReaders(mod)})
		}
	}
	return out
}

// moduleInputReaders returns the rules of mod that read the input documents.
// A rule referring to another library, or to its own dynamically, is assumed
// to.
func moduleInputReaders(mod *ast.Module) map[string]bool {
	names := map[string]bool{}
	for _, r := range mod.Rules {
		names[ruleName(r)] = true
	}
	reads := map[string]bool{}
	deps := map[string]map[string]bool{}
	for _, r := range mod.Rules {
		name := ruleName(r)
		if deps[name] == nil {
			deps[name] = map[string]bool{}
		}
		if ruleDependencies(r, mod.Package.Path, names, deps[name]) {
			reads[name] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for name, on := range deps {
			for dep := range on {
				if !reads[name] && reads[dep] {
					reads[name], changed = true, true
				}
			}
		}
	}
	return reads
}

// ruleDependencies adds to deps the rules of the package at path that r
// refers to, and reports whether r reads the input documents itself.
func ruleDependencies(r *ast.Rule, path ast.Ref, names, deps map[string]bool) bool {
	reads := ruleReadsInputDocument(r)
	ast.WalkRefs(r, func(ref ast.Ref) bool {
		if v, ok := ref[0].Value.(ast.Var); ok && names[string(v)] {
			deps[string(v)] = true
		} else if ref.HasPrefix(path) {
			dep, ok := refRule(ref, path)
			reads = reads || !ok || !names[dep]
			if ok {
				deps[dep] = true
			}
		} else if ref.HasPrefix(genericLibraryRoot) || ref.Equal(ast.DefaultRootRef) {
			reads = true
		}
		return false
	})
	// A rule named bare, not called, is a variable until compiled.
	ast.WalkVars(r, func(v ast.Var) bool {
		if names[string(v)] {
			deps[string(v)] = true
		}
		return false
	})
	return reads
}

// refRule returns the rule of the package at path that ref names.
func refRule(ref, path ast.Ref) (string, bool) {
	if len(ref) <= len(path) {
		return "", false
	}
	s, ok := ref[len(path)].Value.(ast.String)
	return string(s), ok
}

func ruleName(r *ast.Rule) string {
	if v, ok := r.Head.Ref()[0].Value.(ast.Var); ok {
		return string(v)
	}
	return ""
}

// callsInputReader reports whether mod refers to a library rule that reads
// the input documents, or to a library rule it cannot name.
func (l libraryInputReaders) callsInputReader(mod *ast.Module) bool {
	aliases := map[ast.Var]ast.Ref{}
	for _, imp := range mod.Imports {
		path, ok := imp.Path.Value.(ast.Ref)
		if !ok || !path.HasPrefix(ast.DefaultRootRef) {
			continue
		}
		alias := imp.Alias
		if s, ok := path[len(path)-1].Value.(ast.String); ok && alias == "" {
			alias = ast.Var(s)
		}
		aliases[alias] = path
	}
	found := false
	visit := func(ref ast.Ref) bool {
		if v, ok := ref[0].Value.(ast.Var); ok && aliases[v] != nil {
			ref = append(aliases[v].Copy(), ref[1:]...)
		}
		if !ref.HasPrefix(genericLibraryRoot) {
			return found
		}
		for _, lib := range l {
			if ref.HasPrefix(lib.path) {
				name, ok := refRule(ref, lib.path)
				found = found || !ok || lib.readers[name]
				return found
			}
		}
		found = true
		return found
	}
	// The rules, not the imports, which name whole libraries.
	for _, r := range mod.Rules {
		ast.WalkRefs(r, visit)
	}
	return found
}

// inputDocuments is the list of input documents a rule iterates.
var inputDocuments = ast.MustParseRef("input.document")

// readsOneDocument reports whether each result of mod's policy provably reads
// one input document: every policy body iterates the documents once, with
// `some [i,] doc in input.document` at its top level, and refers to input
// otherwise only as input.document[i] outside comprehensions; nothing else of
// mod refers to input. Libraries are checked apart (see callsInputReader).
func readsOneDocument(mod *ast.Module) bool {
	if moduleHasWith(mod) || moduleHasInputImport(mod) {
		return false
	}
	for _, r := range mod.Rules {
		iterated, keys, ok := iteratedOnce(r)
		if !ok || refersToOtherDocuments(r, iterated, keys) {
			return false
		}
	}
	return true
}

// iteratedOnce returns the input.document terms a policy rule iterates at the
// top level of each of its bodies, and the variables of their indexes; false
// when a body does not iterate them exactly once. Other rules iterate none.
func iteratedOnce(r *ast.Rule) (iterated map[*ast.Term]bool, keys map[ast.Var]bool, ok bool) {
	iterated = map[*ast.Term]bool{}
	keys = map[ast.Var]bool{}
	for rule := r; rule != nil && ruleName(r) == policyRuleName; rule = rule.Else {
		n := 0
		for _, expr := range rule.Body {
			if t, key := iteratedDocuments(expr); t != nil {
				iterated[t] = true
				keys[key] = key != ""
				n++
			}
		}
		if n != 1 {
			return nil, nil, false
		}
	}
	return iterated, keys, true
}

// refersToOtherDocuments reports whether r refers to input other than as the
// iterated documents or, outside comprehensions, input.document[i].
func refersToOtherDocuments(r *ast.Rule, iterated map[*ast.Term]bool, keys map[ast.Var]bool) bool {
	inClosure := map[*ast.Term]bool{}
	ast.WalkClosures(r, func(x interface{}) bool {
		ast.WalkTerms(x, func(t *ast.Term) bool {
			inClosure[t] = true
			return false
		})
		return false
	})
	other := false
	ast.WalkTerms(r, func(t *ast.Term) bool {
		if ref, ok := t.Value.(ast.Ref); ok && ref[0].Equal(ast.InputRootDocument) {
			other = other || !iterated[t] && (inClosure[t] || !sameDocument(ref, keys))
			return true
		}
		other = other || t.Value.Compare(ast.InputRootDocument.Value) == 0
		return other
	})
	return other
}

// sameDocument reports whether ref is input.document[i], i the key of the
// documents' iteration.
func sameDocument(ref ast.Ref, keys map[ast.Var]bool) bool {
	if len(ref) < 3 || !ref[:2].Equal(inputDocuments) {
		return false
	}
	v, ok := ref[2].Value.(ast.Var)
	return ok && keys[v]
}

// iteratedDocuments returns the input.document term expr iterates with
// `some ... in`, and the variable of its index if it has one; nil when expr
// does not.
func iteratedDocuments(expr *ast.Expr) (*ast.Term, ast.Var) {
	decl, ok := expr.Terms.(*ast.SomeDecl)
	if !ok || len(decl.Symbols) != 1 {
		return nil, ""
	}
	call, ok := decl.Symbols[0].Value.(ast.Call)
	if !ok || len(call) < 3 {
		return nil, ""
	}
	var key ast.Var
	switch call[0].String() {
	case ast.Member.Ref().String():
	case ast.MemberWithKey.Ref().String():
		key, _ = call[1].Value.(ast.Var)
	default:
		return nil, ""
	}
	if last := call[len(call)-1]; last.Value.Compare(inputDocuments) == 0 {
		return last, key
	}
	return nil, ""
}
