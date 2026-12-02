/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package resourcemeta builds the "_dd_meta" object of a Terraform resource or
// data instance: its module-local address, its provider, whether it exists and
// the references its attributes make. Rules join resources through this object
// instead of reading "${...}" text. Nothing in it names the module instance
// that declares the block, so equal module content keeps one shared document.
//
// The package has no dependency on the evaluator or on OPA. Callers describe the
// instance (Target) and hand over the written body; references are read from the
// HCL expressions, never from rendered text.
package resourcemeta

import (
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/unknownval"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// Target describes one instance of a resource or data block.
//
// The object is shared by every module instance whose content is equal, so
// nothing in it names the caller: the address is local to the module instance
// that declares the block, and the module instance path is not written.
type Target struct {
	Data bool
	// Type and Name are the block labels, without any instance key.
	Type string
	Name string
	// Index is the formatted instance key of the resource (for example "[0]"),
	// "" when the block has no count or for_each. An unknown key is rendered as
	// "[" + unknownval.PartialRune + "]".
	Index string
	// Unknown reports that the existence of the instance depends on a count or
	// for_each that is not known: its own, or one of its enclosing module calls.
	Unknown bool
}

// Address returns the module-local Terraform address of the instance, for
// example "aws_s3_bucket.b[0]" or "data.aws_kms_key.k".
func Address(t Target) string {
	addr := t.Type + "." + t.Name + t.Index
	if t.Data {
		addr = "data." + addr
	}
	return addr
}

// Build returns the _dd_meta object of an instance whose written body is body.
// A nil body has no walkable attributes, so its references are unknown. A
// local reference is unknown: use BuildIn to resolve it.
func Build(body *hclsyntax.Body, t Target) map[string]interface{} {
	return BuildIn(body, t, nil)
}

// BuildIn is Build with the locals of the module that declares the instance,
// through which local references are resolved.
func BuildIn(body *hclsyntax.Body, t Target, locals Locals) map[string]interface{} {
	var exists interface{} = true
	if t.Unknown {
		exists = unknownval.Unknown()
	}
	return map[string]interface{}{
		"address":    Address(t),
		"provider":   providerOf(body, t.Type),
		"exists":     exists,
		"references": referencesDocument(collectEntriesIn(body, locals)),
	}
}

// providerIntern holds one instance of each provider name. Resources repeat the
// same few provider names, so every _dd_meta shares them.
var providerIntern sync.Map

func internProvider(s string) string {
	if v, ok := providerIntern.Load(s); ok {
		return v.(string)
	}
	v, _ := providerIntern.LoadOrStore(s, strings.Clone(s))
	return v.(string)
}

// providerOf returns the provider reference the resource uses as written, or
// the implied default: the text before the first underscore of the type.
func providerOf(body *hclsyntax.Body, typ string) string {
	if body != nil {
		if attr := body.Attributes["provider"]; attr != nil {
			if s, ok := literalText(attr.Expr); ok {
				return internProvider(s)
			}
		}
	}
	if i := strings.IndexByte(typ, '_'); i >= 0 {
		return internProvider(typ[:i])
	}
	return internProvider(typ)
}

// literalText is the text of a provider reference written as a traversal
// (aws.west) or as a plain string ("aws.west", as .tf.json writes it).
func literalText(e hclsyntax.Expression) (string, bool) {
	switch x := e.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		var parts []string
		for _, step := range x.Traversal {
			switch s := step.(type) {
			case hcl.TraverseRoot:
				parts = append(parts, s.Name)
			case hcl.TraverseAttr:
				parts = append(parts, s.Name)
			default:
				return "", false
			}
		}
		return strings.Join(parts, "."), len(parts) > 0
	case *hclsyntax.TemplateExpr:
		if len(x.Parts) == 1 {
			return literalText(x.Parts[0])
		}
	case *hclsyntax.LiteralValueExpr:
		if x.Val.Type() == cty.String && x.Val.IsKnown() && !x.Val.IsNull() {
			return x.Val.AsString(), true
		}
	}
	return "", false
}

// metaArguments are the top-level arguments that are not data joins.
var metaArguments = map[string]bool{
	"count": true, "for_each": true, "provider": true, "depends_on": true, "lifecycle": true,
}

// reservedRoots are the traversal roots that never name a resource instance.
var reservedRoots = map[string]bool{
	"var": true, "local": true, "module": true, "each": true,
	"count": true, "self": true, "path": true, "terraform": true,
}

// Collect returns the references of body, keyed by attribute path. A path is
// the dotted attribute path inside the body with block names as steps, a "*"
// step for a dynamic block and a list index for a repeated static block. Only
// attributes with a traversal get an entry. A reference that cannot be named
// is an entry with an unknown address, so an absent path means the attribute
// references nothing. Entries are sorted and distinct.
func Collect(body *hclsyntax.Body) map[string][]map[string]interface{} {
	return CollectIn(body, nil)
}

// CollectIn is Collect with the locals of the module declaring body, through
// which local references are resolved (see Locals).
func CollectIn(body *hclsyntax.Body, locals Locals) map[string][]map[string]interface{} {
	entries := collectEntriesIn(body, locals)
	out := make(map[string][]map[string]interface{}, len(entries))
	for path, es := range entries {
		list := make([]map[string]interface{}, len(es))
		for i, e := range es {
			list[i] = e.m
		}
		out[path] = list
	}
	return out
}

// collectEntriesIn is CollectIn with each entry's order key, which the document
// builder needs to intern equal content.
func collectEntriesIn(body *hclsyntax.Body, locals Locals) map[string][]entry {
	w := &walker{entries: make(map[string][]entry), seen: make(map[string]map[string]bool),
		ls: newLocalScope(locals)}
	if body == nil {
		w.add("", ref{})
		return w.result()
	}
	w.body("", body, nil, true)
	return w.result()
}

// ref is one reference, already classified.
type ref struct {
	// known reports that the address is named statically.
	known   bool
	address string
	hasAttr bool
	attr    string
	hasIdx  bool
	// idxKnown is false for an index that is not a literal: a non-literal key,
	// a splat, or a count or for_each key.
	idxKnown bool
	idx      interface{}
}

type entry struct {
	order string
	m     map[string]interface{}
}

type walker struct {
	entries map[string][]entry
	seen    map[string]map[string]bool
	ls      *localScope
}

func (w *walker) add(path string, r ref) {
	order := orderKey(r)
	if w.seen[path] == nil {
		w.seen[path] = make(map[string]bool)
	}
	if w.seen[path][order] {
		return
	}
	w.seen[path][order] = true
	w.entries[path] = append(w.entries[path], entry{order: order, m: internEntry(order, r)})
}

func (w *walker) result() map[string][]entry {
	for _, es := range w.entries {
		sort.Slice(es, func(i, j int) bool { return es[i].order < es[j].order })
	}
	return w.entries
}

// Interning. A document has one _dd_meta per resource, and most of its
// references repeat across resources: the same target, the same attribute, the
// same unknown. Equal content is built once and shared, so the documents (and
// the engine's conversion, which memoizes shared nodes) hold one copy. Shared
// values are read-only; nothing writes to a document after it is built.
var (
	// entryIntern: order key -> entry map.
	entryIntern sync.Map
	// listIntern: list key -> []interface{} of entry maps, boxed once.
	listIntern sync.Map
	// refsIntern: references content key -> references map.
	refsIntern sync.Map
)

// internEntry returns the shared entry map for an order key.
func internEntry(order string, r ref) map[string]interface{} {
	if v, ok := entryIntern.Load(order); ok {
		return v.(map[string]interface{})
	}
	v, _ := entryIntern.LoadOrStore(order, entryMap(r))
	return v.(map[string]interface{})
}

func entryMap(r ref) map[string]interface{} {
	m := make(map[string]interface{}, 3)
	if r.known {
		m["address"] = r.address
	} else {
		m["address"] = unknownval.Unknown()
	}
	if r.known && r.hasAttr {
		m["attr"] = r.attr
	}
	if r.known && r.hasIdx {
		if r.idxKnown {
			m["index"] = r.idx
		} else {
			m["index"] = unknownval.Unknown()
		}
	}
	return m
}

// lengthPrefixed appends s to b with its length, so joined parts never collide.
func lengthPrefixed(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
}

// listKey is the content key of a reference list.
func listKey(es []entry) string {
	var b strings.Builder
	for _, e := range es {
		lengthPrefixed(&b, e.order)
	}
	return b.String()
}

// internList returns the shared list of entry maps for the content key key.
func internList(key string, es []entry) interface{} {
	if v, ok := listIntern.Load(key); ok {
		return v
	}
	list := make([]interface{}, len(es))
	for i, e := range es {
		list[i] = e.m
	}
	var boxed interface{} = list
	v, _ := listIntern.LoadOrStore(key, boxed)
	return v
}

// referencesDocument converts the entries to the document shape, with lists as
// []interface{} like every other value of a document. Equal content is shared.
func referencesDocument(entries map[string][]entry) map[string]interface{} {
	paths := make([]string, 0, len(entries))
	for path := range entries {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	keys := make([]string, len(paths))
	var b strings.Builder
	for i, path := range paths {
		key := listKey(entries[path])
		keys[i] = key
		lengthPrefixed(&b, path)
		lengthPrefixed(&b, key)
	}
	content := b.String()
	if v, ok := refsIntern.Load(content); ok {
		return v.(map[string]interface{})
	}
	out := make(map[string]interface{}, len(paths))
	for i, path := range paths {
		out[path] = internList(keys[i], entries[path])
	}
	v, _ := refsIntern.LoadOrStore(content, out)
	return v.(map[string]interface{})
}

// orderKey sorts and dedupes entries by address, attribute and index text.
func orderKey(r ref) string {
	if !r.known {
		return "\x00"
	}
	idx := "\x00?"
	if r.hasIdx && r.idxKnown {
		switch v := r.idx.(type) {
		case float64:
			idx = strconv.FormatFloat(v, 'g', -1, 64)
		case string:
			idx = strconv.Quote(v)
		}
	}
	if !r.hasIdx {
		idx = "\x00-"
	}
	return r.address + "\x1f" + r.attr + "\x1f" + idx
}

// body walks the attributes and blocks of a body under path. top marks the
// resource body itself, whose meta-arguments are not joins.
func (w *walker) body(path string, b *hclsyntax.Body, scope []string, top bool) {
	for name, attr := range b.Attributes {
		if top && metaArguments[name] {
			continue
		}
		w.attribute(join(path, unknownval.EscapeKey(name)), attr.Expr, scope)
	}
	// Repeated static blocks of one type are a list in the document; a single
	// block is an object. A dynamic block of the same generated type mixes the
	// two shapes, which the walk cannot place, so that type is unknown.
	blocks := b.Blocks
	if top {
		blocks = withoutLifecycle(blocks)
	}
	counts := make(map[string]int)
	dynamicTypes := make(map[string]bool)
	for _, block := range blocks {
		if dynamicblock.Is(block) {
			dynamicTypes[dynamicblock.GeneratedType(block)] = true
		} else {
			counts[block.Type]++
		}
	}
	position := make(map[string]int)
	for _, block := range blocks {
		if dynamicblock.Is(block) {
			w.dynamic(path, block, scope)
			continue
		}
		if dynamicTypes[block.Type] {
			w.add(path, ref{})
			continue
		}
		step := join(path, unknownval.EscapeKey(block.Type))
		if counts[block.Type] > 1 {
			step = join(step, strconv.Itoa(position[block.Type]))
			position[block.Type]++
		}
		w.body(step, block.Body, scope, false)
	}
}

// withoutLifecycle drops the top-level lifecycle blocks, which are not joins.
func withoutLifecycle(blocks []*hclsyntax.Block) []*hclsyntax.Block {
	out := make([]*hclsyntax.Block, 0, len(blocks))
	for _, b := range blocks {
		if b.Type != "lifecycle" {
			out = append(out, b)
		}
	}
	return out
}

// dynamic walks a dynamic block: its for_each at the generated block's path and
// its content under a "*" step, with the iterator bound as a local name.
func (w *walker) dynamic(path string, block *hclsyntax.Block, scope []string) {
	gen := join(path, unknownval.EscapeKey(dynamicblock.GeneratedType(block)))
	if attr := block.Body.Attributes["for_each"]; attr != nil {
		w.attribute(gen, attr.Expr, scope)
	}
	content := dynamicblock.Content(block)
	if content == nil {
		w.add(gen, ref{})
		return
	}
	inner := append(append([]string(nil), scope...), dynamicblock.IteratorName(block))
	w.body(gen+".*", content, inner, false)
}

// attribute records the references of an attribute value under path. An object
// with literal keys and a tuple are split per leaf, so each leaf path names its
// own references.
func (w *walker) attribute(path string, e hclsyntax.Expression, scope []string) {
	switch x := e.(type) {
	case *hclsyntax.ObjectConsExpr:
		keys := make([]string, len(x.Items))
		literal := true
		for i, item := range x.Items {
			key, ok := literalKey(item.KeyExpr)
			if !ok {
				literal = false
				break
			}
			keys[i] = key
		}
		if literal {
			for i, item := range x.Items {
				w.attribute(join(path, unknownval.EscapeKey(keys[i])), item.ValueExpr, scope)
			}
			return
		}
	case *hclsyntax.TupleConsExpr:
		for i, el := range x.Exprs {
			w.attribute(join(path, strconv.Itoa(i)), el, scope)
		}
		return
	}
	c := &collector{scope: scope, ls: w.ls}
	c.walk(e)
	for _, r := range c.refs {
		w.add(path, r)
	}
}

// literalKey is the key of an object constructor item when it is written
// literally: a bare identifier or a constant string.
func literalKey(k hclsyntax.Expression) (string, bool) {
	if ck, ok := k.(*hclsyntax.ObjectConsKeyExpr); ok {
		if !ck.ForceNonLiteral {
			if kw := hcl.ExprAsKeyword(ck.Wrapped); kw != "" {
				return kw, true
			}
		}
		k = ck.Wrapped
	}
	val, diags := k.Value(nil)
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() || val.Type() != cty.String {
		return "", false
	}
	return val.AsString(), true
}

func join(path, step string) string {
	if path == "" {
		return step
	}
	return path + "." + step
}

// collector gathers the references of one attribute value.
type collector struct {
	scope []string
	refs  []ref
	// ls resolves local references; chain is the locals being expanded, the
	// path that leads to this expression, for cycle detection.
	ls    *localScope
	chain []string
}

// walk records the references in expression e. A node it does not know is
// recorded as an unknown reference when it contains any traversal.
func (c *collector) walk(e hclsyntax.Expression) {
	switch x := e.(type) {
	case *hclsyntax.ScopeTraversalExpr, *hclsyntax.RelativeTraversalExpr, *hclsyntax.IndexExpr, *hclsyntax.SplatExpr:
		items, subs, ok := flatten(e)
		if ok {
			for _, s := range subs {
				c.walk(s)
			}
			if name, isLocal := c.localName(items); isLocal {
				c.refs = append(c.refs, c.expandLocal(name, items[2:])...)
				return
			}
			c.refs = append(c.refs, c.classify(items))
			return
		}
		// The value is produced by something other than a reference (a
		// function, a conditional), so the address cannot be named.
		c.refs = append(c.refs, ref{})
		for _, child := range children(e) {
			c.walk(child)
		}
	case *hclsyntax.TemplateExpr:
		for _, p := range x.Parts {
			c.walk(p)
		}
	case *hclsyntax.TemplateWrapExpr:
		c.walk(x.Wrapped)
	case *hclsyntax.ConditionalExpr:
		c.walk(x.Condition)
		c.walk(x.TrueResult)
		c.walk(x.FalseResult)
	case *hclsyntax.FunctionCallExpr:
		for _, a := range x.Args {
			c.walk(a)
		}
	case *hclsyntax.ObjectConsExpr:
		for _, item := range x.Items {
			if _, literal := literalKey(item.KeyExpr); !literal {
				c.walk(item.KeyExpr)
			}
			c.walk(item.ValueExpr)
		}
	case *hclsyntax.TupleConsExpr:
		for _, el := range x.Exprs {
			c.walk(el)
		}
	case *hclsyntax.ForExpr:
		c.walk(x.CollExpr)
		saved := c.scope
		c.scope = append(append([]string(nil), saved...), x.KeyVar, x.ValVar)
		if x.KeyExpr != nil {
			c.walk(x.KeyExpr)
		}
		c.walk(x.ValExpr)
		if x.CondExpr != nil {
			c.walk(x.CondExpr)
		}
		c.scope = saved
	case *hclsyntax.ParenthesesExpr:
		c.walk(x.Expression)
	case *hclsyntax.UnaryOpExpr:
		c.walk(x.Val)
	case *hclsyntax.BinaryOpExpr:
		c.walk(x.LHS)
		c.walk(x.RHS)
	case *hclsyntax.LiteralValueExpr, *hclsyntax.AnonSymbolExpr:
	default:
		if len(e.Variables()) > 0 {
			c.refs = append(c.refs, ref{})
		}
	}
}

// children are the sub-expressions of a traversal node that may hold their
// own references. A splat's attribute part is relative to the splat, so it has
// none of its own.
func children(e hclsyntax.Expression) []hclsyntax.Expression {
	switch x := e.(type) {
	case *hclsyntax.RelativeTraversalExpr:
		return []hclsyntax.Expression{x.Source}
	case *hclsyntax.IndexExpr:
		return []hclsyntax.Expression{x.Collection, x.Key}
	case *hclsyntax.SplatExpr:
		return []hclsyntax.Expression{x.Source}
	}
	return nil
}

// step is one element of a flattened reference chain.
type step struct {
	kind stepKind
	name string
	val  interface{}
}

type stepKind int

const (
	stepRoot stepKind = iota
	stepAttr
	stepIdx
	stepIdxUnknown
)

// flatten reads a traversal chain (a.b[0].c, a.b[k].c, a.b[*].c, relative
// traversals of those) as one sequence of steps. subs are the index expressions
// inside the chain, which hold references of their own. ok is false when the
// chain does not start at a traversal root.
func flatten(e hclsyntax.Expression) (items []step, subs []hclsyntax.Expression, ok bool) {
	switch x := e.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return traversalSteps(x.Traversal), nil, true
	case *hclsyntax.RelativeTraversalExpr:
		src, srcSubs, ok := flatten(x.Source)
		if !ok {
			return nil, nil, false
		}
		return append(src, traversalSteps(x.Traversal)...), srcSubs, true
	case *hclsyntax.IndexExpr:
		src, srcSubs, ok := flatten(x.Collection)
		if !ok {
			return nil, nil, false
		}
		if lit, isLit := x.Key.(*hclsyntax.LiteralValueExpr); isLit && lit.Val.IsKnown() && !lit.Val.IsNull() {
			if lit.Val.Type() == cty.String {
				return append(src, step{kind: stepIdx, val: lit.Val.AsString()}), srcSubs, true
			}
			if lit.Val.Type() == cty.Number {
				f, _ := lit.Val.AsBigFloat().Float64()
				return append(src, step{kind: stepIdx, val: f}), srcSubs, true
			}
		}
		return append(src, step{kind: stepIdxUnknown}), append(srcSubs, x.Key), true
	case *hclsyntax.SplatExpr:
		src, srcSubs, ok := flatten(x.Source)
		if !ok {
			return nil, nil, false
		}
		rel, isRel := x.Each.(*hclsyntax.RelativeTraversalExpr)
		if !isRel {
			return nil, nil, false
		}
		if _, anon := rel.Source.(*hclsyntax.AnonSymbolExpr); !anon {
			return nil, nil, false
		}
		return append(append(src, step{kind: stepIdxUnknown}), traversalSteps(rel.Traversal)...), srcSubs, true
	}
	return nil, nil, false
}

func traversalSteps(t hcl.Traversal) []step {
	out := make([]step, 0, len(t))
	for _, s := range t {
		switch x := s.(type) {
		case hcl.TraverseRoot:
			out = append(out, step{kind: stepRoot, name: x.Name})
		case hcl.TraverseAttr:
			out = append(out, step{kind: stepAttr, name: x.Name})
		case hcl.TraverseIndex:
			if x.Key.IsKnown() && !x.Key.IsNull() && x.Key.Type() == cty.String {
				out = append(out, step{kind: stepIdx, val: x.Key.AsString()})
			} else if x.Key.IsKnown() && !x.Key.IsNull() && x.Key.Type() == cty.Number {
				f, _ := x.Key.AsBigFloat().Float64()
				out = append(out, step{kind: stepIdx, val: f})
			} else {
				out = append(out, step{kind: stepIdxUnknown})
			}
		default:
			out = append(out, step{kind: stepIdxUnknown})
		}
	}
	return out
}

// classify names the reference a chain makes: a resource or data instance
// address, its literal index and its first attribute. Anything else is unknown.
func (c *collector) classify(items []step) ref {
	unknown := ref{}
	if len(items) < 2 || items[0].kind != stepRoot {
		return unknown
	}
	root := items[0].name
	if reservedRoots[root] || c.inScope(root) {
		return unknown
	}
	var prefix, typ, name string
	var i int
	if root == "data" {
		if len(items) < 3 || items[1].kind != stepAttr || items[2].kind != stepAttr {
			return unknown
		}
		prefix, typ, name, i = "data.", items[1].name, items[2].name, 3
	} else {
		if items[1].kind != stepAttr {
			return unknown
		}
		typ, name, i = root, items[1].name, 2
	}
	r := ref{known: true, address: prefix + typ + "." + name}
	for ; i < len(items); i++ {
		it := items[i]
		switch it.kind {
		case stepAttr:
			if !r.hasAttr {
				r.hasAttr, r.attr = true, it.name
			}
		case stepIdx, stepIdxUnknown:
			// An index after the first attribute indexes that attribute's value.
			if r.hasAttr || r.hasIdx {
				continue
			}
			r.hasIdx = true
			r.idxKnown = it.kind == stepIdx
			r.idx = it.val
		}
	}
	return r
}

func (c *collector) inScope(name string) bool {
	for _, s := range c.scope {
		if s == name {
			return true
		}
	}
	return false
}

// PlainTarget describes the instance of a block read from its written file
// without evaluation: its module is unknown to the plain path, and a count or
// for_each keeps the instance unexpanded.
func PlainTarget(data bool, typ, name string, expanded bool) Target {
	t := Target{Data: data, Type: typ, Name: name}
	if expanded {
		t.Index = "[" + string(unknownval.PartialRune) + "]"
		t.Unknown = true
	}
	return t
}

// AttachDocument adds _dd_meta to every resource and data object of doc, the
// written document of the file whose body is body. The plain path does not
// evaluate the file, so its objects carry the written address: the root module
// and no instance key, with an unknown existence when a count or for_each is
// written.
func AttachDocument(doc map[string]interface{}, body *hclsyntax.Body) {
	if body == nil {
		return
	}
	// The file is all the plain path has: its locals resolve, the locals of
	// other files of the module do not (their references stay unknown).
	locals := LocalsOf(body)
	for _, block := range body.Blocks {
		if (block.Type != "resource" && block.Type != "data") || len(block.Labels) != 2 {
			continue
		}
		section := asDocument(doc[block.Type])
		byType := asDocument(section[unknownval.EscapeKey(block.Labels[0])])
		obj := asDocument(byType[unknownval.EscapeKey(block.Labels[1])])
		if obj == nil {
			continue
		}
		expanded := block.Body.Attributes["count"] != nil || block.Body.Attributes["for_each"] != nil
		t := PlainTarget(block.Type == "data", block.Labels[0], block.Labels[1], expanded)
		obj[unknownval.MetaKey] = BuildIn(block.Body, t, locals)
	}
	attachObjectMeta(doc, body, locals)
}

// asDocument returns v as a document object, or nil when it is not one.
func asDocument(v interface{}) map[string]interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		return x
	case model.Document:
		return x
	}
	return nil
}
