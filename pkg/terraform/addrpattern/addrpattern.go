/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package addrpattern parses and matches Terraform resource address patterns,
// such as `module.network`, `aws_s3_bucket.logs["prod"]` or `aws_*.public`.
//
// A pattern uses Terraform address syntax relative to the root module:
// `[module.<name>[<key>].]*[data.]<type>.<name>[<key>]`, or a module call
// prefix alone. It matches its own address and everything under it: a step
// without an instance key, or with `[*]`, matches every instance, and a module
// prefix matches every resource of that call, nested calls included. A `*`
// matches any characters of one step and never crosses a `.`. Instance keys
// are compared by value, so a quoted `["*"]` is a literal key. Names are HCL
// identifiers, as Terraform names are.
//
// A `**` step, in place of module calls, matches zero or more module calls at
// any depth: `**.aws_s3_bucket.*` covers the buckets of the root module and of
// every module, and `**` alone covers every resource. Within a longer name,
// `**` means the same as `*`.
package addrpattern

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	moduleKeyword = "module"
	dataKeyword   = "data"
	anyDepth      = "**"
)

type keyKind int

const (
	// keyAny is a step written without a key, or with `[*]`.
	keyAny keyKind = iota
	keyString
	keyNumber
)

// key is the instance key of one step.
type key struct {
	kind  keyKind
	value string
}

func (k key) matches(other key) bool {
	return k.kind == keyAny || k == other
}

// step is one name of an address and its instance key. In a pattern, a deep
// step stands for zero or more module calls.
type step struct {
	name string
	key  key
	deep bool
}

// Pattern is a parsed resource address pattern.
type Pattern struct {
	raw      string
	modules  []step
	resource *resourceStep
	keyed    bool
}

type resourceStep struct {
	data bool
	typ  string
	step
}

// Address is a parsed Terraform resource instance address.
type Address struct {
	modules  []step
	resource resourceStep
}

// Parse parses a resource address pattern.
func Parse(pattern string) (*Pattern, error) {
	steps, err := tokenize(pattern, true)
	if err != nil {
		return nil, fmt.Errorf("invalid resource address pattern %q: %w", pattern, err)
	}
	modules, resource, err := structure(steps)
	if err != nil {
		return nil, fmt.Errorf("invalid resource address pattern %q: %w", pattern, err)
	}
	p := &Pattern{raw: pattern, modules: modules, resource: resource}
	for _, m := range modules {
		p.keyed = p.keyed || m.key.kind != keyAny
	}
	if resource != nil {
		p.keyed = p.keyed || resource.key.kind != keyAny
	}
	return p, nil
}

// ParseAddress parses a resource instance address, as Terraform writes it.
func ParseAddress(address string) (Address, error) {
	steps, err := tokenize(address, false)
	if err != nil {
		return Address{}, fmt.Errorf("invalid resource address %q: %w", address, err)
	}
	modules, resource, err := structure(steps)
	if err != nil {
		return Address{}, fmt.Errorf("invalid resource address %q: %w", address, err)
	}
	if resource == nil {
		return Address{}, fmt.Errorf("invalid resource address %q: a resource is expected", address)
	}
	return Address{modules: modules, resource: *resource}, nil
}

// String returns the pattern as written.
func (p *Pattern) String() string {
	return p.raw
}

// Keyed reports whether the pattern names an instance key, of a module call or
// of the resource. A keyed pattern can only match an address whose instance
// keys are all known.
func (p *Pattern) Keyed() bool {
	return p.keyed
}

// Match reports whether the pattern covers the address. complete tells that
// every instance key of the address is known: an address whose keys could not
// all be evaluated is only matched by a pattern without keys.
func (p *Pattern) Match(a *Address, complete bool) bool {
	if p.keyed && !complete {
		return false
	}
	return p.match(a, true)
}

// MatchDeclaration reports whether the pattern covers the declaration of the
// address, the instance keys of both left out: a keyed pattern may cover one
// of the instances an address with unknown keys stands for.
func (p *Pattern) MatchDeclaration(a *Address) bool {
	return p.match(a, false)
}

func (p *Pattern) match(a *Address, keys bool) bool {
	if !matchModules(p.modules, a.modules, p.resource == nil, keys) {
		return false
	}
	if p.resource == nil {
		return true
	}
	r := p.resource
	return r.data == a.resource.data && glob(r.typ, a.resource.typ) && glob(r.name, a.resource.name) &&
		(!keys || r.key.matches(a.resource.key))
}

// matchModules reports whether the module steps of a pattern match the module
// calls of an address: all of them, or, for a module prefix, the first ones.
func matchModules(pattern, calls []step, prefix, keys bool) bool {
	if len(pattern) == 0 {
		return prefix || len(calls) == 0
	}
	if pattern[0].deep {
		for skipped := 0; skipped <= len(calls); skipped++ {
			if matchModules(pattern[1:], calls[skipped:], prefix, keys) {
				return true
			}
		}
		return false
	}
	if len(calls) == 0 || !glob(pattern[0].name, calls[0].name) || (keys && !pattern[0].key.matches(calls[0].key)) {
		return false
	}
	return matchModules(pattern[1:], calls[1:], prefix, keys)
}

// structure checks that steps form `[module.<name>.]*[data.]<type>.<name>`,
// or a module call prefix alone, where `**` may stand for module calls.
func structure(steps []step) ([]step, *resourceStep, error) {
	var modules []step
	i := 0
	for i < len(steps) && (steps[i].name == moduleKeyword || steps[i].name == anyDepth) {
		if steps[i].name == anyDepth {
			if steps[i].key.kind != keyAny {
				return nil, nil, errors.New("`**` takes no instance key")
			}
			// Consecutive `**` steps match what one does: keep one, so a match
			// does not try every way of splitting module calls between them.
			if len(modules) == 0 || !modules[len(modules)-1].deep {
				modules = append(modules, step{name: anyDepth, deep: true})
			}
			i++
			continue
		}
		if steps[i].key.kind != keyAny {
			return nil, nil, errors.New("`module` takes no instance key; put it after the module name")
		}
		if i+1 >= len(steps) {
			return nil, nil, errors.New("a module name is expected after `module`")
		}
		modules = append(modules, steps[i+1])
		i += 2
	}
	rest := steps[i:]
	if len(rest) == 0 {
		return modules, nil, nil
	}
	resource := &resourceStep{}
	if rest[0].name == dataKeyword && rest[0].key.kind == keyAny {
		resource.data = true
		rest = rest[1:]
	}
	if len(rest) != 2 {
		return nil, nil, errors.New("a `<type>.<name>` resource address is expected")
	}
	if rest[0].key.kind != keyAny {
		return nil, nil, errors.New("a resource type takes no instance key; put it after the resource name")
	}
	resource.typ, resource.step = rest[0].name, rest[1]
	return modules, resource, nil
}

// tokenize splits an address into its dot-separated steps. Wildcards are only
// allowed in patterns.
func tokenize(s string, pattern bool) ([]step, error) {
	if s == "" {
		return nil, errors.New("it is empty")
	}
	var steps []step
	for i := 0; ; {
		start := i
		for i < len(s) && s[i] != '.' && s[i] != '[' {
			i++
		}
		if i == start {
			return nil, fmt.Errorf("a name is expected at offset %d", start)
		}
		st := step{name: s[start:i]}
		if err := checkName(st.name, pattern); err != nil {
			return nil, err
		}
		if i < len(s) && s[i] == '[' {
			k, n, err := parseKey(s[i:], pattern)
			if err != nil {
				return nil, err
			}
			st.key = k
			i += n
		}
		steps = append(steps, st)
		if i == len(s) {
			return steps, nil
		}
		if s[i] != '.' {
			return nil, fmt.Errorf("unexpected %q at offset %d", s[i], i)
		}
		i++
	}
}

// checkName checks a name of a pattern: an HCL identifier, as Terraform names
// are, in which `*` stands for any characters. A name of an address comes from
// Terraform and is only checked for wildcards.
func checkName(name string, pattern bool) error {
	if !pattern {
		if strings.ContainsRune(name, '*') {
			return fmt.Errorf("wildcard in name %q is only allowed in a pattern", name)
		}
		return nil
	}
	if hclsyntax.ValidIdentifier(strings.ReplaceAll(name, "*", "a")) {
		return nil
	}
	return fmt.Errorf("%q is not a valid Terraform name", name)
}

// parseKey parses the instance key s starts with, `[...]`, and returns how
// many bytes it spans.
func parseKey(s string, pattern bool) (key, int, error) {
	switch {
	case strings.HasPrefix(s, "[*]"):
		if !pattern {
			return key{}, 0, errors.New("`[*]` is only allowed in a pattern")
		}
		return key{kind: keyAny}, len("[*]"), nil
	case strings.HasPrefix(s, `["`):
		value, n, err := unquote(s[1:])
		if err != nil {
			return key{}, 0, err
		}
		if 1+n >= len(s) || s[1+n] != ']' {
			return key{}, 0, errors.New("`]` is expected after a quoted instance key")
		}
		return key{kind: keyString, value: value}, n + 2, nil
	}
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return key{}, 0, errors.New("unterminated instance key")
	}
	n, err := strconv.ParseUint(s[1:end], 10, 64)
	if err != nil {
		return key{}, 0, fmt.Errorf("instance key %s must be a number, a quoted string or *", s[:end+1])
	}
	return key{kind: keyNumber, value: strconv.FormatUint(n, 10)}, end + 1, nil
}

// unquote decodes the HCL quoted string s starts with, as HCL decodes it, and
// returns how many bytes it spans. A lone `${` or `%{` is taken literally,
// as `$${` and `%%{` are.
func unquote(s string) (value string, n int, err error) {
	end := 1
	for end < len(s) && s[end] != '"' {
		if s[end] == '\\' {
			end++
		}
		end++
	}
	if end >= len(s) {
		return "", 0, errors.New("unterminated quoted instance key")
	}
	if content := s[1:end]; !strings.ContainsAny(content, `\$%`) {
		// Nothing to decode, as in most keys.
		return content, end + 1, nil
	}
	expr, diags := hclsyntax.ParseExpression([]byte(literalTemplates(s[:end+1])), "", hcl.InitialPos)
	if diags.HasErrors() {
		return "", 0, fmt.Errorf("invalid escape in quoted instance key %s: %s", s[:end+1], diags[0].Detail)
	}
	template, ok := expr.(*hclsyntax.TemplateExpr)
	if !ok || !template.IsStringLiteral() {
		return "", 0, fmt.Errorf("quoted instance key %s must be a literal string", s[:end+1])
	}
	v, diags := template.Value(nil)
	if diags.HasErrors() || v.Type() != cty.String {
		return "", 0, fmt.Errorf("quoted instance key %s must be a literal string", s[:end+1])
	}
	return v.AsString(), end + 1, nil
}

// literalTemplates escapes the template sequences of quoted that are not
// escaped yet, so that HCL reads them as literal text.
func literalTemplates(quoted string) string {
	var b strings.Builder
	for i := 0; i < len(quoted); i++ {
		c := quoted[i]
		b.WriteByte(c)
		if (c == '$' || c == '%') && i+1 < len(quoted) && quoted[i+1] == '{' && (i == 0 || quoted[i-1] != c) {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// glob reports whether name matches pattern, where `*` matches any sequence of
// characters.
func glob(pattern, name string) bool {
	star, resume := -1, 0
	p, n := 0, 0
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, resume = p, n
			p++
		case p < len(pattern) && pattern[p] == name[n]:
			p++
			n++
		case star >= 0:
			resume++
			p, n = star+1, resume
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
