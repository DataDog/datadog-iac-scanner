/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package localdata

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
)

// awsIAMPolicyDocumentType is the AWS data source that renders an IAM policy.
const awsIAMPolicyDocumentType = "aws_iam_policy_document"

const (
	// defaultPolicyVersion is the policy language version the provider defaults to.
	defaultPolicyVersion = "2012-10-17"
	defaultPolicyEffect  = "Allow"
)

// policyStatement is one policy statement.
type policyStatement struct {
	Sid           string
	Effect        string
	Actions       []string
	NotActions    []string
	Resources     []string
	NotResources  []string
	Principals    map[string][]string
	NotPrincipals map[string][]string
	Condition     map[string]map[string][]string
	// Unknown names the fields of the rendered statement that the
	// configuration does not decide, sorted: one that reads a value the eval
	// of a decoder that tracks them misses (Documents), and one whose order
	// the provider takes from a set of blocks, which the configuration does
	// not have: its Principal or NotPrincipal when two blocks share a type,
	// its Condition when two share a test and a variable.
	Unknown []string
	// Refused is set when the provider refuses the statement block: for the
	// decoder of Documents, a policy variable it would rewrite (policyVars)
	// in a document of version 2008-10-17.
	Refused bool
}

// policyDocument is a rendered policy document.
type policyDocument struct {
	ID         string
	Version    string
	Statements []policyStatement
	// Incomplete is set when a dynamic block of the document could not be
	// expanded, so Statements may lack some it declares.
	Incomplete bool
	// Refused is set when the provider refuses the document: two statements of
	// the body share a sid, or, for the decoder of Documents, two statements
	// of its source_policy_documents do, or it refuses a statement block.
	Refused bool
	// Undecided is set when the decoder tracks what its eval misses and the
	// document as a whole reads such a value: its id or version, or the sid
	// of a statement of a document that merges others by sid.
	Undecided bool
}

var documentSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "id"},
		{Name: "policy_id"},
		{Name: "version"},
		{Name: "source_policy_documents"},
		{Name: "override_policy_documents"},
		{Name: "source_json"},
		{Name: "override_json"},
	},
	Blocks: []hcl.BlockHeaderSchema{{Type: "statement"}, dynamicHeader},
}

var statementSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "sid"},
		{Name: "effect"},
		{Name: "actions"},
		{Name: "not_actions"},
		{Name: "resources"},
		{Name: "not_resources"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "principals"},
		{Type: "not_principals"},
		{Type: "condition"},
		dynamicHeader,
	},
}

var principalSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "type"}, {Name: "identifiers"}},
}

var conditionSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "test"}, {Name: "variable"}, {Name: "values"}},
}

// policyDocumentAttributes renders the json and minified_json attributes; the
// two only differ in whitespace, which rules do not read.
func policyDocumentAttributes(ctx context.Context, body hcl.Body, eval EvalFunc) map[string]string {
	policy, ok := decodePolicyDocument(ctx, body, eval)
	// Any unresolved dynamic or source/override leaves the document incomplete,
	// so emitting a partial policy would mislead rules.
	if !ok || policy.Incomplete || ctx.Err() != nil {
		return nil
	}
	out, err := policy.render()
	if err != nil {
		return nil
	}
	return map[string]string{"json": out, "minified_json": out}
}

// policyDocumentValue is the document of an aws_iam_policy_document body as
// the provider renders its json, for Documents: cty.NilVal when it is not
// rendered, the provider refuses it, or a value it reads as a whole is not
// wholly known, and with each Unknown field of a statement unknown. The
// provider writes the identifiers of a principal of a source document in
// descending order, as it writes those of a block.
func policyDocumentValue(ctx context.Context, body hcl.Body, eval EvalFunc) cty.Value {
	policy, ok := newPlanDecoder(ctx, eval).policyDocument(body)
	if !ok || policy.Incomplete || policy.Refused || policy.Undecided || ctx.Err() != nil {
		return cty.NilVal
	}
	for i := range policy.Statements {
		st := &policy.Statements[i]
		st.Principals, st.NotPrincipals = descendingIDs(st.Principals), descendingIDs(st.NotPrincipals)
	}
	v := jsonValue(policy.rendered())
	if v == cty.NilVal {
		return cty.NilVal
	}
	return withUnknownFields(v, policy.Statements)
}

// withUnknownFields is v, a rendered document, with the Unknown fields of
// each of its statements, stmts, unknown.
func withUnknownFields(v cty.Value, stmts []policyStatement) cty.Value {
	if !v.Type().HasAttribute("Statement") {
		return v
	}
	rendered := v.GetAttr("Statement").AsValueSlice()
	for i := range stmts {
		if len(stmts[i].Unknown) == 0 {
			continue
		}
		fields := rendered[i].AsValueMap()
		for _, f := range stmts[i].Unknown {
			fields[f] = cty.DynamicVal
		}
		rendered[i] = cty.ObjectVal(fields)
	}
	doc := v.AsValueMap()
	doc["Statement"] = cty.TupleVal(rendered)
	return cty.ObjectVal(doc)
}

// descendingIDs is p with the identifiers of each type in descending order,
// duplicates kept.
func descendingIDs(p map[string][]string) map[string][]string {
	if len(p) == 0 {
		return p
	}
	out := make(map[string][]string, len(p))
	for typ, ids := range p {
		ids = slices.Clone(ids)
		slices.Sort(ids)
		slices.Reverse(ids)
		out[typ] = ids
	}
	return out
}

// decodePolicyDocument reads the policy an aws_iam_policy_document body
// declares, merging the source and override documents it names the way
// Terraform does. Arguments the data source does not define, and values eval
// cannot resolve, are left out rather than discarding the document. ok is
// false when a named source or override document could not be read.
func decodePolicyDocument(ctx context.Context, body hcl.Body, eval EvalFunc) (policyDocument, bool) {
	return newDecoder(ctx, eval).policyDocument(body)
}

// policyDocument is decodePolicyDocument with the decoder d.
func (d decoder) policyDocument(body hcl.Body) (policyDocument, bool) {
	content, _, _ := body.PartialContent(documentSchema)
	if content == nil {
		return policyDocument{}, true
	}
	own, undecided := d.ownDocument(content)
	var policy policyDocument
	sourceDocs, ok := d.documents(content.Attributes["source_json"])
	if !ok {
		return policyDocument{}, false
	}
	more, ok := d.documents(content.Attributes["source_policy_documents"])
	if !ok {
		return policyDocument{}, false
	}
	for _, src := range append(sourceDocs, more...) {
		policy.merge(src)
	}
	policy.merge(own)
	// The provider refuses a sid that two statements of its sources share, in
	// one source or two.
	refused := d.planned() && sharedSid(more)
	policy.Incomplete, policy.Refused, policy.Undecided = *d.skipped, own.Refused || refused, undecided
	// Match the provider: override_policy_documents then override_json so the
	// deprecated singular wins last.
	overrideDocs, ok := d.documents(content.Attributes["override_policy_documents"])
	if !ok {
		return policyDocument{}, false
	}
	more, ok = d.documents(content.Attributes["override_json"])
	if !ok {
		return policyDocument{}, false
	}
	for _, override := range append(overrideDocs, more...) {
		policy.merge(override)
	}
	return policy, true
}

// ownDocument reads the document the content of a document body declares
// itself, without the documents it merges. undecided is set when the decoder
// tracks what its eval misses and the document as a whole reads such a value
// (policyDocument.Undecided).
func (d decoder) ownDocument(content *hcl.BodyContent) (own policyDocument, undecided bool) {
	undecided = d.misses(func() {
		own.ID = d.str(content.Attributes["policy_id"])
		own.Version = d.str(content.Attributes["version"])
		if own.ID == "" {
			own.ID = d.str(content.Attributes["id"])
		}
	})
	// Match the provider schema default so an unset own version upgrades
	// sources the same way Terraform does.
	if own.Version == "" {
		own.Version = defaultPolicyVersion
	}
	sids := map[string]bool{}
	for _, block := range d.blocks(content, "statement") {
		st := block.d.statement(block.body, own.Version)
		own.Refused = own.Refused || st.Refused || st.Sid != "" && sids[st.Sid]
		sids[st.Sid] = true
		own.Statements = append(own.Statements, st)
		// A statement of unknown sid may override any other.
		undecided = undecided || slices.Contains(st.Unknown, "Sid") && merges(content)
	}
	return own, undecided
}

// sharedSid reports whether two statements of docs share a non-empty sid.
func sharedSid(docs []policyDocument) bool {
	sids := map[string]bool{}
	for i := range docs {
		for j := range docs[i].Statements {
			sid := docs[i].Statements[j].Sid
			if sid != "" && sids[sid] {
				return true
			}
			sids[sid] = true
		}
	}
	return false
}

// merges reports whether a document body content names other documents.
func merges(content *hcl.BodyContent) bool {
	for _, name := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if content.Attributes[name] != nil {
			return true
		}
	}
	return false
}

// merge merges other into p as the provider does: a non-empty Id replaces p's,
// Version upgrades lexicographically, and statements override by sid.
func (p *policyDocument) merge(other policyDocument) {
	if other.ID != "" {
		p.ID = other.ID
	}
	if other.Version > p.Version {
		p.Version = other.Version
	}
	p.Statements = overrideBySid(p.Statements, other.Statements)
}

// overrideBySid adds statements to base, replacing the statement of base with
// the same non-empty sid in place.
func overrideBySid(base, statements []policyStatement) []policyStatement {
	for i := range statements {
		st := &statements[i]
		replaced := false
		if st.Sid != "" {
			for j := range base {
				if base[j].Sid == st.Sid {
					base[j] = *st
					replaced = true
					break
				}
			}
		}
		if !replaced {
			base = append(base, *st)
		}
	}
	return base
}

// setStrings deduplicates and sorts items in descending order, matching
// terraform-provider-aws's set serialization for IAM policy lists.
func setStrings(items []string) []string {
	if len(items) <= 1 {
		return items
	}
	out := slices.Clone(items)
	slices.Sort(out)
	out = slices.Compact(out)
	slices.Reverse(out)
	return out
}

// statement reads a statement block body of a document of version version.
func (d decoder) statement(body hcl.Body, version string) policyStatement {
	content, _, _ := body.PartialContent(statementSchema)
	if content == nil {
		return policyStatement{}
	}
	var st policyStatement
	// field reads the field of the rendered statement with read, which
	// reports whether the provider joins it from blocks.
	field := func(name string, read func() (joined bool)) {
		joined := false
		if d.misses(func() { joined = read() }) || joined {
			st.Unknown = append(st.Unknown, name)
		}
	}
	field("Sid", func() bool { st.Sid = d.str(content.Attributes["sid"]); return false })
	for _, l := range []struct {
		field, attr string
		into        *[]string
	}{
		{"Action", "actions", &st.Actions}, {"NotAction", "not_actions", &st.NotActions},
		{"Resource", "resources", &st.Resources}, {"NotResource", "not_resources", &st.NotResources},
	} {
		field(l.field, func() bool { *l.into = setStrings(d.list(content.Attributes[l.attr])); return false })
	}
	field("Effect", func() bool {
		// The provider defaults effect when it is omitted or null.
		if attr := content.Attributes["effect"]; attr == nil {
			st.Effect = defaultPolicyEffect
		} else if v, ok := d.eval(attr.Expr); ok {
			v, _ = v.UnmarkDeep()
			if v.IsNull() {
				st.Effect = defaultPolicyEffect
			} else {
				st.Effect = toString(v)
			}
		}
		return false
	})
	for _, p := range []struct {
		field, blocks string
		into          *map[string][]string
	}{{"Principal", "principals", &st.Principals}, {"NotPrincipal", "not_principals", &st.NotPrincipals}} {
		field(p.field, func() (joined bool) {
			for _, block := range d.blocks(content, p.blocks) {
				var again bool
				*p.into, again = block.d.principal(*p.into, block.body)
				joined = joined || again
			}
			return joined
		})
	}
	field("Condition", func() (joined bool) {
		for _, block := range d.blocks(content, "condition") {
			var again bool
			st.Condition, again = block.d.condition(st.Condition, block.body)
			joined = joined || again
		}
		return joined
	})
	slices.Sort(st.Unknown)
	if d.planned() {
		st.withPolicyVars(version)
	}
	return st
}

// withPolicyVars rewrites the policy variables of the lists of st, a
// statement block of a document of version version, as the provider writes
// them (policyVars), and sets Refused when the provider refuses one.
func (st *policyStatement) withPolicyVars(version string) {
	vars := func(list []string) []string {
		list, refused := policyVars(list, version)
		st.Refused = st.Refused || refused
		return list
	}
	st.Resources, st.NotResources = vars(st.Resources), vars(st.NotResources)
	for _, p := range []map[string][]string{st.Principals, st.NotPrincipals} {
		for typ, ids := range p {
			p[typ] = vars(ids)
		}
	}
	for _, byVariable := range st.Condition {
		for variable, values := range byVariable {
			byVariable[variable] = vars(values)
		}
	}
}

// policyVars is list with the escape &{ of a policy variable rewritten to ${,
// as the provider writes the resources, principal identifiers and condition
// values of the statement blocks of a document of version version, though
// not their actions. refused is set for one of version 2008-10-17, which the
// provider refuses.
func policyVars(list []string, version string) (out []string, refused bool) {
	if !slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, "&{") }) {
		return list, false
	}
	if version == "2008-10-17" {
		return list, true
	}
	out = make([]string, len(list))
	for i, s := range list {
		out[i] = strings.ReplaceAll(s, "&{", "${")
	}
	return out, false
}

// principal adds the principal block body to into. joined is set when into
// already has its type.
func (d decoder) principal(into map[string][]string, body hcl.Body) (out map[string][]string, joined bool) {
	content, _, _ := body.PartialContent(principalSchema)
	if content == nil {
		return into, false
	}
	typ := d.str(content.Attributes["type"])
	if typ == "" {
		return into, false
	}
	ids := d.list(content.Attributes["identifiers"])
	if len(ids) == 0 {
		// An empty identifiers list is not a principal the provider would emit.
		return into, false
	}
	if into == nil {
		into = map[string][]string{}
	}
	_, joined = into[typ]
	into[typ] = setStrings(append(into[typ], ids...))
	return into, joined
}

// condition adds the condition block body to into. joined is set when into
// already has its test and variable.
func (d decoder) condition(into map[string]map[string][]string, body hcl.Body) (out map[string]map[string][]string,
	joined bool) {
	content, _, _ := body.PartialContent(conditionSchema)
	if content == nil {
		return into, false
	}
	variable := d.str(content.Attributes["variable"])
	if variable == "" {
		return into, false
	}
	test := d.str(content.Attributes["test"])
	if test == "" {
		return into, false
	}
	values := d.list(content.Attributes["values"])
	if len(values) == 0 {
		// A condition without values is not a constraint; emitting it would
		// look gated when it is not.
		return into, false
	}
	if into == nil {
		into = map[string]map[string][]string{}
	}
	if into[test] == nil {
		into[test] = map[string][]string{}
	}
	_, joined = into[test][variable]
	into[test][variable] = append(into[test][variable], values...)
	return into, joined
}

// documents reads a list of policy JSON documents. Null and empty string are
// treated as unset. ok is false when the attribute is set but an element is
// missing or not parseable policy JSON, so the caller does not merge a partial
// document. The decoder of Documents reads each as the provider does
// (parsePlannedJSON), and skips an element that is the empty string, as the
// provider does.
func (d decoder) documents(attr *hcl.Attribute) ([]policyDocument, bool) {
	if attr == nil {
		return nil, true
	}
	v, ok := d.eval(attr.Expr)
	if !ok {
		return nil, false
	}
	v, _ = v.UnmarkDeep()
	if v.IsNull() {
		return nil, true
	}
	if !v.IsKnown() {
		return nil, false
	}
	ty := v.Type()
	if ty == cty.String {
		s := toString(v)
		if s == "" {
			return nil, true
		}
		policy, ok := d.parse(s)
		if !ok {
			return nil, false
		}
		return []policyDocument{policy}, true
	}
	if !ty.IsListType() && !ty.IsTupleType() && !ty.IsSetType() {
		return nil, false
	}
	return d.documentList(v)
}

// parse reads the policy document s as JSON: as the provider does for the
// decoder of Documents (parsePlannedJSON), and in the shapes the legacy rule
// documents read otherwise (parsePolicyJSON).
func (d decoder) parse(s string) (policyDocument, bool) {
	if d.planned() {
		return parsePlannedJSON(s)
	}
	return parsePolicyJSON(s)
}

// documentList reads the documents of v, a known list of policy JSON
// documents, as documents does.
func (d decoder) documentList(v cty.Value) ([]policyDocument, bool) {
	out := make([]policyDocument, 0, v.LengthInt())
	for it := v.ElementIterator(); it.Next(); {
		_, elem := it.Element()
		s := toString(elem)
		if s == "" && d.planned() && elem.Type() == cty.String && !elem.IsNull() {
			continue
		}
		if s == "" {
			return nil, false
		}
		policy, ok := d.parse(s)
		if !ok {
			return nil, false
		}
		out = append(out, policy)
	}
	return out, true
}

// renderedStatement is one statement in the shape terraform-provider-aws writes
// to the json attribute: AWS IAM policy grammar keys (Action, Principal,
// Resource, NotAction, NotPrincipal, NotResource), with single-element lists
// collapsed to strings and every-principal written as "*".
type renderedStatement struct {
	Action       interface{}                       `json:"Action,omitempty"`
	Condition    map[string]map[string]interface{} `json:"Condition,omitempty"`
	Effect       string                            `json:"Effect,omitempty"`
	NotAction    interface{}                       `json:"NotAction,omitempty"`
	NotPrincipal interface{}                       `json:"NotPrincipal,omitempty"`
	NotResource  interface{}                       `json:"NotResource,omitempty"`
	Principal    interface{}                       `json:"Principal,omitempty"`
	Resource     interface{}                       `json:"Resource,omitempty"`
	Sid          string                            `json:"Sid,omitempty"`
}

type renderedPolicy struct {
	ID        string              `json:"Id,omitempty"`
	Statement []renderedStatement `json:"Statement,omitempty"`
	Version   string              `json:"Version,omitempty"`
}

func collapseList(list []string) interface{} {
	switch len(list) {
	case 0:
		return nil
	case 1:
		return list[0]
	default:
		return list
	}
}

func collapsePrincipal(p map[string][]string) interface{} {
	if len(p) == 0 {
		return nil
	}
	if ids, ok := p["*"]; ok && len(p) == 1 && len(ids) == 1 && ids[0] == "*" {
		return "*"
	}
	out := make(map[string]interface{}, len(p))
	for k, ids := range p {
		if v := collapseList(ids); v != nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func collapseCondition(c map[string]map[string][]string) map[string]map[string]interface{} {
	if len(c) == 0 {
		return nil
	}
	out := make(map[string]map[string]interface{}, len(c))
	for test, vars := range c {
		collapsedVars := make(map[string]interface{}, len(vars))
		for k, vals := range vars {
			if v := collapseList(vals); v != nil {
				collapsedVars[k] = v
			}
		}
		if len(collapsedVars) > 0 {
			out[test] = collapsedVars
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// render renders the policy in the shape terraform-provider-aws writes to the
// json attribute.
func (p policyDocument) render() (string, error) {
	buf := &bytes.Buffer{}
	encoder := json.NewEncoder(buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(p.rendered()); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// rendered is the policy in the shape terraform-provider-aws writes to the
// json attribute, before it is encoded.
func (p policyDocument) rendered() renderedPolicy {
	// The provider writes its default version when none is given.
	version := p.Version
	if version == "" {
		version = defaultPolicyVersion
	}
	out := renderedPolicy{ID: p.ID, Version: version}
	if len(p.Statements) > 0 {
		out.Statement = make([]renderedStatement, len(p.Statements))
	}
	for i := range p.Statements {
		st := &p.Statements[i]
		out.Statement[i] = renderedStatement{
			Action:       collapseList(st.Actions),
			Condition:    collapseCondition(st.Condition),
			Effect:       st.Effect,
			NotAction:    collapseList(st.NotActions),
			NotPrincipal: collapsePrincipal(st.NotPrincipals),
			NotResource:  collapseList(st.NotResources),
			Principal:    collapsePrincipal(st.Principals),
			Resource:     collapseList(st.Resources),
			Sid:          st.Sid,
		}
	}
	return out
}

// parsePolicyJSON reads a policy document given as JSON, in AWS policy grammar
// or in the shape render produces. ok is false when the document, or any field
// of it that is present, cannot be read, so the caller never merges a statement
// that lost part of itself (a dropped Condition would turn a guarded Deny or
// Allow into an unconditional one).
func parsePolicyJSON(raw string) (policyDocument, bool) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return policyDocument{}, false
	}
	r := &jsonReader{}
	policy := policyDocument{ID: r.str(doc["Id"]), Version: r.str(doc["Version"])}
	stmts, ok := doc["Statement"]
	if !ok || isJSONNull(stmts) {
		return policy, r.ok()
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(stmts, &list); err != nil {
		var single map[string]json.RawMessage
		if err := json.Unmarshal(stmts, &single); err != nil {
			return policyDocument{}, false
		}
		list = []map[string]json.RawMessage{single}
	}
	for _, st := range list {
		if st == nil {
			return policyDocument{}, false
		}
		policy.Statements = append(policy.Statements, policyStatement{
			Sid:           r.str(st["Sid"]),
			Effect:        r.str(st["Effect"]),
			Actions:       r.strings(first(st, "Action", "Actions")),
			NotActions:    r.strings(first(st, "NotAction", "Not_actions")),
			Resources:     r.strings(first(st, "Resource", "Resources")),
			NotResources:  r.strings(first(st, "NotResource", "Not_resources")),
			Principals:    r.principal(first(st, "Principal", "Principals")),
			NotPrincipals: r.principal(first(st, "NotPrincipal", "Not_principals")),
			Condition:     r.condition(st["Condition"]),
		})
	}
	if !r.ok() {
		return policyDocument{}, false
	}
	return policy, true
}

func first(m map[string]json.RawMessage, keys ...string) json.RawMessage {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// jsonReader reads the fields of a policy document and remembers whether any
// field that is present could not be read. An absent or null field is unset,
// not unreadable.
type jsonReader struct {
	failed bool
}

func (r *jsonReader) ok() bool { return !r.failed }

// str reads a string field. Like Sid and Effect, Id and Version are leaf
// text: a "${...}" placeholder passes through instead of failing the document.
func (r *jsonReader) str(raw json.RawMessage) string {
	if len(raw) == 0 || isJSONNull(raw) {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		r.failed = true
		return ""
	}
	return s
}

// strings reads a string or a list of them. Numbers and bools, as jsonencode
// writes condition values, read as their text like the provider does.
func (r *jsonReader) strings(raw json.RawMessage) []string {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		r.failed = true
		return nil
	}
	list, ok := v.([]interface{})
	if !ok {
		list = []interface{}{v}
	}
	out := make([]string, 0, len(list))
	for _, elem := range list {
		switch e := elem.(type) {
		case string:
			out = append(out, e)
		case json.Number:
			out = append(out, e.String())
		case bool:
			out = append(out, strconv.FormatBool(e))
		default:
			r.failed = true
			return nil
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// unresolvedTemplate reports whether s is a placeholder the partial renderer
// leaves when an expression does not resolve.
func unresolvedTemplate(s string) bool {
	return strings.Contains(s, "${")
}

func (r *jsonReader) principal(raw json.RawMessage) map[string][]string {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		switch s {
		case "":
			r.failed = true
			return nil
		case "*":
			// AWS accepts only "*" as a bare string principal; match the HCL
			// type = "*" shape rules already read.
			return map[string][]string{"*": {"*"}}
		default:
			// The principal type gates the statement, and guessing one from an
			// unresolved reference would not.
			if unresolvedTemplate(s) {
				r.failed = true
				return nil
			}
			return map[string][]string{"AWS": {s}}
		}
	}
	var byType map[string]json.RawMessage
	if json.Unmarshal(raw, &byType) != nil {
		r.failed = true
		return nil
	}
	out := make(map[string][]string, len(byType))
	for typ, ids := range byType {
		if typ == "" || unresolvedTemplate(typ) {
			r.failed = true
			return nil
		}
		if len(ids) == 0 || isJSONNull(ids) {
			r.failed = true
			return nil
		}
		list := r.strings(ids)
		if len(list) == 0 {
			r.failed = true
			return nil
		}
		out[typ] = list
	}
	return out
}

func (r *jsonReader) condition(raw json.RawMessage) map[string]map[string][]string {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil
	}
	var byTest map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &byTest) != nil {
		r.failed = true
		return nil
	}
	out := make(map[string]map[string][]string, len(byTest))
	for test, vars := range byTest {
		if test == "" || unresolvedTemplate(test) {
			r.failed = true
			return nil
		}
		out[test] = make(map[string][]string, len(vars))
		for variable, values := range vars {
			if variable == "" || unresolvedTemplate(variable) {
				r.failed = true
				return nil
			}
			if len(values) == 0 || isJSONNull(values) {
				r.failed = true
				return nil
			}
			ids := r.strings(values)
			if len(ids) == 0 {
				r.failed = true
				return nil
			}
			out[test][variable] = ids
		}
	}
	return out
}

// plannedDocument is a source or override document as the provider decodes
// it, with encoding/json into its own types: a key matches a field in any
// case, the last such key winning, and a key that matches no field, such as
// Actions, is dropped.
type plannedDocument struct {
	Version   string
	ID        string `json:"Id"`
	Statement []*plannedStatement
}

// plannedStatement is a statement of a plannedDocument. The provider reads
// each list and principal as any JSON value, and its condition as a map of
// maps.
type plannedStatement struct {
	Sid, Effect                                                                  string
	Action, NotAction, Resource, NotResource, Principal, NotPrincipal, Condition json.RawMessage
}

// parsePlannedJSON reads a policy document given as JSON as the provider
// does, for the decoder of Documents. ok is false where the provider refuses
// the document or crashes on it, and where it plans a value a policyDocument
// does not hold, such as a number for an Action or an empty list.
func parsePlannedJSON(raw string) (policyDocument, bool) {
	var doc plannedDocument
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return policyDocument{}, false
	}
	policy := policyDocument{ID: doc.ID, Version: doc.Version}
	r := &jsonReader{}
	for _, st := range doc.Statement {
		if st == nil {
			return policyDocument{}, false
		}
		policy.Statements = append(policy.Statements, policyStatement{
			Sid:           st.Sid,
			Effect:        st.Effect,
			Actions:       r.plannedStrings(st.Action),
			NotActions:    r.plannedStrings(st.NotAction),
			Resources:     r.plannedStrings(st.Resource),
			NotResources:  r.plannedStrings(st.NotResource),
			Principals:    r.plannedPrincipal(st.Principal),
			NotPrincipals: r.plannedPrincipal(st.NotPrincipal),
			Condition:     r.plannedCondition(st.Condition),
		})
	}
	if !r.ok() {
		return policyDocument{}, false
	}
	return policy, true
}

// plannedStrings reads a list of a plannedStatement: a string or a non-empty
// list of them.
func (r *jsonReader) plannedStrings(raw json.RawMessage) []string {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		r.failed = true
		return nil
	}
	return r.texts(v)
}

// texts is v, a JSON value, as a string or a non-empty list of them.
func (r *jsonReader) texts(v any) []string {
	if s, ok := v.(string); ok {
		return []string{s}
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		r.failed = true
		return nil
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			r.failed = true
			return nil
		}
		out = append(out, s)
	}
	return out
}

// plannedPrincipal reads a principal of a plannedStatement. The provider
// reads any string as every principal, and refuses a null.
func (r *jsonReader) plannedPrincipal(raw json.RawMessage) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		r.failed = true
		return nil
	}
	switch p := v.(type) {
	case string:
		return map[string][]string{"*": {"*"}}
	case map[string]any:
		if len(p) == 0 {
			return nil
		}
		out := make(map[string][]string, len(p))
		for typ, ids := range p {
			out[typ] = r.texts(ids)
		}
		return out
	}
	r.failed = true
	return nil
}

// plannedCondition reads the condition of a plannedStatement. The provider
// reads a value that is a string, a bool as its text, or a list of strings,
// and drops any other.
func (r *jsonReader) plannedCondition(raw json.RawMessage) map[string]map[string][]string {
	if len(raw) == 0 || isJSONNull(raw) {
		return nil
	}
	var byTest map[string]map[string]any
	if json.Unmarshal(raw, &byTest) != nil {
		r.failed = true
		return nil
	}
	out := make(map[string]map[string][]string, len(byTest))
	for test, vars := range byTest {
		out[test] = make(map[string][]string, len(vars))
		for variable, values := range vars {
			switch v := values.(type) {
			case bool:
				out[test][variable] = []string{strconv.FormatBool(v)}
			case string, []any:
				out[test][variable] = r.texts(v)
			}
		}
	}
	return out
}
