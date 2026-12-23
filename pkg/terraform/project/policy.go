/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"sigs.k8s.io/yaml"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// policyAttributes are the attributes whose value is a JSON policy document,
// which computed.<name>_doc holds parsed (policyDoc). The provider schemas
// have no flag for a JSON document, so the list is closed: these are the
// names the schemas give the IAM, resource and access policies of AWS, Google
// Cloud and Alibaba Cloud that the rules read. A string attribute of one of
// these names that does not hold a JSON object has no document.
var policyAttributes = []string{
	"access_policies", "access_policy", "assume_role_policy", "document", "inline_policy", "policy", "policy_data",
	"policy_document",
}

// jsonDocuments are the attributes of a type whose value is a JSON document
// that is not a policy, which computed.<name>_doc holds parsed as policyDocs
// parses a policy attribute, but not normalized: the container properties of
// a Batch job definition, and the content of an SSM document whose
// document_format is JSON, as the provider defaults it, or YAML, which is
// read as the JSON it converts to. The body of an azapi_resource, which its
// provider takes as an object, has no document.
var jsonDocuments = map[string][]string{
	"aws_batch_job_definition": {"container_properties"},
	ssmDocument:                {"content"},
}

const ssmDocument = "aws_ssm_document"

// documentFormats are the attributes that say which format the document
// attribute of jsonDocuments of a type is written in, and the formats that
// are JSON and YAML.
var documentFormats = map[string][3]string{ssmDocument: {"document_format", "JSON", "YAML"}}

// policyDocs sets computed.<name>_doc, and its mask, for each policy
// attribute of inst, a string of its schema b, and each attribute of
// jsonDocuments of its type (documentOf). A policy document is normalized
// (policyDoc).
func policyDocs(inst *unit.Instance, b *schema.Block, u *unitIndex, computed, unknowns map[string]any) {
	for _, name := range policyAttributes {
		if obj, mask, ok := documentOf(inst, b, u, name, false); ok {
			setDoc(name, obj, mask, policyDoc, computed, unknowns)
		}
	}
	typ := inst.Addr.TypeKey()
	for _, name := range jsonDocuments[typ] {
		yamlText := false
		if f, ok := documentFormats[typ]; ok {
			switch v := attr(inst.Value, f[0]); {
			case !v.IsKnown():
				// Either format may hold it, and JSON text is YAML text.
				if _, _, ok := documentOf(inst, b, u, name, true); ok {
					unknowns[name+"_doc"] = true
				}
				continue
			case v.IsNull():
			case v.Type() == cty.String && v.AsString() == f[2]:
				yamlText = true
			case v.Type() != cty.String || v.AsString() != f[1]:
				continue
			}
		}
		if obj, mask, ok := documentOf(inst, b, u, name, yamlText); ok {
			setDoc(name, obj, mask, func(doc map[string]any, mask any) (map[string]any, any) { return doc, mask }, computed, unknowns)
		}
	}
}

// setDoc sets computed.<name>_doc to obj, normalized by norm, and its mask,
// or the mask alone, true, when mask says the document is unknown.
func setDoc(name string, obj map[string]any, mask any, norm func(map[string]any, any) (map[string]any, any),
	computed, unknowns map[string]any) {
	if mask == true {
		unknowns[name+"_doc"] = true
		return
	}
	computed[name+"_doc"], mask = norm(obj, mask)
	if mask != nil {
		unknowns[name+"_doc"] = mask
	}
}

// documentOf returns the JSON object the string attribute name of inst, of
// its schema b, holds, and its mask, true when the document is unknown: the
// JSON of a known value, the value an unknown one is jsonencode of
// (unit.Instance.Encoded), or the document of the data source the attribute
// certainly reads, such as the json of an aws_iam_policy_document
// (renderedDocument). Any other unknown value is an unknown document. ok is
// false when the attribute is not a string of b, is null, or is known and
// holds no JSON object. With yamlText, a known value is YAML text, read as
// the JSON it converts to, and an unknown one an unknown document.
func documentOf(inst *unit.Instance, b *schema.Block, u *unitIndex, name string, yamlText bool) (obj map[string]any, mask any, ok bool) {
	a := b.Attributes[name]
	if a == nil || a.ImpliedType() != cty.String || !inst.Value.Type().IsObjectType() ||
		!inst.Value.Type().HasAttribute(name) {
		return nil, nil, false
	}
	var doc any
	v := inst.Value.GetAttr(name)
	switch enc, isEncoded := inst.Encoded[name]; {
	case v.IsKnown() && v.IsNull():
		return nil, nil, false
	case v.IsKnown():
		// The value of the JSON text, with exact numbers, or none when it
		// is not one JSON value.
		text := v.AsString()
		if yamlText {
			j, err := yaml.YAMLToJSON([]byte(text))
			if err != nil {
				return nil, nil, false
			}
			text = string(j)
		}
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if dec.Decode(&doc) != nil || dec.More() {
			doc = nil
		}
	case yamlText:
		return nil, true, true
	case isEncoded:
		doc, mask = convert(enc)
	default:
		doc, mask = u.renderedDocument(inst, name)
	}
	if mask == true {
		return nil, true, true
	}
	obj, ok = doc.(map[string]any)
	return obj, mask, ok
}

// policyDoc normalizes a policy document doc, with the mask of its unknown
// leaves, so that a rule reads one shape however the document is written:
// Statement, Action, NotAction, Resource, NotResource and each value of a
// Principal or NotPrincipal map are lists, a bare Principal "*" staying the
// string; the keys of each Condition operator are lower-case, as IAM
// compares them, and their values lists of strings, as IAM reads a number or
// a boolean; Google Cloud's bindings and their members are lists. A null is
// absent.
func policyDoc(doc map[string]any, mask any) (out map[string]any, outMask any) {
	out, masks := map[string]any{}, map[string]any{}
	doc = withoutNulls(doc)
	for _, k := range fieldNames(doc, mask) {
		v, m := doc[k], maskAt(mask, k)
		switch k {
		case "Statement":
			v, m = eachOf(v, m, func(st map[string]any, sm any) (map[string]any, any) {
				return fields(st, sm, map[string]func(any, any) (any, any){
					"Action": asList, "NotAction": asList, "Resource": asList, "NotResource": asList,
					"Principal": principal, "NotPrincipal": principal, "Condition": condition,
				})
			})
		case "bindings":
			v, m = eachOf(v, m, func(b map[string]any, bm any) (map[string]any, any) {
				return fields(b, bm, map[string]func(any, any) (any, any){"members": asList})
			})
		}
		set(out, masks, k, v, m)
	}
	return out, maskOf(masks)
}

// fields applies to each field of obj the function of its name in norm, with
// the field's mask, and keeps the other fields.
func fields(obj map[string]any, mask any, norm map[string]func(any, any) (any, any)) (out map[string]any, outMask any) {
	out, masks := map[string]any{}, map[string]any{}
	obj = withoutNulls(obj)
	for _, k := range fieldNames(obj, mask) {
		v, m := obj[k], maskAt(mask, k)
		if f := norm[k]; f != nil && m != true {
			v, m = f(v, m)
		}
		set(out, masks, k, v, m)
	}
	return out, maskOf(masks)
}

// principal normalizes a Principal: each value of a map is a list.
func principal(v, mask any) (out, outMask any) {
	obj, ok := v.(map[string]any)
	if !ok {
		return v, mask
	}
	return fields(obj, mask, eachKey(obj, asList))
}

// condition normalizes a Condition: the keys of each operator lower-case,
// their values lists of strings. Two keys that differ in case alone are one
// key, whose values are unknown unless both are known.
func condition(v, mask any) (out, outMask any) {
	ops, ok := v.(map[string]any)
	if !ok {
		return v, mask
	}
	return fields(ops, mask, eachKey(ops, func(keys, km any) (any, any) {
		obj, ok := keys.(map[string]any)
		if !ok {
			return keys, km
		}
		out, masks := map[string]any{}, map[string]any{}
		obj = withoutNulls(obj)
		// Sorted, so that the values of keys that differ in case join in
		// one order.
		for _, k := range fieldNames(obj, km) {
			vals, lk, m := obj[k], strings.ToLower(k), maskAt(km, k)
			if m != true {
				vals, m = asList(vals, m)
				vals = texts(vals)
			}
			if prev, dup := out[lk]; dup {
				if m != nil || masks[lk] != nil {
					delete(out, lk)
					masks[lk] = true
					continue
				}
				vals = append(slices.Clone(prev.([]any)), vals.([]any)...)
			}
			set(out, masks, lk, vals, m)
		}
		return out, maskOf(masks)
	}))
}

// eachKey maps every key of obj to f.
func eachKey(obj map[string]any, f func(any, any) (any, any)) map[string]func(any, any) (any, any) {
	norm := make(map[string]func(any, any) (any, any), len(obj))
	for k := range obj {
		norm[k] = f
	}
	return norm
}

// eachOf makes v a list, as asList, and applies f to each of its objects.
func eachOf(v, mask any, f func(map[string]any, any) (map[string]any, any)) (out, outMask any) {
	if mask == true {
		return nil, true
	}
	v, mask = asList(v, mask)
	elems := slices.Clone(v.([]any))
	var masks []any
	for i, e := range elems {
		m := maskAt(mask, i)
		if obj, ok := e.(map[string]any); ok && m != true {
			elems[i], m = f(obj, m)
		}
		masks = append(masks, m)
	}
	return elems, wrapList(masks, any(false), anyList)
}

// asList is v when it is a list, and otherwise a list of v alone.
func asList(v, mask any) (out, outMask any) {
	if l, ok := v.([]any); ok {
		return l, mask
	}
	return []any{v}, wrap(mask)
}

// texts gives the elements of l, a list, that are numbers or booleans as
// their text. A number is written as encoding/json writes its float64, as the
// AWS provider writes the policy of its plan, whatever its source text.
func texts(l any) any {
	out := slices.Clone(l.([]any))
	for i, e := range out {
		switch e := e.(type) {
		case json.Number:
			out[i] = e.String()
			if f, err := e.Float64(); err == nil {
				b, _ := json.Marshal(f)
				out[i] = string(b)
			}
		case bool:
			out[i] = map[bool]string{true: "true", false: "false"}[e]
		}
	}
	return out
}

// fieldNames are the names of the fields of obj and of its mask, sorted: an
// unknown field is in the mask alone.
func fieldNames(obj map[string]any, mask any) []string {
	names := maps.Clone(obj)
	if m, ok := mask.(map[string]any); ok {
		maps.Copy(names, m)
	}
	return slices.Sorted(maps.Keys(names))
}

// withoutNulls is obj without its null fields, which the payload has absent.
func withoutNulls(obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if v != nil {
			out[k] = v
		}
	}
	return out
}

// set sets out[k] to v and masks[k] to m: v is left out where it is unknown,
// and m where nothing in it is.
func set(out, masks map[string]any, k string, v, m any) {
	if m != true {
		out[k] = v
	}
	if m != nil {
		masks[k] = m
	}
}

// maskAt is the mask of the element or field at key of a value whose mask is
// mask.
func maskAt(mask, key any) any {
	switch m := mask.(type) {
	case bool:
		if m {
			return true
		}
	case map[string]any:
		if k, ok := key.(string); ok {
			return m[k]
		}
	case []any:
		if i, ok := key.(int); ok && i < len(m) && m[i] != false {
			return m[i]
		}
	}
	return nil
}

// maskOf is the mask of an object whose fields have masks, masks, which holds
// none that is nil, or nil when none has: a field in the mask alone is
// unknown.
func maskOf(masks map[string]any) any {
	if len(masks) == 0 {
		return nil
	}
	return masks
}

// renderedDocument returns the policy document the attribute name of inst
// holds when it certainly reads an attribute of a data source that exists and
// whose document the unit has (unit.Instance.Encoded), such as the json of an
// aws_iam_policy_document, which the provider renders from the blocks of the
// data source at plan time. The document is unknown when the attribute reads
// anything else, and when the data source may not be complete: its type is a
// gap, a dynamic block of it has an unknown for_each, or it is not settled.
func (u *unitIndex) renderedDocument(inst *unit.Instance, name string) (doc, mask any) {
	for i := range inst.Edges {
		e := &inst.Edges[i]
		if !e.Certain || e.To.Mode != unit.Data || e.To.Maybe() || !slices.Equal(e.Path, []string{name}) {
			continue
		}
		data := u.byAddr[e.To.String()]
		if data == nil || u.gaps.Types[e.To.TypeKey()] || u.gaps.Types["*"] || len(data.Origin.Representatives) > 0 ||
			!u.settled(data, map[string]bool{}) {
			return nil, true
		}
		enc, ok := data.Encoded[e.ToAttr]
		if !ok {
			return nil, true
		}
		doc, mask = convert(enc)
		return doc, mask
	}
	return nil, true
}

// settled reports whether the document of data reads no value of another data
// source that the unit has unknown but for its document, wholly known and
// settled too. The document of data renders that value as localdata
// renders it, which is the provider's only where the unit knows the document.
func (u *unitIndex) settled(data *unit.Instance, seen map[string]bool) bool {
	addr := data.Addr.String()
	if seen[addr] {
		return false
	}
	seen[addr] = true
	for i := range data.Edges {
		e := &data.Edges[i]
		to := u.byAddr[e.To.String()]
		if e.To.Mode != unit.Data || to == nil {
			continue
		}
		if e.ToAttr != "" && to.Value.Type().IsObjectType() && to.Value.Type().HasAttribute(e.ToAttr) &&
			to.Value.GetAttr(e.ToAttr).IsWhollyKnown() {
			continue
		}
		if enc, ok := to.Encoded[e.ToAttr]; !ok || !enc.IsWhollyKnown() || !u.settled(to, seen) {
			return false
		}
	}
	return true
}
