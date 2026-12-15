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

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
)

// googleIAMPolicyType is the Google data source that renders an IAM policy.
const googleIAMPolicyType = "google_iam_policy"

var googlePolicySchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{{Type: "binding"}, {Type: "audit_config"}, dynamicHeader},
}

var googleBindingSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "role"}, {Name: "members"}},
	Blocks:     []hcl.BlockHeaderSchema{{Type: "condition"}, dynamicHeader},
}

var googleConditionSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "expression"}, {Name: "title"}, {Name: "description"}},
}

var googleAuditConfigSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "service"}},
	Blocks:     []hcl.BlockHeaderSchema{{Type: "audit_log_configs"}, dynamicHeader},
}

var googleAuditLogConfigSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "log_type"}, {Name: "exempted_members"}},
}

type googlePolicy struct {
	AuditConfigs []googleAuditConfig `json:"auditConfigs,omitempty"`
	Bindings     []googleBinding     `json:"bindings,omitempty"`
}

type googleBinding struct {
	Condition *googleCondition `json:"condition,omitempty"`
	Members   []string         `json:"members,omitempty"`
	Role      string           `json:"role,omitempty"`
}

type googleCondition struct {
	Description string `json:"description,omitempty"`
	Expression  string `json:"expression,omitempty"`
	Title       string `json:"title,omitempty"`
}

type googleAuditConfig struct {
	AuditLogConfigs []googleAuditLogConfig `json:"auditLogConfigs,omitempty"`
	Service         string                 `json:"service,omitempty"`
}

type googleAuditLogConfig struct {
	ExemptedMembers []string `json:"exemptedMembers,omitempty"`
	LogType         string   `json:"logType,omitempty"`
}

// googleIAMPolicyAttributes renders policy_data in the JSON shape of a GCP IAM
// policy, as Terraform does.
func googleIAMPolicyAttributes(ctx context.Context, body hcl.Body, eval EvalFunc) map[string]string {
	content, _, _ := body.PartialContent(googlePolicySchema)
	if content == nil {
		return nil
	}
	d := newDecoder(ctx, eval)
	policy := d.googlePolicy(content)
	if *d.skipped || ctx.Err() != nil {
		return nil
	}
	buf := &bytes.Buffer{}
	encoder := json.NewEncoder(buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(policy); err != nil {
		return nil
	}
	return map[string]string{"policy_data": string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))}
}

// googlePolicyValue is the policy of a google_iam_policy body as the provider
// renders its policy_data, for Documents: cty.NilVal when it is not rendered
// or a value it reads is not wholly known. The provider sorts the bindings by
// role and condition, and the members of each, without duplicates; the
// bindings are unknown when two share a role and a condition, whose order is
// that of their set. It writes the audit configs, the log configs of each and
// their exempted members in the order of their sets, so each is unknown when
// there are two.
func googlePolicyValue(ctx context.Context, body hcl.Body, eval EvalFunc) cty.Value {
	content, _, _ := body.PartialContent(googlePolicySchema)
	if content == nil {
		return cty.NilVal
	}
	d := newPlanDecoder(ctx, eval)
	policy := d.googlePolicy(content)
	if *d.missed || *d.skipped || ctx.Err() != nil {
		return cty.NilVal
	}
	tied := sortBindings(policy.Bindings)
	v := jsonValue(policy)
	if v == cty.NilVal {
		return cty.NilVal
	}
	doc := v.AsValueMap()
	if tied {
		doc["bindings"] = cty.DynamicVal
	}
	if configs, ok := doc["auditConfigs"]; ok {
		doc["auditConfigs"] = unorderedSets(configs, "auditLogConfigs", "exemptedMembers")
	}
	return cty.ObjectVal(doc)
}

// googlePolicy reads the policy of the content of a google_iam_policy body.
func (d decoder) googlePolicy(content *hcl.BodyContent) googlePolicy {
	var policy googlePolicy
	for _, block := range d.blocks(content, "binding") {
		policy.Bindings = append(policy.Bindings, block.d.googleBinding(block.body))
	}
	for _, block := range d.blocks(content, "audit_config") {
		policy.AuditConfigs = append(policy.AuditConfigs, block.d.googleAuditConfig(block.body))
	}
	return policy
}

// sortBindings sorts bindings, and the members of each, as the provider does,
// and reports whether two share a role and a condition.
func sortBindings(bindings []googleBinding) (tied bool) {
	key := func(b *googleBinding) []string {
		if b.Condition == nil {
			return []string{b.Role, "", ""}
		}
		return []string{b.Role, b.Condition.Expression, b.Condition.Title}
	}
	for i := range bindings {
		bindings[i].Members = slices.Compact(slices.Sorted(slices.Values(bindings[i].Members)))
	}
	slices.SortStableFunc(bindings, func(a, b googleBinding) int {
		return slices.Compare(key(&a), key(&b))
	})
	for i := 1; i < len(bindings); i++ {
		tied = tied || slices.Equal(key(&bindings[i-1]), key(&bindings[i]))
	}
	return tied
}

// unorderedSets is l, a list the provider writes in the order of a set,
// unknown when it has two elements, and otherwise with the field names[0] of
// its element, a list too, unorderedSets of names[1:].
func unorderedSets(l cty.Value, names ...string) cty.Value {
	if l.LengthInt() > 1 {
		return cty.DynamicVal
	}
	if l.LengthInt() == 0 || len(names) == 0 {
		return l
	}
	name, rest := names[0], names[1:]
	e := l.Index(cty.NumberIntVal(0))
	if !e.Type().IsObjectType() || !e.Type().HasAttribute(name) {
		return l
	}
	fields := e.AsValueMap()
	fields[name] = unorderedSets(fields[name], rest...)
	return cty.TupleVal([]cty.Value{cty.ObjectVal(fields)})
}

func (d decoder) googleBinding(body hcl.Body) googleBinding {
	content, _, _ := body.PartialContent(googleBindingSchema)
	if content == nil {
		return googleBinding{}
	}
	binding := googleBinding{
		Role:    d.str(content.Attributes["role"]),
		Members: d.list(content.Attributes["members"]),
	}
	for _, block := range d.blocks(content, "condition") {
		// The provider schema allows at most one condition per binding.
		attrs, _, _ := block.body.PartialContent(googleConditionSchema)
		if attrs == nil {
			continue
		}
		binding.Condition = &googleCondition{
			Description: block.d.str(attrs.Attributes["description"]),
			Expression:  block.d.str(attrs.Attributes["expression"]),
			Title:       block.d.str(attrs.Attributes["title"]),
		}
		break
	}
	return binding
}

func (d decoder) googleAuditConfig(body hcl.Body) googleAuditConfig {
	content, _, _ := body.PartialContent(googleAuditConfigSchema)
	if content == nil {
		return googleAuditConfig{}
	}
	config := googleAuditConfig{Service: d.str(content.Attributes["service"])}
	for _, block := range d.blocks(content, "audit_log_configs") {
		attrs, _, _ := block.body.PartialContent(googleAuditLogConfigSchema)
		if attrs == nil {
			continue
		}
		config.AuditLogConfigs = append(config.AuditLogConfigs, googleAuditLogConfig{
			ExemptedMembers: block.d.list(attrs.Attributes["exempted_members"]),
			LogType:         block.d.str(attrs.Attributes["log_type"]),
		})
	}
	return config
}
