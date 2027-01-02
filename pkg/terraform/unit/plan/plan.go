/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package plan decodes the JSON of terraform show -json into a unit. Values
// come from the plan's own after, after_unknown and after_sensitive, which
// Terraform has already evaluated; the configuration is read for its
// references only.
//
// A plan that errored, is incomplete, has deferred changes or has no
// configuration makes every type of the unit a gap: the plan lists only some of
// its resources then. An unknown count or for_each errors the plan too, so it is
// a whole-unit gap here. The representatives of such an address are not decoded
// by this package; they come with the instance decoding that builds on it.
//
// A type with no schema is a gap. A value the schema disagrees with is drift: it
// is decoded with the plan's own types, and its type is not a gap.
//
// The edges of an instance come from the references of its configuration and
// from its known strings, narrowed by the values the plan knows (addEdges).
package plan

import (
	"bytes"
	"cmp"
	"crypto/sha1" //nolint:gosec // the digest a provider stores, not a security use
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/facts"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// rawPlan holds what terraform-json does not give, errored and whether an
// output has a value at all (an unknown output has none, a null one has null),
// and the values of the variables and the configuration as the plan writes
// them: raw JSON, which keeps every digit, and a null entry as an empty one.
type rawPlan struct {
	Errored   bool `json:"errored"`
	Variables map[string]struct {
		Value json.RawMessage `json:"value"`
	} `json:"variables"`
	PlannedValues struct {
		Outputs map[string]plannedOutput `json:"outputs"`
	} `json:"planned_values"`
	Configuration struct {
		RootModule declaredModule `json:"root_module"`
	} `json:"configuration"`
}

// declaredModule is a module of the configuration of a plan, with what it
// declares. Terraform writes no type and no nullable of a variable, and the
// count and for_each of a module call as expressions, never their values.
// The expressions of a resource are raw: terraform-json decodes a null
// constant as it decodes an expression with no constant and no reference,
// such as a call of a function of constants.
type declaredModule struct {
	Resources []struct {
		Address     string                     `json:"address"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"resources"`
	Variables map[string]struct {
		Default     json.RawMessage `json:"default"`
		Description string          `json:"description"`
		Sensitive   bool            `json:"sensitive"`
	} `json:"variables"`
	Outputs map[string]struct {
		Description string `json:"description"`
		Sensitive   bool   `json:"sensitive"`
	} `json:"outputs"`
	ModuleCalls map[string]struct {
		Source            string          `json:"source"`
		VersionConstraint string          `json:"version_constraint"`
		Count             json.RawMessage `json:"count_expression"`
		ForEach           json.RawMessage `json:"for_each_expression"`
		Module            declaredModule  `json:"module"`
	} `json:"module_calls"`
}

type plannedOutput struct {
	Sensitive bool            `json:"sensitive"`
	Value     json.RawMessage `json:"value"`
}

// DecodeRoot reads the JSON of one plan, and the root module the plan was
// made from, nil when the plan has no configuration or a value of a variable
// it cannot read. It fails when the format is not 1.x.
func DecodeRoot(data []byte) (*unit.Unit, *Root, error) {
	var p tfjson.Plan
	p.UseJSONNumber(true)
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, nil, fmt.Errorf("plan: %w", err)
	}
	if err := nullEntries(&p); err != nil {
		return nil, nil, fmt.Errorf("plan: %w", err)
	}
	var raw rawPlan
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("plan: %w", err)
	}
	if !strings.HasPrefix(p.FormatVersion, "1.") {
		return nil, nil, fmt.Errorf("plan: format_version %q is not supported, only 1.x", p.FormatVersion)
	}

	u := &unit.Unit{Gaps: unit.Gaps{Types: map[string]bool{}}}
	// A plan that errored or is incomplete lists some of its resources only, and
	// a plan without configuration cannot be checked against its source.
	if raw.Errored || p.Complete != nil && !*p.Complete || len(p.DeferredChanges) > 0 || p.Config == nil {
		u.Gaps.Types["*"] = true
	}

	// A source that gives no instance is skipped.
	srcs := sources(&p)
	majors := planMajors(&p, srcs)
	prior, err := decodeInstances(srcs, u, p.Config, majors)
	if err != nil {
		return nil, nil, err
	}
	if err := declarations(&raw, u); err != nil {
		return nil, nil, fmt.Errorf("plan: %w", err)
	}
	addEdges(&p, u)
	addProvisioners(&p, u)
	r := rootOf(&p, &raw)
	if r != nil {
		r.prior, r.alone = prior, aloneInstances(&p, &raw, u)
	}
	return u, r, nil
}

// aloneInstances returns, of each managed and data instance of u, the unit of
// the plan p, whose provider's version constraints in the configuration
// admit one major, an embedded one, that major and the top-level attributes
// its block in the configuration writes (Root.alone): an attribute written
// null, which Terraform reads as omitted, is not written. raw is p as
// rawPlan reads it.
func aloneInstances(p *tfjson.Plan, raw *rawPlan, u *unit.Unit) map[*unit.Instance]aloneOf {
	if p.Config == nil || p.Config.RootModule == nil {
		return nil
	}
	constraints := planConstraints(p)
	out := map[*unit.Instance]aloneOf{}
	for _, inst := range u.Instances {
		if inst.Addr.Mode != unit.Managed && inst.Addr.Mode != unit.Data {
			continue
		}
		// The plan has no lock file: only constraints that admit one major,
		// an embedded one, tell the major the plan was made with.
		address := schema.ProviderAddress(inst.Addr.TypeKey())
		cs := constraints[address]
		if len(cs) == 0 {
			continue
		}
		majors := facts.Admitted(address, cs)
		if len(majors) != 1 || !slices.Contains(schema.Majors(strings.TrimPrefix(address, "registry.terraform.io/")), majors[0]) {
			continue
		}
		_, res := scopeOf(p.Config.RootModule, &inst.Addr)
		if res == nil {
			continue
		}
		nulls := nullConstants(&raw.Configuration.RootModule, &inst.Addr)
		written := make(map[string]bool, len(res.Expressions))
		for name := range res.Expressions {
			written[name] = !nulls[name]
		}
		out[inst] = aloneOf{major: majors[0], written: written, exprs: res.Expressions}
	}
	return out
}

// jsonNull is the JSON of null.
const jsonNull = "null"

// nullConstants returns the attributes the block of addr in m, the root
// module of a plan's configuration, writes as the constant null.
func nullConstants(m *declaredModule, addr *unit.Addr) map[string]bool {
	for _, step := range addr.Module {
		call, ok := m.ModuleCalls[step.Name]
		if !ok {
			return nil
		}
		m = &call.Module
	}
	local := (&unit.Addr{Mode: addr.Mode, Type: addr.Type, Name: addr.Name}).String()
	out := map[string]bool{}
	for _, res := range m.Resources {
		if res.Address != local {
			continue
		}
		for name, e := range res.Expressions {
			var fields map[string]json.RawMessage
			if json.Unmarshal(e, &fields) == nil && len(fields) == 1 && string(fields["constant_value"]) == jsonNull {
				out[name] = true
			}
		}
	}
	return out
}

// rootOf is the root module the plan p was made from, raw what terraform-json
// does not give of it, nil when the plan has no configuration or a value of a
// variable it cannot read.
func rootOf(p *tfjson.Plan, raw *rawPlan) *Root {
	if p.Config == nil {
		return nil
	}
	m := &raw.Configuration.RootModule
	r := &Root{Declares: map[string]bool{}, Variables: map[string]cty.Value{}}
	for _, res := range m.Resources {
		r.Declares[res.Address] = true
	}
	for name := range m.ModuleCalls {
		r.Declares["module."+name] = true
	}
	for name := range m.Variables {
		r.Declares["var."+name] = true
	}
	for name := range m.Outputs {
		r.Declares["output."+name] = true
	}
	for name, v := range raw.Variables {
		val, err := jsonValue(v.Value)
		if err != nil {
			return nil
		}
		r.Variables[name] = val
	}
	return r
}

// errNull is the error of a list of the plan that holds null where Terraform
// writes an object.
var errNull = errors.New("null entry in a list of the plan")

// nullEntries reports a null resource, resource change or child module. The
// lists of tfjson hold pointers, so a null there is a nil the walk would
// dereference.
func nullEntries(p *tfjson.Plan) error {
	for _, rc := range p.ResourceChanges {
		if rc == nil {
			return errNull
		}
	}
	if p.PlannedValues != nil {
		if err := nullModule(p.PlannedValues.RootModule); err != nil {
			return err
		}
	}
	if p.PriorState != nil && p.PriorState.Values != nil {
		return nullModule(p.PriorState.Values.RootModule)
	}
	return nil
}

func nullModule(m *tfjson.StateModule) error {
	if m == nil {
		return nil
	}
	for _, r := range m.Resources {
		if r == nil {
			return errNull
		}
	}
	for _, c := range m.ChildModules {
		if c == nil {
			return errNull
		}
		if err := nullModule(c); err != nil {
			return err
		}
	}
	return nil
}

// source is one instance the plan declares. change is nil when the plan has no
// change for it, and values then holds its planned or prior-state values, which
// have no unknowns.
type source struct {
	address  string
	provider string
	// pointer is the JSON pointer of the value in the plan.
	pointer string
	change  *tfjson.Change
	values  any
	// sensitive is the resource's sensitive_values, read when there is no change.
	sensitive json.RawMessage
}

// decodeInstances adds to u the instances of srcs (decodeInstance), and
// returns the state's value of those the plan updates or leaves (Root.prior):
// the managed resources whose change neither creates nor replaces them.
func decodeInstances(srcs []source, u *unit.Unit, cfg *tfjson.Config, majors map[string]int) (map[*unit.Instance]any, error) {
	prior := map[*unit.Instance]any{}
	for _, s := range srcs {
		inst, err := decodeInstance(&s, u, cfg, majors)
		if err != nil {
			return nil, fmt.Errorf("plan: %s: %w", s.address, err)
		}
		if inst == nil {
			continue
		}
		u.Instances = append(u.Instances, inst)
		switch {
		case inst.Addr.Mode != unit.Managed:
		case s.change == nil:
			prior[inst] = s.values
		case !s.change.Actions.Create() && !s.change.Actions.Replace():
			prior[inst] = s.change.Before
		}
	}
	return prior, nil
}

// sources lists the instances of the plan once each: planned values first, then
// the resource changes and prior-state data sources the planned values lack. A
// change that only deletes is not an instance; Terraform leaves its resource out
// of the planned values.
func sources(p *tfjson.Plan) []source {
	changes := map[string]*tfjson.ResourceChange{}
	for _, rc := range p.ResourceChanges {
		changes[rc.Address] = rc
	}
	seen := map[string]bool{}
	var out []source
	add := func(s source) {
		if seen[s.address] {
			return
		}
		seen[s.address] = true
		out = append(out, s)
	}
	if p.PlannedValues != nil {
		walkResources(p.PlannedValues.RootModule, "/planned_values/root_module", func(r *tfjson.StateResource, ptr string) {
			s := source{
				address: r.Address, provider: r.ProviderName, pointer: ptr + "/values",
				values: r.AttributeValues, sensitive: r.SensitiveValues,
			}
			if rc := changes[r.Address]; rc != nil && rc.Change != nil {
				s.change, s.provider = rc.Change, cmp.Or(rc.ProviderName, s.provider)
			}
			add(s)
		})
	}
	for i, rc := range p.ResourceChanges {
		// A delete, or a forget from a removed block with destroy = false,
		// leaves the instance out of planned_values.
		if rc.Change == nil || len(rc.Change.Actions) == 1 && (rc.Change.Actions.Delete() || rc.Change.Actions.Forget()) {
			continue
		}
		add(source{
			address: rc.Address, provider: rc.ProviderName, change: rc.Change,
			pointer: fmt.Sprintf("/resource_changes/%d/change/after", i),
		})
	}
	if p.PriorState != nil && p.PriorState.Values != nil {
		walkResources(p.PriorState.Values.RootModule, "/prior_state/values/root_module", func(r *tfjson.StateResource, ptr string) {
			if r.Mode == tfjson.DataResourceMode {
				add(source{
					address: r.Address, provider: r.ProviderName, pointer: ptr + "/values",
					values: r.AttributeValues, sensitive: r.SensitiveValues,
				})
			}
		})
	}
	return out
}

// walkResources visits the resources of m and of its child modules, with the
// JSON pointer of each in the plan; ptr is the pointer of m.
func walkResources(m *tfjson.StateModule, ptr string, visit func(r *tfjson.StateResource, ptr string)) {
	if m == nil {
		return
	}
	for i, r := range m.Resources {
		visit(r, fmt.Sprintf("%s/resources/%d", ptr, i))
	}
	for i, c := range m.ChildModules {
		walkResources(c, fmt.Sprintf("%s/child_modules/%d", ptr, i), visit)
	}
}

// decodeInstance builds a managed or data instance. A type the schema lacks is
// a gap of the unit. A value the schema disagrees with is decoded with the
// plan's types, which is not a gap. An instance whose value is null or unknown
// as a whole gives no instance: the scanner cannot see its values, so its type
// is a gap. The constants of its block in cfg, the plan's configuration, give
// the values the plan does not (withConstants). It decodes with the major of
// its provider in majors (planMajors), and the pinned one for a provider not
// there.
func decodeInstance(s *source, u *unit.Unit, cfg *tfjson.Config, majors map[string]int) (*unit.Instance, error) {
	addr, err := parseAddress(s.address)
	if err != nil {
		return nil, err
	}
	lookup := addr.TypeKey()
	after, afterUnknown, afterSensitive, err := planOf(s)
	if err != nil {
		return nil, err
	}
	// A plan does not record the versions of its providers: it is decoded
	// with the major the plan tells (planMajors), and again with that of the
	// root module it merges with (withMajors). A key the schema lacks keeps
	// the plan's own type (objectValue).
	major := majors[schema.ProviderAddress(lookup)]
	after, afterUnknown = withConstants(cfg, &addr, after, afterUnknown)
	v, typed, err := decodeAs(lookup, major, after, afterUnknown)
	if err != nil {
		return nil, err
	}
	if !typed {
		u.Gaps.Types[lookup] = true
	}
	if !v.IsKnown() || v.IsNull() {
		u.Gaps.Types[lookup] = true
		return nil, nil
	}

	return &unit.Instance{
		Addr:      addr,
		Provider:  cmp.Or(s.provider, schema.ProviderAddress(lookup)),
		Major:     major,
		Value:     v,
		Sensitive: sensitivePaths(afterSensitive, v.Type(), nil),
		Origin:    unit.Origin{Pointer: s.pointer},
	}, nil
}

// withConstants returns after, the plan's value of the instance at addr, and
// after_unknown, its mask, with the constant of each attribute the block of
// the instance writes in cfg, the plan's configuration, where the plan has no
// value of it: one after_unknown marks unknown, one after leaves out, and a
// string the plan holds as the SHA-1 digest of the constant, which a provider
// that stores the digest of what it applies plans (the user_data of an
// aws_instance). Every instance of a block, whatever its key, has the
// constants of the block in its module (scopeOf). An expression that
// references anything, a nested block, a write-only attribute (decodeAs) and a
// block the configuration does not declare keep the plan's value.
func withConstants(cfg *tfjson.Config, addr *unit.Addr, after, mask any) (withAfter, withMask any) {
	values, ok := after.(map[string]any)
	if cfg == nil || cfg.RootModule == nil || !ok {
		return after, mask
	}
	_, res := scopeOf(cfg.RootModule, addr)
	if res == nil {
		return after, mask
	}
	unknown, _ := mask.(map[string]any)
	var outValues, outMask map[string]any
	for name, e := range res.Expressions {
		c, ok := constantOf(e)
		if !ok {
			continue
		}
		if v, has := values[name]; has && unknown[name] != true && !isDigest(v, c) {
			continue
		}
		if outValues == nil {
			outValues, outMask = maps.Clone(values), maps.Clone(unknown)
		}
		outValues[name] = c
		delete(outMask, name)
	}
	if outValues == nil {
		return after, mask
	}
	if unknown == nil {
		return outValues, mask
	}
	return outValues, outMask
}

// constantOf is the constant_value of e, an expression of an attribute, as
// the plan's values are decoded, and false for an expression that references
// anything, a nested block or a null.
func constantOf(e *tfjson.Expression) (any, bool) {
	if e == nil || e.ExpressionData == nil || e.NestedBlocks != nil || e.ConstantValue == nil ||
		e.ConstantValue == tfjson.UnknownConstantValue {
		return nil, false
	}
	return planJSON(e.ConstantValue)
}

// planJSON is v, a value terraform-json decoded, as the plan's values are
// decoded, with numbers as json.Number.
func planJSON(v any) (any, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	return out, d.Decode(&out) == nil
}

// isDigest reports whether v is the hexadecimal SHA-1 digest of c, a string.
func isDigest(v, c any) bool {
	vs, ok := v.(string)
	cs, ok2 := c.(string)
	if !ok || !ok2 {
		return false
	}
	sum := sha1.Sum([]byte(cs)) //nolint:gosec // the digest a provider stores, not a security use
	return vs == hex.EncodeToString(sum[:])
}

// decodeAs decodes after, a value of the plan with its after_unknown mask, as
// a value of lookup by the schema of major (schema.LookupType), and reports
// whether the schema has the type: a write-only attribute is unknown, and a
// type with no schema has the plan's own types.
func decodeAs(lookup string, major int, after, afterUnknown any) (v cty.Value, typed bool, err error) {
	res, _ := schema.LookupType(lookup, major)
	mask := afterUnknown
	t := cty.DynamicPseudoType
	if res != nil {
		mask = merge(mask, writeOnly(res.Block, after))
		t = res.Block.ImpliedType()
	}
	v, err = decodeValue(after, t, mask)
	return v, res != nil, err
}

// planOf returns the values of a source as the plan has them: after,
// after_unknown and after_sensitive of its change, or the planned values and
// sensitive_values of a resource that has no change.
func planOf(s *source) (after, unknown, sensitive any, err error) {
	if s.change != nil {
		return s.change.After, s.change.AfterUnknown, s.change.AfterSensitive, nil
	}
	if len(s.sensitive) > 0 {
		if err := json.Unmarshal(s.sensitive, &sensitive); err != nil {
			return nil, nil, nil, err
		}
	}
	return s.values, nil, sensitive, nil
}

// decodeOutput builds the instance of the root output name, planned as o and
// declared in root.
func decodeOutput(name string, o plannedOutput, root *declaredModule) (*unit.Instance, error) {
	value := cty.DynamicVal
	if len(o.Value) > 0 {
		var err error
		if value, err = jsonValue(o.Value); err != nil {
			return nil, err
		}
	}
	return at(unit.NewOutput(nil, name, value, root.Outputs[name].Description, o.Sensitive),
		"/planned_values/outputs/"+pointerStep(name)), nil
}

// declarations adds to u the root outputs raw plans and the declarations of
// its configuration.
func declarations(raw *rawPlan, u *unit.Unit) error {
	root := &raw.Configuration.RootModule
	for _, name := range slices.Sorted(maps.Keys(raw.PlannedValues.Outputs)) {
		inst, err := decodeOutput(name, raw.PlannedValues.Outputs[name], root)
		if err != nil {
			return fmt.Errorf("output %s: %w", name, err)
		}
		u.Instances = append(u.Instances, inst)
	}
	return declared(root, nil, "/configuration/root_module", u)
}

// at is inst with the JSON pointer of its value.
func at(inst *unit.Instance, pointer string) *unit.Instance {
	inst.Origin.Pointer = pointer
	return inst
}

// declared adds to u the variables, the outputs of a module call and the
// module calls m declares, a module declared through the module calls calls,
// whose JSON pointer is pointer, and those of the modules it calls. The
// outputs of the root are its planned outputs (decodeOutput); a plan has no
// value of the output of a module call.
func declared(m *declaredModule, calls []unit.Step, pointer string, u *unit.Unit) error {
	for _, name := range slices.Sorted(maps.Keys(m.Variables)) {
		v := m.Variables[name]
		def := cty.NullVal(cty.DynamicPseudoType)
		if len(v.Default) > 0 && string(v.Default) != jsonNull {
			var err error
			if def, err = jsonValue(v.Default); err != nil {
				return fmt.Errorf("variable %s: %w", name, err)
			}
		}
		u.Instances = append(u.Instances, at(unit.NewVariable(calls, name, def, v.Description, cty.DynamicVal, v.Sensitive),
			pointer+"/variables/"+pointerStep(name)))
	}
	if len(calls) > 0 {
		for _, name := range slices.Sorted(maps.Keys(m.Outputs)) {
			o := m.Outputs[name]
			u.Instances = append(u.Instances, at(unit.NewOutput(calls, name, cty.DynamicVal, o.Description, o.Sensitive),
				pointer+"/outputs/"+pointerStep(name)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.ModuleCalls)) {
		c := m.ModuleCalls[name]
		call := pointer + "/module_calls/" + pointerStep(name)
		u.Instances = append(u.Instances, at(unit.NewCall(calls, name, c.Source, c.VersionConstraint,
			len(c.Count) > 0, len(c.ForEach) > 0), call))
		inner := append(slices.Clip(calls), unit.Step{Name: name})
		if err := declared(&c.Module, inner, call+"/module", u); err != nil {
			return err
		}
	}
	return nil
}
