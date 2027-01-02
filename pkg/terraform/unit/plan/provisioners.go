/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package plan

import (
	"encoding/json"
	"strconv"

	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
)

// addProvisioners gives each managed instance of u the provisioners of its
// block in the configuration of p (unit.Instance.Provisioners): an argument
// is its constant value, and unknown when it reads a reference, which the
// plan shows the text of only.
func addProvisioners(p *tfjson.Plan, u *unit.Unit) {
	if p.Config == nil || p.Config.RootModule == nil {
		return
	}
	for _, inst := range u.Instances {
		if inst.Addr.Mode != unit.Managed {
			continue
		}
		cfg, pointer := configBlock(p.Config.RootModule, &inst.Addr)
		if cfg == nil {
			continue
		}
		inst.Origin.Block = pointer
		inst.PlanProvider, inst.PlanRegion = providerRegion(p.Config, cfg.ProviderConfigKey)
		for _, pr := range cfg.Provisioners {
			args := map[string]cty.Value{}
			for name, e := range pr.Expressions {
				if e != nil && len(e.NestedBlocks) == 0 {
					args[name] = constant(e)
				}
			}
			inst.Provisioners = append(inst.Provisioners, unit.Provisioner{Type: pr.Type, Value: cty.ObjectVal(args)})
		}
	}
}

// configBlock returns the block of the configuration root that declares the
// instance at addr, and its JSON pointer in the plan, or nil.
func configBlock(root *tfjson.ConfigModule, addr *unit.Addr) (res *tfjson.ConfigResource, pointer string) {
	m := root
	pointer = "/configuration/root_module"
	for _, step := range addr.Module {
		call := m.ModuleCalls[step.Name]
		if call == nil || call.Module == nil {
			return nil, ""
		}
		m, pointer = call.Module, pointer+"/module_calls/"+pointerStep(step.Name)+"/module"
	}
	local := unit.Addr{Mode: addr.Mode, Type: addr.Type, Name: addr.Name}
	for i, r := range m.Resources {
		if r.Address == local.String() {
			return r, pointer + "/resources/" + strconv.Itoa(i)
		}
	}
	return nil, ""
}

// providerRegion returns key, the key of a provider configuration of cfg, and
// the region it sets: its constant, null when it sets none, unknown when it
// is no constant or cfg has no configuration of key.
func providerRegion(cfg *tfjson.Config, key string) (string, cty.Value) {
	pc := cfg.ProviderConfigs[key]
	if key == "" || pc == nil {
		return "", cty.DynamicVal
	}
	e := pc.Expressions["region"]
	if e == nil {
		return key, cty.NullVal(cty.String)
	}
	v := constant(e)
	if !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return key, cty.DynamicVal
	}
	return key, v
}

// constant is the constant value of e, unknown when it has none.
func constant(e *tfjson.Expression) cty.Value {
	if e.ConstantValue == nil || e.ConstantValue == tfjson.UnknownConstantValue {
		return cty.DynamicVal
	}
	raw, err := json.Marshal(e.ConstantValue)
	if err != nil {
		return cty.DynamicVal
	}
	v, err := jsonValue(raw)
	if err != nil {
		return cty.DynamicVal
	}
	return v
}
