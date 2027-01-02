/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
)

// providerConfigs are the provider blocks of a root module, by local name
// and alias, as tfeval evaluates them: each file's own, so a name and alias
// that two files declare, as an override file does, have two. values holds
// the configuration of each name and alias read so far.
type providerConfigs struct {
	blocks map[[2]string][]*tfeval.ProviderConfig
	values map[[2]string]cty.Value
}

// of is unit.Instance.ProviderConfig for r. Its provider is the one its
// provider argument names, or the default configuration of the local name
// its type starts with. A configuration the root module does not declare is
// empty, as Terraform configures it. A child module inherits the default
// configurations of the root, but one that declares a default provider block
// (with no alias) of its own or is called through a module that does, or
// whose module call passes providers, or a resource of a child module with
// an aliased provider argument, reads one the unit does not resolve:
// unknown. So is a configuration two files declare, a sensitive one, and one
// whose name is unknown.
func (pc *providerConfigs) of(r *tfeval.ResolvedResource) cty.Value {
	local, alias, ok := providerOf(r)
	if !ok {
		return cty.DynamicVal
	}
	calls := r.Calls()
	if len(calls) > 0 {
		if alias != "" || declaresProvider(r.Scope, local) {
			return cty.DynamicVal
		}
		for i := range calls {
			if calls[i].Body == nil || calls[i].Body.Attributes["providers"] != nil {
				return cty.DynamicVal
			}
			// a module between the root and r that declares the provider
			// passes its own configuration down
			if i > 0 && declaresProvider(calls[i].Caller, local) {
				return cty.DynamicVal
			}
		}
	}
	k := [2]string{local, alias}
	if v, ok := pc.values[k]; ok {
		return v
	}
	v := configOf(pc.blocks[k], alias)
	pc.values[k] = v
	return v
}

// configOf is the configuration of blocks, the provider blocks of one local
// name and alias.
func configOf(blocks []*tfeval.ProviderConfig, alias string) cty.Value {
	switch {
	case len(blocks) == 0 && alias == "":
		return cty.EmptyObjectVal
	case len(blocks) != 1:
		return cty.DynamicVal
	}
	v, marks := cty.ObjectVal(blocks[0].Attributes).UnmarkDeepWithPaths()
	for _, m := range marks {
		if m.Marks.Has(tfeval.SensitiveMark) {
			return cty.DynamicVal
		}
	}
	return v
}

// providerOf is the local name and alias of the provider configuration r
// names in its provider argument, or its type's default one.
func providerOf(r *tfeval.ResolvedResource) (local, alias string, ok bool) {
	if r.Body != nil {
		if attr := r.Body.Attributes["provider"]; attr != nil {
			tr, diags := hcl.AbsTraversalForExpr(attr.Expr)
			if v, err := attr.Expr.Value(nil); diags.HasErrors() && !err.HasErrors() && v.Type() == cty.String {
				// JSON writes the reference as a string.
				tr, diags = hclsyntax.ParseTraversalAbs([]byte(v.AsString()), "", hcl.InitialPos)
			}
			if diags.HasErrors() || len(tr) > 2 {
				return "", "", false
			}
			if len(tr) == 2 {
				step, isAttr := tr[1].(hcl.TraverseAttr)
				if !isAttr {
					return "", "", false
				}
				alias = step.Name
			}
			return tr.RootName(), alias, true
		}
	}
	local, _, _ = strings.Cut(r.Type, "_")
	return local, "", true
}

// declaresProvider reports whether the module of scope declares a default
// provider block of the local name, one without an alias: an aliased block
// configures only the resources that name its alias.
func declaresProvider(scope *tfeval.ModuleScope, local string) bool {
	if scope == nil {
		return true
	}
	for _, body := range scope.Bodies {
		for _, b := range body.Blocks {
			if b.Type == "provider" && len(b.Labels) > 0 && b.Labels[0] == local && b.Body.Attributes["alias"] == nil {
				return true
			}
		}
	}
	return false
}
