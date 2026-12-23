/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/planmap"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// decodedRoot is the unit of a root module decoded for the plans made from it,
// and the resolved resource of each instance a module call declares
// (config.Decode); u is nil for a root the plans are read without.
type decodedRoot struct {
	u     *unit.Unit
	calls map[*unit.Instance]*tfeval.ResolvedResource
}

// mergeRoot merges into u, the unit of the plan at planPath, the unit of
// the root module of roots the plan was made from (plan.Merge): the root whose
// root module declares what the configuration of the plan declares there, the
// closest to the plan of those that do (rootOf), decoded with the plan's
// variables. Each root is decoded once for the variables of the plans made
// from it, kept in decoded by planHCLRootKey. A plan that is a gap of every
// type, has no configuration or no such root, or whose root does not decode
// or is a gap of every type, stays the plan alone: no root names what it
// references, and no other is known to be its source. It returns the resolved
// resource of each instance of u merged with one a module call declares,
// which the findings on it are routed by as the root's are, the directory of
// that root module, and whether the plan was merged.
func (c *Inspector) mergeRoot(
	ctx context.Context, planPath string, u *unit.Unit, r *plan.Root, roots *scopedRoots, decoded map[string]*decodedRoot,
) (calls map[*unit.Instance]*tfeval.ResolvedResource, dir string, merged bool) {
	if u.Gaps.Types["*"] || r == nil {
		return nil, "", false
	}
	dir = roots.rootOf(ctx, c, r.Declares, planPath)
	if dir == "" {
		return nil, "", false
	}
	// The unit of the root module in dir decoded with the variables of the
	// plan, which may not be written.
	vars := cty.ObjectVal(r.Variables)
	raw, err := ctyjson.Marshal(vars, vars.Type())
	if err != nil {
		return nil, "", false
	}
	sum := sha256.Sum256(raw)
	key := dir + "\x00" + hex.EncodeToString(sum[:])
	root, done := decoded[key]
	if !done {
		root = &decodedRoot{}
		_ = utils.CPUBound(ctx, func() error {
			root.u, root.calls, err = decodeConfig(ctx, roots.fsys, dir, r.Variables, roots.modules, c.scopedFacts)
			return nil
		})
		if err != nil || root.u.Gaps.Types["*"] {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Debug().Err(err).Msgf("the plan is read alone: its root module %s does not decode", dir)
			root.u = nil
		}
		decoded[key] = root
	}
	if root.u == nil {
		return nil, "", false
	}
	calls = map[*unit.Instance]*tfeval.ResolvedResource{}
	for inst, from := range plan.Merge(u, r, root.u, c.scopedFacts) {
		if res := root.calls[from]; res != nil {
			calls[inst] = res
		}
	}
	return calls, dir, true
}

// rootOf returns the root module of r that declares declares, the addresses
// of the root module of a plan (plan.Root), at planPath. Of several roots that
// declare it, as copied environment directories do, it is the one closest to
// the plan, as the legacy plan mapping breaks such a tie (planmap.Proximity). It
// is "" when none does, or when several are as close.
func (r *scopedRoots) rootOf(ctx context.Context, c *Inspector, declares map[string]bool, planPath string) string {
	if r.byDeclares == nil {
		r.byDeclares, r.declaredAt = map[string][]string{}, map[string]declaredRoot{}
		for _, dir := range r.find(ctx, c) {
			k := declaresKey(rootDeclarations(ctx, r.fsys, dir))
			r.byDeclares[k] = append(r.byDeclares[k], dir)
			r.declaredAt[filepath.ToSlash(dir)] = declaredRoot{dir: dir, key: k}
		}
	}
	near := filepath.ToSlash(filepath.Dir(planPath))
	key := declaresKey(declares)
	// The directory of the plan is closer to it than any other: when it is a
	// candidate, it is the root.
	if own, ok := r.declaredAt[near]; ok && own.key == key {
		return own.dir
	}
	found, best, tied := "", -1, false
	for _, dir := range r.byDeclares[key] {
		switch p := planmap.Proximity(filepath.ToSlash(dir), near); {
		case p > best:
			found, best, tied = dir, p, false
		case p == best:
			tied = true
		}
	}
	if tied {
		return ""
	}
	return found
}

// declaresKey is a key of declares, the same for the same addresses.
func declaresKey(declares map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(declares)), "\x00")
}

// rootDeclarations returns the addresses the root module in dir declares, as
// plan.Root spells them. A block of a file that does not parse is not one.
func rootDeclarations(ctx context.Context, fsys vfs.FS, dir string) map[string]bool {
	e := tfeval.NewWithFS(fsys)
	defer e.ReleaseCaches()
	out := map[string]bool{}
	for _, b := range append(e.ResourceDeclarations(ctx, dir), e.Declarations(ctx, dir)...) {
		switch {
		case b.Type == "resource" && len(b.Labels) == 2:
			out[b.Labels[0]+"."+b.Labels[1]] = true
		case b.Type == "data" && len(b.Labels) == 2:
			out["data."+b.Labels[0]+"."+b.Labels[1]] = true
		case b.Type == "variable" && len(b.Labels) == 1:
			out["var."+b.Labels[0]] = true
		case b.Type == "output" && len(b.Labels) == 1:
			out["output."+b.Labels[0]] = true
		case b.Type == "module" && len(b.Labels) == 1:
			out["module."+b.Labels[0]] = true
		}
	}
	return out
}
