/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// rootResourceProjection overlays evaluated root instances onto their
// original source documents, preserving same-file context and cardinality.
type rootResourceProjection map[string]*rootDocumentResources

type rootDocumentResources struct {
	resources       map[string]map[string]interface{}
	data            map[string]map[string]interface{}
	modules         map[string]map[string]interface{}
	disabledModules map[string]bool
	instances       map[model.TerraformInstanceKey]model.TerraformInstance
}

func overlayRootResources(doc map[string]interface{}, projection *rootDocumentResources) {
	if projection == nil {
		return
	}
	for _, section := range []struct {
		name   string
		blocks map[string]map[string]interface{}
	}{{terraformResourceBlock, projection.resources}, {dataRoot, projection.data}} {
		if len(section.blocks) == 0 {
			continue
		}
		root := docAsMap(doc[section.name])
		if root == nil {
			root = make(map[string]interface{})
			doc[section.name] = root
		}
		for typ, names := range section.blocks {
			byName := docAsMap(root[typ])
			if byName == nil {
				byName = make(map[string]interface{})
				root[typ] = byName
			}
			for name, attrs := range names {
				byName[name] = attrs
			}
		}
	}
	if len(projection.modules) > 0 || len(projection.disabledModules) > 0 {
		if modules := docAsMap(doc["module"]); modules != nil {
			for modName := range projection.disabledModules {
				delete(modules, modName)
			}
			for modName, resolvedAttrs := range projection.modules {
				call := docAsMap(modules[modName])
				if call == nil {
					continue
				}
				for attrName, val := range resolvedAttrs {
					call[attrName] = val
				}
			}
		}
	}
}

func (m *rootMerge) addRootModuleCalls(
	calls []tfeval.ResolvedModuleCall,
	taintedBlocks map[model.TerraformBlock]bool,
	taintedLocals map[string]bool,
) {
	seenName := make(map[string]int, len(calls))
	for i := range calls {
		seenName[calls[i].Name]++
	}
	for i := range calls {
		call := &calls[i]
		if seenName[call.Name] > 1 {
			continue
		}
		if call.Body != nil && bodyReferencesTainted(call.Body, taintedBlocks, taintedLocals) {
			continue
		}
		fm := m.byAbsPath[absPath(call.DefinedIn, m.repoPath)]
		if fm == nil || (!call.Disabled && len(call.Attrs) == 0) {
			continue
		}
		projection := m.rootResources[fm.ID]
		if projection == nil {
			projection = &rootDocumentResources{
				resources: make(map[string]map[string]interface{}),
				data:      make(map[string]map[string]interface{}),
				instances: make(map[model.TerraformInstanceKey]model.TerraformInstance),
			}
			m.rootResources[fm.ID] = projection
		}
		if call.Disabled {
			if projection.disabledModules == nil {
				projection.disabledModules = make(map[string]bool)
			}
			projection.disabledModules[call.Name] = true
			continue
		}
		if projection.modules == nil {
			projection.modules = make(map[string]map[string]interface{})
		}
		projection.modules[call.Name] = call.Attrs
	}
}

type rootFileBlock struct {
	file  string
	block model.TerraformBlock
}

func (m *rootMerge) addRootResources(resources []tfeval.ResolvedResource, ambiguous map[rootFileBlock]bool) int {
	count := 0
	for i := range resources {
		r := &resources[i]
		if r.ModuleAddress != "" || !m.targets.Matches(r.Type) {
			continue
		}
		abs := absPath(r.DefinedIn, m.repoPath)
		fm := m.byAbsPath[abs]
		if fm == nil {
			continue
		}
		base := tfeval.ResourceBaseName(r.Name)
		if ambiguous[rootFileBlock{file: abs, block: model.TerraformBlock{Kind: rootSectionKind(r), Type: r.Type, Name: base}}] {
			continue
		}
		projection := m.rootResources[fm.ID]
		if projection == nil {
			projection = &rootDocumentResources{
				resources: make(map[string]map[string]interface{}),
				data:      make(map[string]map[string]interface{}),
				instances: make(map[model.TerraformInstanceKey]model.TerraformInstance),
			}
			m.rootResources[fm.ID] = projection
		}
		kind := blockKind(r)
		section, typ := projection.resources, kind
		if dataType, ok := strings.CutPrefix(kind, dataTypePrefix); ok {
			section, typ = projection.data, dataType
		}
		byName := section[typ]
		if byName == nil {
			byName = make(map[string]interface{})
			section[typ] = byName
		}
		byName[r.Name] = tfeval.AttributesToDocumentWithContext(m.ctx, r)
		projection.instances[model.TerraformInstanceKey{Kind: rootSectionKind(r), Type: r.Type, Name: r.Name}] =
			model.TerraformInstance{Label: base, Suffix: strings.TrimPrefix(r.Name, base)}
		count++
	}
	return count
}

func rootSectionKind(r *tfeval.ResolvedResource) string {
	if r.Data {
		return dataRoot
	}
	return terraformResourceBlock
}

// ambiguousRootDeclarations returns the set of (file, kind, type, name)
// declarations that appear more than once within the same root file, as well as
// any declaration transitively depending (directly or via locals/blocks) on a
// cross-file duplicate address whose evaluated value would depend on file
// ordering. Independent per-file unique declarations remain safely projected.
func ambiguousRootDeclarations(
	blocks []*hclsyntax.Block,
	locals map[string]hclsyntax.Expression,
	repoPath string,
) (ambiguous map[rootFileBlock]bool, taintedBlocks map[model.TerraformBlock]bool, taintedLocals map[string]bool) {
	seenFile := make(map[rootFileBlock]bool, len(blocks))
	seenDir := make(map[model.TerraformBlock]bool, len(blocks))
	taintedBlocks = make(map[model.TerraformBlock]bool)
	markAmbiguous := func(key rootFileBlock) {
		if ambiguous == nil {
			ambiguous = make(map[rootFileBlock]bool)
		}
		ambiguous[key] = true
	}
	for _, block := range blocks {
		if len(block.Labels) != 2 {
			continue
		}
		tb := model.TerraformBlock{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[1]}
		key := rootFileBlock{file: absPath(block.TypeRange.Filename, repoPath), block: tb}
		if seenFile[key] {
			markAmbiguous(key)
		}
		seenFile[key] = true
		if seenDir[tb] {
			taintedBlocks[tb] = true
		}
		seenDir[tb] = true
	}
	if len(taintedBlocks) == 0 {
		return ambiguous, nil, nil
	}
	taintedLocals = make(map[string]bool)
	propagateAmbiguity(blocks, locals, taintedBlocks, taintedLocals, repoPath, markAmbiguous)
	for _, block := range blocks {
		if len(block.Labels) != 2 {
			continue
		}
		tb := model.TerraformBlock{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[1]}
		if !taintedBlocks[tb] {
			continue
		}
		if !bodyNeedsRootEvaluation(block.Body) {
			markAmbiguous(rootFileBlock{file: absPath(block.TypeRange.Filename, repoPath), block: tb})
		}
	}
	return ambiguous, taintedBlocks, taintedLocals
}

func bodyNeedsRootEvaluation(body *hclsyntax.Body) bool {
	if body == nil {
		return false
	}
	for _, attr := range body.Attributes {
		for _, trav := range attr.Expr.Variables() {
			if len(trav) < 2 {
				continue
			}
			switch trav.RootName() {
			case "var", moduleLocalRoot, dataRoot:
				return true
			}
		}
	}
	for _, nested := range body.Blocks {
		if bodyNeedsRootEvaluation(nested.Body) {
			return true
		}
	}
	return false
}

func propagateAmbiguity(
	blocks []*hclsyntax.Block,
	locals map[string]hclsyntax.Expression,
	taintedBlocks map[model.TerraformBlock]bool,
	taintedLocals map[string]bool,
	repoPath string,
	markAmbiguous func(rootFileBlock),
) {
	for changed := true; changed; {
		changed = false
		for name, expr := range locals {
			if taintedLocals[name] {
				continue
			}
			if exprReferencesTainted(expr, taintedBlocks, taintedLocals) {
				taintedLocals[name] = true
				changed = true
			}
		}
		for _, block := range blocks {
			if len(block.Labels) != 2 {
				continue
			}
			tb := model.TerraformBlock{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[1]}
			key := rootFileBlock{file: absPath(block.TypeRange.Filename, repoPath), block: tb}
			if bodyReferencesTainted(block.Body, taintedBlocks, taintedLocals) {
				markAmbiguous(key)
				if !taintedBlocks[tb] {
					taintedBlocks[tb] = true
					changed = true
				}
			}
		}
	}
}

func exprReferencesTainted(
	expr hclsyntax.Expression,
	taintedBlocks map[model.TerraformBlock]bool,
	taintedLocals map[string]bool,
) bool {
	for _, trav := range expr.Variables() {
		if len(trav) >= 2 && trav.RootName() == "local" {
			if name, ok := traversalStepKey(trav[1]); ok && taintedLocals[name] {
				return true
			}
			continue
		}
		if tb, ok := traversalBlockRef(trav); ok && taintedBlocks[tb] {
			return true
		}
	}
	return false
}

func bodyReferencesTainted(
	body *hclsyntax.Body,
	taintedBlocks map[model.TerraformBlock]bool,
	taintedLocals map[string]bool,
) bool {
	if body == nil {
		return false
	}
	for _, attr := range body.Attributes {
		if exprReferencesTainted(attr.Expr, taintedBlocks, taintedLocals) {
			return true
		}
	}
	for _, nested := range body.Blocks {
		if bodyReferencesTainted(nested.Body, taintedBlocks, taintedLocals) {
			return true
		}
	}
	return false
}

func traversalBlockRef(trav hcl.Traversal) (model.TerraformBlock, bool) {
	if len(trav) < 2 {
		return model.TerraformBlock{}, false
	}
	root := trav.RootName()
	if root == dataRoot {
		if len(trav) < 3 {
			return model.TerraformBlock{}, false
		}
		typ, ok1 := traversalStepKey(trav[1])
		name, ok2 := traversalStepKey(trav[2])
		if !ok1 || !ok2 {
			return model.TerraformBlock{}, false
		}
		return model.TerraformBlock{Kind: dataRoot, Type: typ, Name: name}, true
	}
	name, ok := traversalStepKey(trav[1])
	if !ok {
		return model.TerraformBlock{}, false
	}
	return model.TerraformBlock{Kind: terraformResourceBlock, Type: root, Name: name}, true
}

func traversalStepKey(step hcl.Traverser) (string, bool) {
	switch s := step.(type) {
	case hcl.TraverseAttr:
		return s.Name, true
	case hcl.TraverseIndex:
		if s.Key.IsKnown() && !s.Key.IsNull() && s.Key.Type().IsPrimitiveType() && s.Key.Type().FriendlyName() == "string" {
			return s.Key.AsString(), true
		}
	}
	return "", false
}

func (m *rootMerge) recordRootDeclarations(blocks []*hclsyntax.Block, ambiguous map[rootFileBlock]bool) {
	// Successful root evaluation accounts for every parsed declaration, including
	// blocks with count = 0 or an empty for_each. Those have no resource value
	// to project, but their as-written copy must not produce findings either.
	for _, block := range blocks {
		if len(block.Labels) != 2 || !m.targets.Matches(block.Labels[0]) {
			continue
		}
		abs := absPath(block.TypeRange.Filename, m.repoPath)
		if ambiguous[rootFileBlock{file: abs, block: model.TerraformBlock{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[1]}}] {
			continue
		}
		file := m.byAbsPath[abs]
		if file == nil {
			continue
		}
		kind := block.Labels[0]
		if block.Type == dataRoot {
			kind = dataTypePrefix + kind
		}
		m.instantiated.add(file.ID, kind, block.Labels[1])
	}
}
