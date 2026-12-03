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
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// rootResourceProjection overlays evaluated root instances onto their
// original source documents, preserving same-file context and cardinality.
type rootResourceProjection map[string]*rootDocumentResources

type rootDocumentResources struct {
	resources           map[string]map[string]interface{}
	data                map[string]map[string]interface{}
	providers           map[string][]map[string]interface{}
	suppressedProviders map[string]bool
	modules             map[string]map[string]interface{}
	disabledModules     map[string]bool
	instances           map[model.TerraformInstanceKey]model.TerraformInstance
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
	overlayRootProviders(doc, projection.providers, projection.suppressedProviders)
	overlayRootModules(doc, projection.modules, projection.disabledModules)
}

func overlayRootProviders(
	doc map[string]interface{},
	provs map[string][]map[string]interface{},
	suppressed map[string]bool,
) {
	if len(suppressed) > 0 {
		if providers := docAsMap(doc["provider"]); providers != nil {
			for name := range suppressed {
				if _, kept := provs[name]; !kept {
					delete(providers, name)
				}
			}
			if len(providers) == 0 {
				delete(doc, "provider")
			}
		}
	}
	if len(provs) == 0 {
		return
	}
	providers := docAsMap(doc["provider"])
	if providers == nil {
		providers = make(map[string]interface{}, len(provs))
		doc["provider"] = providers
	}
	for name, blocks := range provs {
		if len(blocks) == 1 {
			providers[name] = blocks[0]
			continue
		}
		list := make([]interface{}, len(blocks))
		for i, b := range blocks {
			list[i] = b
		}
		providers[name] = list
	}
}

func overlayRootModules(doc map[string]interface{}, mods map[string]map[string]interface{}, disabled map[string]bool) {
	if len(mods) == 0 && len(disabled) == 0 {
		return
	}
	modules := docAsMap(doc["module"])
	if modules == nil {
		return
	}
	for modName := range disabled {
		delete(modules, modName)
	}
	for modName, resolvedAttrs := range mods {
		call := docAsMap(modules[modName])
		if call == nil {
			continue
		}
		for attrName, val := range resolvedAttrs {
			call[attrName] = val
		}
	}
}

func (m *rootMerge) rootProjectionFor(fileID string) *rootDocumentResources {
	projection := m.rootResources[fileID]
	if projection == nil {
		projection = &rootDocumentResources{
			resources: make(map[string]map[string]interface{}),
			data:      make(map[string]map[string]interface{}),
			instances: make(map[model.TerraformInstanceKey]model.TerraformInstance),
		}
		m.rootResources[fileID] = projection
	}
	return projection
}

func (m *rootMerge) addRootProviders(providers []*tfeval.ProviderConfig) {
	for _, p := range providers {
		if p == nil || p.Name == "" {
			continue
		}
		fm := m.byAbsPath[absPath(p.DefinedIn, m.repoPath)]
		if fm == nil {
			continue
		}
		projection := m.rootProjectionFor(fm.ID)
		if projection.providers == nil {
			projection.providers = make(map[string][]map[string]interface{})
		}
		projection.providers[p.Name] = append(projection.providers[p.Name], tfeval.ProviderToDocument(m.ctx, p))
		for _, consumedFile := range p.ConsumedFiles {
			if ovFM := m.byAbsPath[absPath(consumedFile, m.repoPath)]; ovFM != nil && ovFM.ID != fm.ID {
				ovProj := m.rootProjectionFor(ovFM.ID)
				if ovProj.suppressedProviders == nil {
					ovProj.suppressedProviders = make(map[string]bool)
				}
				ovProj.suppressedProviders[p.Name] = true
			}
		}
	}
}

func (m *rootMerge) addRootModuleCalls(calls []tfeval.ResolvedModuleCall) {
	for i := range calls {
		call := &calls[i]
		fm := m.byAbsPath[absPath(call.DefinedIn, m.repoPath)]
		if fm == nil || (!call.Disabled && len(call.Attrs) == 0) {
			continue
		}
		projection := m.rootProjectionFor(fm.ID)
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

func (m *rootMerge) addRootResources(resources []tfeval.ResolvedResource) int {
	return m.addRootResourcesFiltered(resources, true)
}

func (m *rootMerge) addRootResourcesFiltered(resources []tfeval.ResolvedResource, applyTargetFilter bool) int {
	count := 0
	for i := range resources {
		r := &resources[i]
		if r.ModuleAddress != "" {
			continue
		}
		if applyTargetFilter && !m.targets.Matches(r.Type) && !resourceReadsData(r) {
			continue
		}
		fm := m.byAbsPath[absPath(r.DefinedIn, m.repoPath)]
		if fm == nil {
			continue
		}
		projection := m.rootProjectionFor(fm.ID)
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
		base := tfeval.ResourceBaseName(r.Name)
		projection.instances[model.TerraformInstanceKey{Kind: rootSectionKind(r), Type: r.Type, Name: r.Name}] =
			model.TerraformInstance{Label: base, Suffix: strings.TrimPrefix(r.Name, base)}
		count++
	}
	return count
}

// projectFallbackRootFiles evaluates each .tf/.tf.json file in dir independently
// through tfeval when directory-wide root projection cannot safely run (for
// example because the directory declares duplicate addresses across sibling
// files or encountered a module cycle). Each file gets its own var/local/data/
// provider resolution without cross-file contamination.
func (m *rootMerge) projectFallbackRootFiles(dir string) int {
	files := m.filesByDir[dir]
	if len(files) == 0 {
		return 0
	}
	inputs := m.evaluator.LoadRootVarsWithContext(m.ctx, dir)
	count := 0
	for _, fm := range files {
		if fm == nil || fm.OriginalData == "" {
			continue
		}
		abs := absPath(fm.FilePath, m.repoPath)
		resources, providers, calls := m.evaluator.EvaluateSingleFile(m.ctx, abs, []byte(fm.OriginalData), inputs)
		for i := range resources {
			r := &resources[i]
			m.instantiated.add(fm.ID, blockKind(r), tfeval.ResourceBaseName(r.Name))
		}
		count += m.addRootResourcesFiltered(resources, false)
		m.addRootProviders(providers)
		m.addRootModuleCalls(calls)
	}
	return count
}

func resourceReadsData(r *tfeval.ResolvedResource) bool {
	if r.Body == nil {
		return false
	}
	for _, attr := range r.Body.Attributes {
		for _, trav := range attr.Expr.Variables() {
			if len(trav) >= 2 && trav.RootName() == dataRoot {
				return true
			}
		}
	}
	return false
}

func rootSectionKind(r *tfeval.ResolvedResource) string {
	if r.Data {
		return dataRoot
	}
	return terraformResourceBlock
}

func uniqueRootDeclarations(blocks []*hclsyntax.Block) bool {
	seen := make(map[model.TerraformBlock]bool, len(blocks))
	for _, block := range blocks {
		if len(block.Labels) != 2 {
			continue
		}
		key := model.TerraformBlock{Kind: block.Type, Type: block.Labels[0], Name: block.Labels[1]}
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func (m *rootMerge) recordRootDeclarations(blocks []*hclsyntax.Block) {
	// Successful root evaluation accounts for every parsed declaration, including
	// blocks with count = 0 or an empty for_each. Those have no resource value
	// to project, but their as-written copy must not produce findings either.
	for _, block := range blocks {
		if len(block.Labels) != 2 || !m.targets.Matches(block.Labels[0]) {
			continue
		}
		file := m.byAbsPath[absPath(block.TypeRange.Filename, m.repoPath)]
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
