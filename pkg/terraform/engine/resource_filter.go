/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfengine

import (
	"context"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/addrpattern"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
)

// resourceFilter holds the scan's global Terraform ignore-resources and
// only-resources entries. Rule entries are read from the rule configs.
type resourceFilter struct {
	ignore, only []config.IacResourceEntry
}

// globalOrigin names, in logs, where the global entries are configured.
const globalOrigin = "global-config"

// resourceTarget is a resource instance a finding stands for.
type resourceTarget struct {
	address  addrpattern.Address
	raw      string
	complete bool
}

// resourceFinding is a Terraform finding being filtered: the resources it
// stands for, and the paths entries with paths match it against, built once.
type resourceFinding struct {
	v           *model.Vulnerability
	occurrences []*model.ResourceOccurrence
	targets     []resourceTarget
	paths       []string
	caller      *model.FileMetadata
}

func (f *resourceFinding) findingPaths() []string {
	if f.paths == nil {
		f.paths = resourceFilterPaths(f.v, f.occurrences, f.caller)
	}
	return f.paths
}

// dropped reports that the scan's ignore-resources or only-resources entries,
// global or of the finding's rule, drop a Terraform finding, and logs why.
// caller is the file calling the module of a module finding, nil otherwise; index
// holds the resources of the documents findings are raised on.
//
// A plan finding stands for the plan resource instance it was raised on. An
// HCL finding stands for the resource occurrences it was resolved to: one
// instance, or every instance of a declaration, and a placeholder for an
// instance set that could not be evaluated.
//
// ignore-resources drops a finding when entries cover every resource it stands
// for; a placeholder is only covered by an entry without instance keys. A
// finding standing for no known resource, such as one on a provider or a
// module call block, is kept.
//
// only-resources, applied after, keeps a finding when an entry covers any
// resource it stands for; a placeholder is covered by an entry whose
// declaration matches, whatever its keys. A finding standing for no known
// resource is dropped. Global and rule entries both apply when both are set.
func (f *resourceFilter) dropped(
	ctx context.Context, ruleConfigs map[string]config.IacRuleConfig, v *model.Vulnerability, caller *model.FileMetadata,
	index engine.DocumentOccurrenceIndex,
) bool {
	if !strings.EqualFold(v.Platform, platforms.Terraform) {
		return false
	}
	if f == nil {
		f = &resourceFilter{}
	}
	var ignoreRule, onlyRule []config.IacResourceEntry
	if rc, found := engine.LookupRuleConfig(ruleConfigs, v.QueryID, v.LegacyQueryID, v.LegacyQueryIDs); found {
		ignoreRule, onlyRule = rc.IgnoreResources, rc.OnlyResources
	}
	if len(f.ignore) == 0 && len(ignoreRule) == 0 && len(f.only) == 0 && len(onlyRule) == 0 {
		return false
	}
	ruleOrigin := "rule-configs of " + v.QueryID
	occurrences := filterOccurrences(v, index)
	finding := &resourceFinding{v: v, occurrences: occurrences, targets: resourceTargets(v, occurrences), caller: caller}
	contextLogger := logger.FromContext(ctx)
	if matched, ignored := finding.ignoredBy(f.ignore, ignoreRule, ruleOrigin); ignored {
		contextLogger.Debug().Msgf("Dropping finding in %s for rule %s (ignore-resources: %s)",
			v.FileName, v.QueryID, strings.Join(matched, ", "))
		return true
	}
	for _, list := range []struct {
		entries []config.IacResourceEntry
		origin  string
	}{{f.only, globalOrigin}, {onlyRule, ruleOrigin}} {
		if len(list.entries) > 0 && !finding.keptBy(list.entries) {
			contextLogger.Debug().Msgf("Dropping finding in %s for rule %s (only-resources: no entry of %s matches %s)",
				v.FileName, v.QueryID, list.origin, finding.describeTargets())
			return true
		}
	}
	return false
}

// ignoredBy reports that entries cover every resource of the finding, with
// the entry covering each.
func (f *resourceFinding) ignoredBy(global, rule []config.IacResourceEntry, ruleOrigin string) ([]string, bool) {
	if len(f.targets) == 0 || (len(global) == 0 && len(rule) == 0) {
		return nil, false
	}
	matched := make([]string, 0, len(f.targets))
	for i := range f.targets {
		entry, origin := ignoreEntry(global, &f.targets[i], f.findingPaths), globalOrigin
		if entry == nil {
			entry, origin = ignoreEntry(rule, &f.targets[i], f.findingPaths), ruleOrigin
		}
		if entry == nil {
			return nil, false
		}
		matched = append(matched, f.targets[i].raw+" by "+entry.ResourceID+" ("+origin+")")
	}
	return matched, true
}

// keptBy reports that an entry covers any resource of the finding.
func (f *resourceFinding) keptBy(entries []config.IacResourceEntry) bool {
	for i := range f.targets {
		t := &f.targets[i]
		for j := range entries {
			e := &entries[j]
			if e.Pattern == nil {
				continue
			}
			covered := e.Pattern.Match(&t.address, true)
			if !t.complete {
				covered = e.Pattern.MatchDeclaration(&t.address)
			}
			if covered && (len(e.Paths) == 0 || anyPathMatches(f.findingPaths(), e.Paths)) {
				return true
			}
		}
	}
	return false
}

func (f *resourceFinding) describeTargets() string {
	if len(f.targets) == 0 {
		return "no resource address"
	}
	raw := make([]string, len(f.targets))
	for i := range f.targets {
		raw[i] = f.targets[i].raw
	}
	return strings.Join(raw, ", ")
}

func ignoreEntry(entries []config.IacResourceEntry, target *resourceTarget, paths func() []string) *config.IacResourceEntry {
	for i := range entries {
		e := &entries[i]
		if e.Pattern == nil || !e.Pattern.Match(&target.address, target.complete) {
			continue
		}
		if len(e.Paths) > 0 && !anyPathMatches(paths(), e.Paths) {
			continue
		}
		return e
	}
	return nil
}

// resourceTargets lists the resource instances a finding stands for, none
// when one of them has an address that cannot be read.
func resourceTargets(v *model.Vulnerability, occurrences []*model.ResourceOccurrence) []resourceTarget {
	if v.PlanAddress != "" {
		address, err := addrpattern.ParseAddress(v.PlanAddress)
		if err != nil {
			return nil
		}
		return []resourceTarget{{address: address, raw: v.PlanAddress, complete: true}}
	}
	targets := make([]resourceTarget, 0, len(occurrences))
	for _, o := range occurrences {
		if o == nil || o.Terraform == nil {
			return nil
		}
		address, err := addrpattern.ParseAddress(o.Terraform.Address)
		if err != nil {
			return nil
		}
		targets = append(targets, resourceTarget{address: address, raw: o.Terraform.Address, complete: o.Terraform.Complete})
	}
	return targets
}

// resourceFilterPaths lists the paths an entry's paths match a finding
// against: the file it is reported in, the caller of a module finding, and
// the root module directories of its resources.
func resourceFilterPaths(v *model.Vulnerability, occurrences []*model.ResourceOccurrence, caller *model.FileMetadata) []string {
	paths := []string{v.FileName}
	if caller != nil {
		paths = append(paths, caller.FilePath)
	}
	if v.MappedModuleCall != nil {
		paths = append(paths, v.MappedModuleCall.Filename)
	}
	if v.PlanRootDir != "" {
		paths = append(paths, v.PlanRootDir)
	}
	for _, o := range occurrences {
		if o != nil && o.Terraform != nil && o.Terraform.Root != "" {
			paths = append(paths, o.Terraform.Root)
		}
	}
	return paths
}

func anyPathMatches(paths, globs []string) bool {
	for _, p := range paths {
		if p != "" && engine.RulePathExcluded(p, globs, nil) {
			return true
		}
	}
	return false
}

// filterOccurrences returns the resource occurrences of an HCL finding. A
// finding whose search key does not name its resource (free text, say) has
// none: it falls back to the declaration its resource type and name give in
// the document it was raised on. The fallback is only used here, so that the
// resources an inventory links findings to do not change.
//
// A written module file indexes the occurrences of every call reaching it: a
// finding routed to one call keeps that call's only.
func filterOccurrences(v *model.Vulnerability, index engine.DocumentOccurrenceIndex) []*model.ResourceOccurrence {
	resourceName := v.ResourceName
	if v.IdentityResourceNameSet {
		resourceName = v.IdentityResourceName
	}
	if len(v.ResourceOccurrences) > 0 || v.PlanAddress != "" || v.ResourceType == "" || resourceName == "" {
		return v.ResourceOccurrences
	}
	indexed := index[v.FileID]
	if len(indexed) == 0 {
		return nil
	}
	block := model.TerraformBlock{Type: v.ResourceType, Name: resourceName}
	if typ, ok := strings.CutPrefix(v.ResourceType, tffindings.DataRoot+"."); ok {
		block.Kind, block.Type = tffindings.DataRoot, typ
	}
	matched := engine.TerraformBlockOccurrences(indexed, block)
	if len(matched) == 0 && block.Kind == "" {
		block.Kind = tffindings.DataRoot
		matched = engine.TerraformBlockOccurrences(indexed, block)
	}
	return routedCallOccurrences(matched, v.ModuleCallChain)
}

// routedCallOccurrences keeps, of occurrences associated with the call reaching
// them, those of callChain. Occurrences of a document instantiated for one call
// carry no call and are all kept.
func routedCallOccurrences(occurrences []*model.ResourceOccurrence, callChain string) []*model.ResourceOccurrence {
	if callChain == "" {
		return occurrences
	}
	kept := occurrences[:0:0]
	for _, o := range occurrences {
		if o.Terraform == nil || o.Terraform.CallChainKey == "" || o.Terraform.CallChainKey == callChain {
			kept = append(kept, o)
		}
	}
	return kept
}
