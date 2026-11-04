/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"cmp"
	"crypto/sha256"
	"slices"
	"sort"
	"strings"
)

// CompareFindings orders findings by where they are reported: file, line,
// then search key. The other reported fields break the remaining ties, so the
// order never depends on the order rules raised the findings in.
func CompareFindings(a, b *Vulnerability) int {
	if c := cmp.Compare(orderingPath(a), orderingPath(b)); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Line, b.Line); c != 0 {
		return c
	}
	if c := cmp.Compare(a.SearchKey, b.SearchKey); c != 0 {
		return c
	}
	if c := cmp.Or(
		cmp.Compare(a.QueryID, b.QueryID),
		cmp.Compare(a.ResourceType, b.ResourceType),
		cmp.Compare(a.ResourceName, b.ResourceName),
		cmp.Compare(identityResourceName(a), identityResourceName(b)),
		cmp.Compare(a.VulnerabilityLocation.Start.Col, b.VulnerabilityLocation.Start.Col),
		cmp.Compare(a.SearchValue, b.SearchValue),
		cmp.Compare(derefString(a.Value), derefString(b.Value)),
		cmp.Compare(callSite(a).Filename, callSite(b).Filename),
		cmp.Compare(callSite(a).LineStart, callSite(b).LineStart),
	); c != 0 {
		return c
	}
	return compareReported(a, b)
}

// orderingPath is the file name findings order by: the canonical report path
// when the detected file sat in a per-scan checkout directory (see
// Vulnerability.OrderPath), the detected name otherwise. Separators are
// normalized, so the same logical path orders alike whichever platform
// detected it; the report keeps the detected name as it was detected.
func orderingPath(v *Vulnerability) string {
	if v.OrderPath != "" {
		return normalizeOrderPath(v.OrderPath)
	}
	return normalizeOrderPath(v.FileName)
}

// normalizeOrderPath names a path with the slash separator whatever platform
// detected it: a Windows-detected file and its slash-form name are one
// ordering key.
func normalizeOrderPath(path string) string {
	return strings.ReplaceAll(path, "\\", "/")
}

// compareReported orders findings CompareFindings ties on by the rest of
// what they report, so two findings compare equal only when the report
// cannot tell them apart. It compares every field the reports carry. The
// per-run identifiers are left out on purpose: QueryDuration differs between
// runs, and ID, ScanID and FileID are the scan's own bookkeeping.
func compareReported(a, b *Vulnerability) int {
	return cmp.Or(
		cmp.Compare(a.ModuleCallChain, b.ModuleCallChain),
		cmp.Compare(a.RenderRoot, b.RenderRoot),
		cmp.Compare(a.KustomizeResourceID, b.KustomizeResourceID),
		compareBool(a.Value != nil, b.Value != nil),
		cmp.Compare(a.SearchLine, b.SearchLine),
		compareResourceLocation(a.VulnerabilityLocation, b.VulnerabilityLocation),
		compareResourceLocation(a.BlockLocation, b.BlockLocation),
		compareResourceLocation(a.RemediationLocation, b.RemediationLocation),
		cmp.Compare(a.LineWithVulnerability, b.LineWithVulnerability),
		cmp.Compare(normalizeOrderPath(a.DetectedFileName), normalizeOrderPath(b.DetectedFileName)),
		cmp.Compare(a.DetectedLineWithVulnerability, b.DetectedLineWithVulnerability),
		cmp.Compare(a.LegacyQueryID, b.LegacyQueryID),
		cmp.Compare(a.QueryName, b.QueryName),
		cmp.Compare(a.QueryURI, b.QueryURI),
		cmp.Compare(a.Platform, b.Platform),
		cmp.Compare(a.Severity, b.Severity),
		cmp.Compare(a.Category, b.Category),
		cmp.Compare(a.CWE, b.CWE),
		cmp.Compare(a.Description, b.Description),
		cmp.Compare(a.DescriptionID, b.DescriptionID),
		compareBool(a.Experimental, b.Experimental),
		cmp.Compare(a.CloudProvider, b.CloudProvider),
		cmp.Compare(a.Remediation, b.Remediation),
		cmp.Compare(a.RemediationType, b.RemediationType),
		cmp.Compare(a.ResourceSource, b.ResourceSource),
		compareFrameworks(a.Frameworks, b.Frameworks),
		compareFileSource(a.FileSource, b.FileSource),
		compareCodeLines(a.VulnLines, b.VulnLines),
		compareBool(a.IsSuppressed, b.IsSuppressed),
		cmp.Compare(a.SuppressionKind, b.SuppressionKind),
		cmp.Compare(a.SuppressionJustification, b.SuppressionJustification),
		compareAttribution(a.ModuleAttribution, b.ModuleAttribution),
		compareReportLocation(a.ReportLocation, b.ReportLocation),
	)
}

// compareFileSource orders the file sources a finding cites. The report
// serializes a missing list as null and an empty one as [], so nil and empty
// must not compare equal or two otherwise-identical duplicates could fall
// back to arrival order.
func compareFileSource(a, b []string) int {
	if c := compareBool(a != nil, b != nil); c != 0 {
		return c
	}
	return slices.Compare(a, b)
}

// compareCodeLines orders the reported code lines, nil slice first. The
// vulnLines pointer serializes null when missing, so the nil check keeps
// null and [] apart as well. A pointer to a nil slice also serializes null,
// so the pointed-to nil and empty states are kept apart too.
func compareCodeLines(a, b *[]CodeLine) int {
	if a == nil || b == nil {
		return compareBool(a != nil, b != nil)
	}
	if c := compareBool(*a != nil, *b != nil); c != 0 {
		return c
	}
	return slices.CompareFunc(*a, *b, func(x, y CodeLine) int {
		return cmp.Or(
			cmp.Compare(x.Position, y.Position),
			cmp.Compare(x.Line, y.Line),
		)
	})
}

// compareFrameworks orders the compliance frameworks a finding cites.
func compareFrameworks(a, b []Framework) int {
	return slices.CompareFunc(a, b, func(x, y Framework) int {
		return cmp.Or(
			cmp.Compare(x.Framework, y.Framework),
			cmp.Compare(x.FrameworkVersion, y.FrameworkVersion),
			cmp.Compare(x.Requirement, y.Requirement),
			cmp.Compare(x.Control, y.Control),
		)
	})
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func compareResourceLocation(a, b ResourceLocation) int {
	return cmp.Or(
		cmp.Compare(a.Start.Line, b.Start.Line),
		cmp.Compare(a.Start.Col, b.Start.Col),
		cmp.Compare(a.End.Line, b.End.Line),
		cmp.Compare(a.End.Col, b.End.Col),
	)
}

func compareSourceLocation(a, b SourceLocation) int {
	return cmp.Or(
		cmp.Compare(a.Filename, b.Filename),
		cmp.Compare(a.LineStart, b.LineStart),
		cmp.Compare(a.LineEnd, b.LineEnd),
		cmp.Compare(a.ColumnStart, b.ColumnStart),
		cmp.Compare(a.ColumnEnd, b.ColumnEnd),
	)
}

func compareReportLocation(a, b *SourceLocation) int {
	if a == nil || b == nil {
		return compareBool(a != nil, b != nil)
	}
	return compareSourceLocation(*a, *b)
}

func compareAttribution(a, b *ModuleAttribution) int {
	if a == nil || b == nil {
		return compareBool(a != nil, b != nil)
	}
	return cmp.Or(
		cmp.Compare(a.Source, b.Source),
		cmp.Compare(a.SourceType, b.SourceType),
		cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.DependencyType, b.DependencyType),
		compareSourceLocation(a.CallSite, b.CallSite),
		compareSourceLocation(a.ModuleCodeLocation, b.ModuleCodeLocation),
		compareBool(a.ModuleCodeOwned, b.ModuleCodeOwned),
		cmp.Compare(a.ArgumentControl, b.ArgumentControl),
		slices.CompareFunc(a.ModulePath, b.ModulePath, func(x, y ModulePathHop) int {
			return cmp.Or(
				cmp.Compare(x.Name, y.Name),
				cmp.Compare(x.Source, y.Source),
				cmp.Compare(x.SourceType, y.SourceType),
				cmp.Compare(x.Version, y.Version),
				compareSourceLocation(x.CodeLocation, y.CodeLocation),
			)
		}),
	)
}

// FirstFindingPerIdentity keeps, of the findings sharing an identity (see
// FindingIdentity), the first one in CompareFindings order, and returns the
// kept findings in that order. HCL and plan findings of one identity merge
// instead (see MergeDuplicates). It reorders findings in place.
func FirstFindingPerIdentity(findings []Vulnerability) []Vulnerability {
	return firstFindingPerIdentity(findings, false)
}

// FirstFindingPerIdentityRecording also gives the reporting winner the
// union of the occurrence references carried by findings of its identity.
func FirstFindingPerIdentityRecording(findings []Vulnerability) []Vulnerability {
	return firstFindingPerIdentity(findings, true)
}

func firstFindingPerIdentity(findings []Vulnerability, record bool) []Vulnerability {
	alignUnresolvedModuleInstances(findings)
	SortFindings(findings)
	seen := make(map[[sha256.Size]byte]int, len(findings))
	// The occurrences of each identity with duplicates, by kept finding.
	var occurrences map[int]OccurrenceSet
	kept := findings[:0]
	// duplicates holds, by kept position, the other findings of the identity
	// when one of them comes from a plan; the others need no merge.
	var duplicates map[int][]*Vulnerability
	for i := range findings {
		digest := sha256.Sum256([]byte(FindingIdentity(&findings[i])))
		at, duplicate := seen[digest]
		if !duplicate {
			seen[digest] = len(kept)
			kept = append(kept, findings[i])
			continue
		}
		if record && len(findings[i].ResourceOccurrences) > 0 {
			if occurrences == nil {
				occurrences = make(map[int]OccurrenceSet)
			}
			p := occurrences[at]
			if p == nil {
				p = OccurrenceSet{}
				p.Add(&kept[at])
				occurrences[at] = p
			}
			p.Add(&findings[i])
		}
		if hasPlanSource(findings[i].TerraformSource) || duplicates[at] != nil || hasPlanSource(kept[at].TerraformSource) {
			if duplicates == nil {
				duplicates = make(map[int][]*Vulnerability)
			}
			dup := findings[i]
			duplicates[at] = append(duplicates[at], &dup)
		}
	}
	for at, others := range duplicates {
		first := kept[at]
		kept[at] = MergeDuplicates(append(others, &first)...)
	}
	for k, p := range occurrences {
		p.Assign(&kept[k])
	}
	if duplicates != nil {
		// A merged finding is reported as its HCL finding, which can move it in the order.
		SortFindings(kept)
	}
	clear(findings[len(kept):])
	return kept
}

// SortFindings sorts findings in CompareFindings order.
func SortFindings(findings []Vulnerability) {
	sort.SliceStable(findings, func(i, j int) bool { return CompareFindings(&findings[i], &findings[j]) < 0 })
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func callSite(v *Vulnerability) SourceLocation {
	if v.ModuleAttribution == nil {
		return SourceLocation{}
	}
	return v.ModuleAttribution.CallSite
}
