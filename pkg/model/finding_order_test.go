/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func orderedFindings() []Vulnerability {
	finding := func(file string, line int, key string) Vulnerability {
		return Vulnerability{
			FileName: file, Line: line, SearchKey: key, QueryID: "q", QueryName: "q", Severity: SeverityHigh,
			Platform: "Terraform", ResourceType: "aws_s3_bucket", ResourceName: "b",
			LineWithVulnerability: key,
		}
	}
	return []Vulnerability{
		finding("main.tf", 3, "aws_s3_bucket[b].acl"),
		finding("main.tf", 3, "aws_s3_bucket[b].policy"),
		finding("main.tf", 7, "aws_s3_bucket[b].acl"),
		finding("main_override.tf", 1, "aws_s3_bucket[b].acl"),
	}
}

func everyPermutation(findings []Vulnerability) [][]Vulnerability {
	var out [][]Vulnerability
	var visit func(int)
	current := slices.Clone(findings)
	visit = func(at int) {
		if at == len(current) {
			out = append(out, slices.Clone(current))
			return
		}
		for i := at; i < len(current); i++ {
			current[at], current[i] = current[i], current[at]
			visit(at + 1)
			current[at], current[i] = current[i], current[at]
		}
	}
	visit(0)
	return out
}

func permutations(findings []Vulnerability) [][]Vulnerability {
	orders := [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}, {1, 3, 0, 2}}
	out := make([][]Vulnerability, 0, len(orders))
	for _, order := range orders {
		p := make([]Vulnerability, 0, len(order))
		for _, i := range order {
			p = append(p, findings[i])
		}
		out = append(out, p)
	}
	return out
}

func TestFirstFindingPerIdentity_PrefersKustomizeWriterAcrossEveryArrivalOrder(t *testing.T) {
	base := Vulnerability{
		FileName: "base/deployment.yaml", Line: 12, SearchKey: "containers[name={{a}}].securityContext.privileged",
		QueryID: "q", QueryName: "q", Platform: "Kubernetes", ResourceType: "Deployment", ResourceName: "web",
		RenderRoot: "overlays/prod", KustomizeResourceID: "apps/Deployment||web",
	}
	writer1 := base
	writer1.FileName, writer1.Line, writer1.KustomizeWriterRank = "overlays/prod/patch-1.yaml", 7, 2
	writer0Later := base
	writer0Later.FileName, writer0Later.Line, writer0Later.KustomizeWriterRank = "overlays/prod/patch-0.yaml", 9, 1
	writer0Earlier := writer0Later
	writer0Earlier.Line = 5
	findings := []Vulnerability{base, writer1, writer0Later, writer0Earlier}

	for _, raised := range everyPermutation(findings) {
		kept := FirstFindingPerIdentity(raised)
		require.Len(t, kept, 1)
		require.Equal(t, "overlays/prod/patch-0.yaml", kept[0].FileName)
		require.Equal(t, 5, kept[0].Line)
		require.Equal(t, 1, kept[0].KustomizeWriterRank)
	}

	// A and B share one source document, so the writer wins within that
	// document. C is the lower-line winner across the two document winners.
	subject := Vulnerability{
		Platform: "Kubernetes", QueryID: "q", ResourceType: "ServiceAccount", ResourceName: "shared",
		RenderRoot: "app", KustomizeResourceID: "/ServiceAccount||shared",
	}
	a, b, c := subject, subject, subject
	a.FileID, a.FileName, a.Line, a.KustomizeWriterRank = "doc-1", "patch.yaml", 10, 1
	b.FileID, b.FileName, b.Line = "doc-1", "a.yaml", 2
	c.FileID, c.FileName, c.Line = "doc-2", "b.yaml", 5
	for _, raised := range everyPermutation([]Vulnerability{a, b, c}) {
		kept := FirstFindingPerIdentity(raised)
		require.Len(t, kept, 1)
		require.Equal(t, "doc-2", kept[0].FileID)
		require.Equal(t, "b.yaml", kept[0].FileName)
		require.Equal(t, 5, kept[0].Line)
	}
}

func TestPreferFindingWriterRankThenLine(t *testing.T) {
	source := Vulnerability{FileName: "base/deployment.yaml", Line: 1, RenderRoot: "overlays/prod",
		KustomizeResourceID: "apps/Deployment||web"}
	writer2 := source
	writer2.FileName, writer2.Line, writer2.KustomizeWriterRank = "overlays/prod/patch-2.yaml", 2, 2
	writer1 := source
	writer1.FileName, writer1.Line, writer1.KustomizeWriterRank = "overlays/prod/patch-1.yaml", 99, 1
	require.True(t, PreferFinding(&writer1, &source), "a writer beats source attribution even at a later line")
	require.True(t, PreferFinding(&writer1, &writer2), "the lower rank in the last-applied-first list wins")

	earlier := writer1
	earlier.Line = 7
	require.True(t, PreferFinding(&earlier, &writer1), "the lower line breaks equal-rank ties")
}

func TestPreferFindingUsesReportedOrderOutsideTheSameRenderedDocument(t *testing.T) {
	first := Vulnerability{FileName: "a.yaml", Line: 1, KustomizeWriterRank: 99}
	sameLocation := first
	sameLocation.KustomizeWriterRank = 0
	require.Zero(t, CompareFindings(&first, &sameLocation), "writer rank must not affect reported ordering")
	later := Vulnerability{FileName: "b.yaml", Line: 2}
	require.Equal(t, CompareFindings(&first, &later) < 0, PreferFinding(&first, &later), "raw findings keep existing order")
	require.Equal(t, CompareFindings(&later, &first) < 0, PreferFinding(&later, &first))

	writer := Vulnerability{FileID: "doc-b", FileName: "z.yaml", Line: 8, RenderRoot: "root",
		KustomizeResourceID: "subject", KustomizeWriterRank: 1}
	source := Vulnerability{FileID: "doc-a", FileName: "a.yaml", Line: 2, RenderRoot: "root",
		KustomizeResourceID: "subject"}
	require.True(t, PreferFinding(&source, &writer), "the lower line wins across distinct documents even when the later line has a writer rank")
	require.False(t, PreferFinding(&writer, &source), "writer ranks from different documents are incomparable")

	differentIdentityWriter := Vulnerability{FileID: "doc", FileName: "z.yaml", Line: 8, RenderRoot: "root",
		KustomizeResourceID: "other-object", KustomizeWriterRank: 1}
	differentIdentitySource := Vulnerability{FileID: "doc", FileName: "a.yaml", Line: 2, RenderRoot: "root",
		KustomizeResourceID: "object"}
	require.True(t, PreferFinding(&differentIdentitySource, &differentIdentityWriter),
		"different resource IDs fall back to CompareFindings")
	require.False(t, PreferFinding(&differentIdentityWriter, &differentIdentitySource),
		"different resource IDs do not compare writer ranks")
}

func TestFirstFindingPerIdentity_KeepsTheFirstLocation(t *testing.T) {
	for _, raised := range permutations(orderedFindings()) {
		kept := FirstFindingPerIdentity(raised)
		require.Len(t, kept, 2, "the file is part of the identity, so the override is its own finding")
		byFile := map[string]Vulnerability{}
		for i := range kept {
			byFile[kept[i].FileName] = kept[i]
		}
		require.Equal(t, 3, byFile["main.tf"].Line)
		require.Equal(t, "aws_s3_bucket[b].acl", byFile["main.tf"].SearchKey)
		require.Equal(t, 1, byFile["main_override.tf"].Line)
	}
}

func TestFirstFindingPerIdentity_KeepsTheSameFindingWhateverTheInputOrder(t *testing.T) {
	base := orderedFindings()[0]
	differing := []func(v *Vulnerability){
		func(v *Vulnerability) { v.Remediation = "b" },
		func(v *Vulnerability) { v.VulnerabilityLocation.End.Line = 9 },
		func(v *Vulnerability) {
			v.ModuleAttribution = &ModuleAttribution{ModulePath: []ModulePathHop{{Name: "b"}}}
		},
		func(v *Vulnerability) {
			v.ModuleAttribution = &ModuleAttribution{ModulePath: []ModulePathHop{{Name: "a"}, {Name: "c"}}}
		},
	}
	raised := []Vulnerability{base}
	for _, change := range differing {
		v := base
		change(&v)
		raised = append(raised, v)
	}
	var want *Vulnerability
	for shift := range raised {
		order := append(slices.Clone(raised[shift:]), raised[:shift]...)
		if shift%2 == 1 {
			slices.Reverse(order)
		}
		kept := FirstFindingPerIdentity(order)
		require.Len(t, kept, 1)
		if want == nil {
			want = &kept[0]
			continue
		}
		require.Equal(t, *want, kept[0])
	}
	for i := range raised {
		for j := range raised {
			require.Equal(t, i == j, CompareFindings(&raised[i], &raised[j]) == 0, "%d and %d", i, j)
		}
	}
}

// mutationTable changes one reported field of a finding at a time: every
// field the reports carry except the three the order checks first (file,
// line and search key, covered by orderedFindings) and the per-run
// identifiers the order leaves out on purpose (QueryDuration, ID, ScanID,
// FileID). Two findings that differ in any of these must compare unequal,
// so first-of-identity can never follow arrival order.
func mutationTable() []func(v *Vulnerability) {
	lines := func(lines ...CodeLine) *[]CodeLine { return &lines }
	return []func(v *Vulnerability){
		func(v *Vulnerability) { v.QueryID = "q2" },
		func(v *Vulnerability) { v.LegacyQueryID = "legacy2" },
		func(v *Vulnerability) { v.QueryName = "other" },
		func(v *Vulnerability) { v.QueryURI = "https://docs.datadoghq.com/rule" },
		func(v *Vulnerability) { v.Platform = "Kubernetes" },
		func(v *Vulnerability) { v.Severity = SeverityCritical },
		func(v *Vulnerability) { v.Category = "Encryption" },
		func(v *Vulnerability) { v.CWE = "798" },
		func(v *Vulnerability) { v.Description = "different" },
		func(v *Vulnerability) { v.DescriptionID = "desc-2" },
		func(v *Vulnerability) { v.Experimental = true },
		func(v *Vulnerability) { v.CloudProvider = "aws" },
		func(v *Vulnerability) { v.ResourceType = "aws_s3_bucket_policy" },
		func(v *Vulnerability) { v.ResourceName = "c" },
		func(v *Vulnerability) { v.SearchValue = "value" },
		func(v *Vulnerability) { s := "value"; v.Value = &s },
		func(v *Vulnerability) { v.SearchLine = 5 },
		func(v *Vulnerability) { v.Remediation = "b" },
		func(v *Vulnerability) { v.RemediationType = "replacement" },
		func(v *Vulnerability) { v.RemediationLocation.Start.Line = 2 },
		func(v *Vulnerability) { v.VulnerabilityLocation.End.Line = 9 },
		func(v *Vulnerability) { v.BlockLocation.Start.Line = 2 },
		func(v *Vulnerability) { v.LineWithVulnerability = "other line text" },
		func(v *Vulnerability) { v.ResourceSource = "terraform" },
		func(v *Vulnerability) { v.FileSource = []string{"other.tf"} },
		// null vs [] is a wire difference, so the empty list is its own entry.
		func(v *Vulnerability) { v.FileSource = []string{} },
		func(v *Vulnerability) { v.VulnLines = lines(CodeLine{Position: 1, Line: "x"}) },
		func(v *Vulnerability) {
			v.VulnLines = lines(CodeLine{Position: 1, Line: "x"}, CodeLine{Position: 2, Line: "y"})
		},
		func(v *Vulnerability) { empty := []CodeLine{}; v.VulnLines = &empty },
		// A pointer to a nil slice serializes null, so it is its own entry too.
		func(v *Vulnerability) { nilLines := []CodeLine(nil); v.VulnLines = &nilLines },
		func(v *Vulnerability) { v.Frameworks = []Framework{{Framework: "cis"}} },
		func(v *Vulnerability) { v.Frameworks = []Framework{{Framework: "cis", Requirement: "1.2"}} },
		func(v *Vulnerability) { v.IsSuppressed = true },
		func(v *Vulnerability) { v.SuppressionKind = SuppressionKindInSource },
		func(v *Vulnerability) { v.SuppressionJustification = SuppressionJustificationIgnoreComment },
		func(v *Vulnerability) { v.ModuleCallChain = "stack/main.tf|module.a" },
		func(v *Vulnerability) { v.RenderRoot = "overlays/prod" },
		func(v *Vulnerability) { v.KustomizeResourceID = "apps/Deployment|prod|web" },
		func(v *Vulnerability) { v.DetectedFileName = "modules/app/main.tf" },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{} },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: "stack/main.tf"} },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: "stack/main.tf", LineStart: 2} },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: "stack/main.tf", LineEnd: 3} },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: "stack/main.tf", ColumnStart: 2} },
		func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: "stack/main.tf", ColumnEnd: 3} },
		func(v *Vulnerability) { v.OrderPath = "registry.example.com/org/module/main.tf" },
		func(v *Vulnerability) { v.DetectedLineWithVulnerability = "detected text" },
		func(v *Vulnerability) {
			v.ModuleAttribution = &ModuleAttribution{ModulePath: []ModulePathHop{{Name: "b"}}}
		},
		func(v *Vulnerability) {
			v.ModuleAttribution = &ModuleAttribution{ModulePath: []ModulePathHop{{Name: "a"}, {Name: "c"}}}
		},
	}
}

// A path's separators are part of how a platform names a file, not of where
// the file is: the same logical path must order alike whichever form it was
// detected in, including pairs whose order hinges on a single character.
func TestCompareFindings_NormalizesPathSeparators(t *testing.T) {
	modulePath := func(module, sep string) string {
		return "registry.terraform.io" + sep + "acme" + sep + module + sep + "aws@1.0.0" + sep + "main.tf"
	}
	slashA := modulePath("a", "/")
	slashA0 := modulePath("a0", "/")
	backA := modulePath("a", "\\")
	backA0 := modulePath("a0", "\\")

	a := orderedFindings()[0]
	a.FileName = slashA
	a0 := a
	a0.FileName = slashA0
	aBack := a
	aBack.FileName = backA
	a0Back := a0
	a0Back.FileName = backA0

	// The two forms of one logical path are one ordering key.
	require.Zero(t, CompareFindings(&a, &aBack))
	require.Zero(t, CompareFindings(&a0, &a0Back))

	// The pair's order cannot hinge on the separator: without normalization,
	// the backslash form sorts a0 before a while the slash form sorts a
	// before a0.
	require.Negative(t, CompareFindings(&a, &a0))
	require.Negative(t, CompareFindings(&aBack, &a0Back))
	require.Positive(t, CompareFindings(&a0, &a))
	require.Positive(t, CompareFindings(&a0Back, &aBack))

	// The detected-name tie-break normalizes the same way.
	a.DetectedFileName = backA
	aBack.DetectedFileName = backA
	a0.DetectedFileName = backA0
	a0Back.DetectedFileName = backA0
	require.Zero(t, CompareFindings(&a, &aBack))
	require.Negative(t, CompareFindings(&a, &a0))
}

// CompareFindings must be a total order over every reported field: unequal
// findings compare asymmetrically in both directions, equal findings are
// exactly the same finding, and sorting is idempotent.
func TestCompareFindings_TotalOrderOverReportedFields(t *testing.T) {
	base := orderedFindings()[0]
	raised := []Vulnerability{base}
	for _, change := range mutationTable() {
		v := base
		change(&v)
		raised = append(raised, v)
	}
	for i := range raised {
		require.Zero(t, CompareFindings(&raised[i], &raised[i]), "%d compares equal to itself", i)
		for j := range raised {
			if i == j {
				continue
			}
			forward, backward := CompareFindings(&raised[i], &raised[j]), CompareFindings(&raised[j], &raised[i])
			require.Truef(t, forward < 0 && backward > 0 || forward > 0 && backward < 0,
				"%d and %d must order asymmetrically, got %d and %d", i, j, forward, backward)
		}
	}
	sorted := slices.Clone(raised)
	SortFindings(sorted)
	require.True(t, slices.IsSortedFunc(sorted, func(a, b Vulnerability) int { return CompareFindings(&a, &b) }))
	again := slices.Clone(sorted)
	SortFindings(again)
	require.Equal(t, sorted, again)
}

func TestCreateSummary_FilesOrderDoesNotDependOnInputOrder(t *testing.T) {
	var want []VulnerableFile
	for _, raised := range permutations(orderedFindings()) {
		files := CreateSummary(context.Background(), Counters{}, raised, "scan", nil, "", SCIInfo{}).Queries[0].Files
		got := make([]VulnerableFile, len(files))
		copy(got, files)
		if want == nil {
			want = got
			require.True(t, slices.IsSortedFunc(got, func(a, b VulnerableFile) int {
				if a.FileName != b.FileName {
					return strings.Compare(a.FileName, b.FileName)
				}
				return a.Line - b.Line
			}))
			continue
		}
		require.Equal(t, want, got)
	}
}

func TestFirstFindingPerIdentityRecording_KeepsOccurrencesOfDuplicates(t *testing.T) {
	findings := orderedFindings()
	require.Nil(t, FirstFindingPerIdentity(slices.Clone(findings))[0].ResourceOccurrences)
	var expected []*ResourceOccurrence
	for i := range findings {
		if findings[i].FileName != "main.tf" {
			continue
		}
		o := &ResourceOccurrence{DocumentID: findings[i].SearchKey}
		findings[i].ResourceOccurrences = []*ResourceOccurrence{o}
		expected = append(expected, o)
	}
	for _, raised := range permutations(findings) {
		kept := FirstFindingPerIdentityRecording(raised)
		require.Len(t, kept, 2)
		byFile := map[string]Vulnerability{}
		for i := range kept {
			byFile[kept[i].FileName] = kept[i]
		}
		require.ElementsMatch(t, expected, byFile["main.tf"].ResourceOccurrences)
		require.Empty(t, byFile["main_override.tf"].ResourceOccurrences)
	}

	first := findings[0]
	first.ResourceOccurrences = expected[:1]
	same := []Vulnerability{first, first}
	require.Equal(t, expected[:1], FirstFindingPerIdentityRecording(same)[0].ResourceOccurrences)

	// Module layers can carry different canonical declaration instances
	// even when their SARIF identity is the same.
	second := first
	second.FileID += "\x00layer"
	second.ResourceOccurrences = expected[1:2]
	require.ElementsMatch(t, expected[:2], FirstFindingPerIdentityRecording([]Vulnerability{first, second})[0].ResourceOccurrences)

	subject := Vulnerability{
		Platform: "Kubernetes", QueryID: "q", ResourceType: "ServiceAccount", ResourceName: "shared",
		RenderRoot: "app", KustomizeResourceID: "/ServiceAccount||shared",
	}
	a, b, c := subject, subject, subject
	a.FileID, a.FileName, a.Line, a.KustomizeWriterRank = "doc-1", "patch.yaml", 10, 1
	b.FileID, b.FileName, b.Line = "doc-1", "a.yaml", 2
	c.FileID, c.FileName, c.Line = "doc-2", "b.yaml", 5
	a.ResourceOccurrences = []*ResourceOccurrence{{DocumentID: "a"}}
	b.ResourceOccurrences = []*ResourceOccurrence{{DocumentID: "b"}}
	c.ResourceOccurrences = []*ResourceOccurrence{{DocumentID: "c"}}
	for _, raised := range everyPermutation([]Vulnerability{a, b, c}) {
		kept := FirstFindingPerIdentityRecording(raised)
		require.Len(t, kept, 1)
		require.Equal(t, "doc-2", kept[0].FileID)
		require.ElementsMatch(t, []*ResourceOccurrence{
			a.ResourceOccurrences[0], b.ResourceOccurrences[0], c.ResourceOccurrences[0],
		}, kept[0].ResourceOccurrences)
	}
}

func TestRenderedFindingOrder(t *testing.T) {
	a := Vulnerability{FileName: "base/deploy.yaml", Line: 9, QueryID: "q", Platform: "Kubernetes", ResourceType: "Deployment", ResourceName: "web", RenderRoot: "overlays/a", KustomizeResourceID: "apps/Deployment||web"}
	b := a
	b.RenderRoot = "overlays/b"
	require.Equal(t, FirstFindingPerIdentity([]Vulnerability{a, b}), FirstFindingPerIdentity([]Vulnerability{b, a}))
}
