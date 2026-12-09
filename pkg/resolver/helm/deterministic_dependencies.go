package helm

import (
	"slices"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

// rewriteEnabledTemplates lets Helm select the active dependencies on a copy.
// The install still receives the original graph, including the original names
// and template positions used to seed rewrites and attribute findings.
func rewriteEnabledTemplates(ch *chart.Chart, vals chartutil.Values, expansion *int) bool {
	if ch.Metadata.Dependencies == nil {
		return makeDeterministic(ch, expansion, nil)
	}
	selection := copyDependencyGraph(ch)
	if err := chartutil.ProcessDependenciesWithMerge(selection, vals); err != nil {
		// The real install will report the dependency error.
		return false
	}
	enabled := make(map[*chart.File]struct{})
	collectEnabledTemplates(selection, enabled)
	return makeDeterministic(ch, expansion, enabled)
}

func copyDependencyGraph(ch *chart.Chart) *chart.Chart {
	metadata := *ch.Metadata
	metadata.Dependencies = slices.Clone(metadata.Dependencies)
	for i, dep := range metadata.Dependencies {
		if dep != nil {
			copied := *dep
			metadata.Dependencies[i] = &copied
		}
	}
	// Helm coalesces copies of Values. It can rename charts, replace
	// dependency lists and update each declaration while selecting them.
	copied := &chart.Chart{Metadata: &metadata, Values: ch.Values, Templates: ch.Templates}
	for _, child := range ch.Dependencies() {
		copied.AddDependency(copyDependencyGraph(child))
	}
	return copied
}

func collectEnabledTemplates(ch *chart.Chart, enabled map[*chart.File]struct{}) {
	for _, file := range ch.Templates {
		enabled[file] = struct{}{}
	}
	for _, child := range ch.Dependencies() {
		collectEnabledTemplates(child, enabled)
	}
}
