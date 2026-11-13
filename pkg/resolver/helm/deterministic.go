package helm

import (
	"bytes"
	"slices"
	"strings"

	"helm.sh/helm/v3/pkg/chart"
)

// Helm loads sibling charts from a map. Order them before numbering templates
// so hashes of included templates receive the same stamps on each render.
func sortChartDependencies(ch *chart.Chart) {
	dependencies := ch.Dependencies()
	if len(dependencies) > 1 {
		aliases := make(map[*chart.Chart]string, len(dependencies))
		for _, dep := range dependencies {
			aliases[dep] = chartDependencyAlias(dep, ch.Metadata.Dependencies)
		}
		var unpackedDirs map[*chart.Chart]string
		slices.SortFunc(dependencies, func(a, b *chart.Chart) int {
			if order := strings.Compare(a.Name(), b.Name()); order != 0 {
				return order
			}
			if order := strings.Compare(aliases[a], aliases[b]); order != 0 {
				return order
			}
			if order := strings.Compare(a.Metadata.Version, b.Metadata.Version); order != 0 {
				return order
			}
			// The same chart version can appear in more than one archive or directory.
			if order := slices.CompareFunc(a.Raw, b.Raw, func(x, y *chart.File) int {
				if order := strings.Compare(x.Name, y.Name); order != 0 {
					return order
				}
				return bytes.Compare(x.Data, y.Data)
			}); order != 0 {
				return order
			}
			// Identical copies can report findings at different paths.
			if unpackedDirs == nil {
				unpackedDirs = unpackedDependencyDirs(ch)
			}
			return strings.Compare(unpackedDirs[a], unpackedDirs[b])
		})
		ch.SetDependencies(dependencies...)
	}
	for _, dep := range dependencies {
		sortChartDependencies(dep)
	}
}

// Helm applies aliases during install. Before install a loaded chart can
// satisfy multiple declarations, so use the first alias in lexical order.
func chartDependencyAlias(dep *chart.Chart, declarations []*chart.Dependency) string {
	var alias string
	for _, declaration := range declarations {
		if declaration == nil || declaration.Name != dep.Name() || !versionMatches(declaration.Version, dep.Metadata.Version) {
			continue
		}
		if declaration.Alias == "" {
			return ""
		}
		if alias == "" || declaration.Alias < alias {
			alias = declaration.Alias
		}
	}
	return alias
}
