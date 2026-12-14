package kustomize

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

// valuesMergeReplace and valuesMergeMerge are the valuesMerge options Kustomize
// reads besides the default, override.
const (
	valuesMergeReplace = "replace"
	valuesMergeMerge   = "merge"
)

// helmGeneratorKind is the Generator.Kind of an object a helmCharts entry makes.
const helmGeneratorKind = "HelmChart"

// inflatedFilePrefix starts the name of the file the manifest of a chart is
// served as. The file does not exist on disk: a kustomization that lists a
// real file of that name is refused.
const inflatedFilePrefix = ".dd-iac-helm-"

// inflatedChart is one helmCharts entry, rendered.
type inflatedChart struct {
	name     string
	manifest []byte
}

// inflatedKustomization is a kustomization whose helmCharts were rendered: the
// bytes Kustomize reads in its place, with each chart listed as a resource.
type inflatedKustomization struct {
	served []byte
	charts []inflatedChart
}

// inflatedFile is where an object of a virtual manifest comes from.
type inflatedFile struct {
	kustomization, chart string
}

// inflate returns what Kustomize reads for the kustomization at abs, whose
// original bytes are content: content itself unless it lists helmCharts.
// Kustomize would run `helm template` for each; the scanner never executes a
// binary or reaches a network from repository configuration. A chart that is
// vendored (at its chart home, as Kustomize looks for it before pulling) is
// rendered in process by the scanner's Helm renderer, its values being the
// entry's; one that is not, or that fails to render, fails the render.
func (a *adapter) inflate(abs string, content []byte) ([]byte, error) {
	k, ok := a.cache.kustomization(abs)
	if !ok || len(k.HelmCharts) == 0 {
		return content, nil
	}
	dirs := a.loaded[abs]
	if len(dirs) != 1 {
		a.refuse(ReasonValidation)
		return nil, errRefused
	}
	inflated, ok := a.cache.inflatedKustomization(abs)
	if !ok {
		var err error
		if inflated, err = a.inflateCharts(k, dirs[0]); err != nil {
			return nil, err
		}
		a.cache.setInflated(abs, inflated)
	}
	if err := a.serveInflated(abs, dirs[0], inflated); err != nil {
		return nil, err
	}
	return inflated.served, nil
}

// serveInflated makes the manifests of inflated readable, as files of dir.
func (a *adapter) serveInflated(abs, dir string, inflated *inflatedKustomization) error {
	for i, chart := range inflated.charts {
		_, virtual, ok := a.resolveBoth(filepath.Join(dir, inflatedFileName(i)))
		if !ok {
			a.refuse(ReasonValidation)
			return errRefused
		}
		if _, _, _, exists := a.statAt(virtual); exists {
			a.refuse(ReasonValidation)
			return errRefused
		}
		if a.virtual == nil {
			a.virtual = map[string][]byte{}
		}
		a.virtual[virtual] = chart.manifest
		a.cache.setInflatedFile(virtual, inflatedFile{kustomization: abs, chart: chart.name})
	}
	return nil
}

func inflatedFileName(i int) string { return fmt.Sprintf("%s%d.yaml", inflatedFilePrefix, i) }

// inflateCharts renders the helmCharts of k, which Kustomize loads from dir.
func (a *adapter) inflateCharts(k *types.Kustomization, dir string) (*inflatedKustomization, error) {
	chartHome := types.HelmDefaultHome
	if k.HelmGlobals != nil && k.HelmGlobals.ChartHome != "" {
		chartHome = k.HelmGlobals.ChartHome
	}
	out := &inflatedKustomization{}
	served := *k
	served.HelmCharts, served.HelmGlobals = nil, nil
	served.Resources = append([]string(nil), k.Resources...)
	for i := range k.HelmCharts {
		c := &k.HelmCharts[i]
		manifest, err := a.inflateChart(c, dir, chartHome)
		if err != nil {
			return nil, err
		}
		out.charts = append(out.charts, inflatedChart{name: c.Name, manifest: manifest})
		served.Resources = append(served.Resources, inflatedFileName(i))
	}
	content, err := yaml.Marshal(&served)
	if err != nil {
		a.refuse(ReasonRenderError)
		return nil, errRefused
	}
	out.served = content
	return out, nil
}

// inflateChart renders one helmCharts entry as `helm template` would from the
// chart Kustomize finds at chartHome/name, or chartHome/name-version/name when
// it pulls a versioned chart from a repository.
func (a *adapter) inflateChart(c *types.HelmChart, dir, chartHome string) ([]byte, error) {
	home := filepath.Join(dir, chartHome)
	if c.Version != "" && c.Repo != "" {
		home = filepath.Join(home, c.Name+"-"+c.Version)
	}
	lookup, _, info, ok := a.statAt(filepath.Join(home, c.Name))
	if !ok || !info.IsDir() {
		// Kustomize would pull the chart: with a helm binary, from a repository.
		a.refuse(ReasonValidation)
		return nil, errRefused
	}
	values, err := a.chartValues(c, dir, home)
	if err != nil {
		return nil, err
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	manifest, err := helm.NewResolver(a.fsys).Inflate(ctx, lookup, &helm.Inflation{
		ReleaseName: c.ReleaseName, Namespace: c.Namespace, Values: values,
		KubeVersion: c.KubeVersion, APIVersions: c.ApiVersions,
		IncludeCRDs: c.IncludeCRDs, SkipHooks: c.SkipHooks,
	})
	if err != nil {
		a.refuse(ReasonRenderError)
		return nil, errRefused
	}
	return manifest, nil
}

// chartValues returns the values an entry lays over the chart's own, as
// Kustomize builds the values file it passes to helm: valuesInline merged with
// valuesFile (or the chart's values.yaml) as valuesMerge says, then the
// additionalValuesFiles over it.
func (a *adapter) chartValues(c *types.HelmChart, dir, home string) (map[string]any, error) {
	file, explicit := filepath.Join(home, c.Name, "values.yaml"), c.ValuesFile != ""
	if explicit {
		file = filepath.Join(dir, c.ValuesFile)
	}
	values, found, err := a.valuesFile(file)
	if err != nil || (explicit && !found) {
		a.refuse(ReasonRenderError)
		return nil, errRefused
	}
	if len(c.ValuesInline) > 0 {
		switch c.ValuesMerge {
		case valuesMergeReplace:
			values = c.ValuesInline
		case valuesMergeMerge:
			values = mergeValues(c.ValuesInline, values)
		default:
			values = mergeValues(values, c.ValuesInline)
		}
	}
	for _, extra := range c.AdditionalValuesFiles {
		more, found, err := a.valuesFile(filepath.Join(dir, extra))
		if err != nil || !found {
			a.refuse(ReasonRenderError)
			return nil, errRefused
		}
		values = mergeValues(values, more)
	}
	return values, nil
}

// valuesFile reads and decodes a values file through the confined, bounded
// reader; the file is not recorded as read, as it is no manifest. found is false for a file that does not exist.
func (a *adapter) valuesFile(p string) (values map[string]any, found bool, err error) {
	lookup, abs, ok := a.resolveBoth(p)
	if !ok {
		a.refuse(ReasonValidation)
		return nil, false, errRefused
	}
	content, err := a.loadForPlan(abs, lookup)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		a.refuse(ReasonValidation)
		return nil, false, errRefused
	}
	values = map[string]any{}
	if err := yaml.Unmarshal(content, &values); err != nil {
		return nil, true, errRefused
	}
	return values, true, nil
}

// mergeValues lays over on base, as Helm lays values files: maps merge key by
// key, anything else in over replaces. Neither argument is modified.
func mergeValues(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if next, ok := v.(map[string]any); ok {
			if prev, ok := out[k].(map[string]any); ok {
				out[k] = mergeValues(prev, next)
				continue
			}
		}
		out[k] = v
	}
	return out
}
