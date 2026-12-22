package kustomize

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/types"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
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
	unique   bool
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
	// unique is set when no other entry of the kustomization is for a chart of
	// the same name: only then does the name say which entry made an object.
	unique bool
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
	inherited, err := a.inheritedNamespace(abs, k)
	if err != nil {
		return nil, err
	}
	// What an entry renders depends on where the kustomization is loaded from
	// and on the namespace it inherits, so the cache is keyed by both.
	key := strings.Join([]string{abs, dirs[0], inherited}, "\x00")
	inflated, ok := a.cache.inflatedKustomization(key)
	if !ok {
		if inflated, err = a.inflateCharts(k, dirs[0], inherited); err != nil {
			return nil, err
		}
		a.cache.setInflated(key, inflated)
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
		if served, ok := a.virtual[virtual]; ok && bytes.Equal(served, chart.manifest) {
			// A base loaded twice serves its manifests twice.
			continue
		}
		if _, _, _, exists := a.statAt(virtual); exists {
			a.refuse(ReasonValidation)
			return errRefused
		}
		if a.virtual == nil {
			a.virtual = map[string][]byte{}
		}
		a.virtual[virtual] = chart.manifest
		a.cache.setInflatedFile(virtual, inflatedFile{kustomization: abs, chart: chart.name, unique: chart.unique})
	}
	return nil
}

func inflatedFileName(i int) string { return fmt.Sprintf("%s%d.yaml", inflatedFilePrefix, i) }

// inflateCharts renders the helmCharts of k, which Kustomize loads from dir.
func (a *adapter) inflateCharts(k *types.Kustomization, dir, inherited string) (*inflatedKustomization, error) {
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
		// The render's deadline ends the work of a render that was abandoned.
		if a.ctx != nil && a.ctx.Err() != nil {
			a.refuse(ReasonTimeout)
			return nil, errRefused
		}
		manifest, err := a.inflateChart(c, dir, chartHome, a.chartNamespace(c, k, inherited))
		if err != nil {
			return nil, err
		}
		out.charts = append(out.charts, inflatedChart{name: c.Name, manifest: manifest,
			unique: countChartsNamed(k, c.Name) == 1})
		served.Resources = append(served.Resources, inflatedFileName(i))
	}
	if a.mergesIntoCharts(k, out.charts) {
		a.refuse(ReasonRenderError)
		return nil, errRefused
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
func (a *adapter) inflateChart(c *types.HelmChart, dir, chartHome, namespace string) ([]byte, error) {
	home := filepath.Join(dir, chartHome)
	if c.Version != "" && c.Repo != "" {
		home = filepath.Join(home, c.Name+"-"+c.Version)
	}
	lookup, _, info, ok := a.statAt(filepath.Join(home, c.Name))
	if !ok || !info.IsDir() {
		// Kustomize would pull the chart: with a helm binary, from a repository.
		// Without one there is nothing to pull: the chart is missing.
		if c.Repo != "" {
			a.refuse(ReasonRemote)
		} else {
			a.refuse(ReasonMissingFile)
		}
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
	manifest, err := helm.NewResolver(confinedFS{a: a, root: lookup}).Inflate(ctx, lookup, &helm.Inflation{
		ReleaseName: c.ReleaseName, Namespace: namespace, Values: values,
		KubeVersion: c.KubeVersion, APIVersions: c.ApiVersions,
		IncludeCRDs: c.IncludeCRDs, SkipHooks: c.SkipHooks,
	})
	if err == nil {
		manifest, err = markHelmGenerated(manifest)
	}
	if err != nil {
		a.refuse(ReasonRenderError)
		return nil, errRefused
	}
	return manifest, nil
}

// markHelmGenerated marks every object of a manifest as made by Helm, as
// Kustomize does, so that its namespace transformer leaves them to Helm: an
// object keeps the namespace its template gave it.
func markHelmGenerated(manifest []byte) ([]byte, error) {
	// Lists are expanded first, as Kustomize does: only their items survive it.
	resources, err := resourceFactory.SliceFromBytes(manifest)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, r := range resources {
		if err := r.PipeE(kyaml.SetAnnotation(konfig.HelmGeneratedAnnotation, "true")); err != nil {
			return nil, err
		}
		content, err := r.AsYAML()
		if err != nil {
			return nil, err
		}
		out.WriteString("---\n")
		out.Write(content)
	}
	return out.Bytes(), nil
}

// chartNamespace is the namespace Kustomize hands helm for an entry: its own,
// else its kustomization's, else the one the kustomization inherits.
func (a *adapter) chartNamespace(c *types.HelmChart, k *types.Kustomization, inherited string) string {
	return cmp.Or(c.Namespace, k.Namespace, inherited)
}

// inheritedNamespace returns the namespace the kustomization at abs inherits
// from the kustomizations that load it, as Kustomize propagates it to the
// charts of a base: the nearest namespace set above it, from the render root
// down. Only kustomizations with an entry that sets no namespace need it; one
// reached with several namespaces fails the render.
func (a *adapter) inheritedNamespace(abs string, k *types.Kustomization) (string, error) {
	if k.Namespace != "" || !slices.ContainsFunc(k.HelmCharts, func(c types.HelmChart) bool { return c.Namespace == "" }) {
		return "", nil
	}
	if a.inherited == nil {
		a.walkNamespaces()
	}
	if a.ambiguous[abs] {
		a.refuse(ReasonValidation)
		return "", errRefused
	}
	return a.inherited[abs], nil
}

// walkNamespaces records, for each kustomization the root loads through
// resources, bases and components, the namespace it inherits.
func (a *adapter) walkNamespaces() {
	a.inherited, a.ambiguous = map[string]string{}, map[string]bool{}
	type node struct{ dir, inherited string }
	queue := []node{{dir: a.rootDir}}
	visited := map[string]bool{}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		// Kustomize resolves a link to a directory before it follows the relative
		// entries below it; a link to a file keeps the directory it was loaded from.
		dir, ok := a.resolve(n.dir)
		if !ok {
			continue
		}
		n.dir = dir
		abs, k, ok := a.kustomizationIn(n.dir)
		if !ok {
			continue
		}
		// A kustomization reached under another namespace is walked again: what
		// it loads inherits that one too, and each load path is its own build.
		if prior, seen := a.inherited[abs]; seen && prior != n.inherited {
			a.ambiguous[abs] = true
		}
		// Relative entries resolve from the directory a kustomization is loaded from,
		// which differs for two links to one file.
		if key := strings.Join([]string{abs, n.dir, n.inherited}, "\x00"); visited[key] {
			continue
		} else {
			visited[key] = true
		}
		if _, seen := a.inherited[abs]; !seen {
			a.inherited[abs] = n.inherited
		}
		for _, dep := range refsOf(k).dependencies {
			if isPlainLocalPath(dep) {
				queue = append(queue, node{dir: filepath.Join(n.dir, dep), inherited: cmp.Or(k.Namespace, n.inherited)})
			}
		}
	}
}

// kustomizationIn returns the kustomization file of dir, when it has one that
// decodes.
func (a *adapter) kustomizationIn(dir string) (string, *types.Kustomization, bool) {
	for _, name := range KustomizationFileNames {
		lookup, abs, ok := a.resolveBoth(filepath.Join(dir, name))
		if !ok {
			continue
		}
		if _, err := a.load(abs, lookup, true); err != nil {
			continue
		}
		if k, ok := a.cache.kustomization(abs); ok {
			return abs, k, true
		}
	}
	return "", nil, false
}

// chartValues returns the values an entry lays over the chart's own, as
// Kustomize builds the values file it passes to helm: valuesInline merged with
// valuesFile (or the chart's values.yaml) as valuesMerge says, then the
// additionalValuesFiles over it.
func (a *adapter) chartValues(c *types.HelmChart, dir, home string) (map[string]any, error) {
	values := c.ValuesInline
	if c.ValuesMerge != valuesMergeReplace || len(values) == 0 {
		// Kustomize ignores the values file when replacing it with inline values.
		file, explicit := filepath.Join(home, c.Name, "values.yaml"), c.ValuesFile != ""
		if explicit {
			file = filepath.Join(dir, c.ValuesFile)
		}
		fileValues, found, err := a.valuesFile(file)
		if err != nil || (explicit && !found) {
			a.refuse(ReasonRenderError)
			return nil, errRefused
		}
		switch {
		case len(c.ValuesInline) == 0:
			values = fileValues
		case c.ValuesMerge == valuesMergeMerge:
			values = mergeValues(c.ValuesInline, fileValues)
		default:
			values = mergeValues(fileValues, c.ValuesInline)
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

func countChartsNamed(k *types.Kustomization, name string) int {
	n := 0
	for i := range k.HelmCharts {
		if k.HelmCharts[i].Name == name {
			n++
		}
	}
	return n
}

// mergesIntoCharts reports whether a generator of k merges into or replaces an
// object a chart makes. Kustomize runs the generators before it inflates, so
// it finds no such object and fails the build; the scanner builds nothing it
// would not.
func (a *adapter) mergesIntoCharts(k *types.Kustomization, charts []inflatedChart) bool {
	changes := func(behavior string) bool { return behavior == valuesMergeMerge || behavior == valuesMergeReplace }
	key := func(kind, namespace, name string) string {
		return kind + "/" + cmp.Or(namespace, "default") + "/" + name
	}
	var wanted []string
	for i := range k.ConfigMapGenerator {
		if g := &k.ConfigMapGenerator[i]; changes(g.Behavior) {
			wanted = append(wanted, key("ConfigMap", g.Namespace, g.Name))
		}
	}
	for i := range k.SecretGenerator {
		if g := &k.SecretGenerator[i]; changes(g.Behavior) {
			wanted = append(wanted, key("Secret", g.Namespace, g.Name))
		}
	}
	if len(wanted) == 0 {
		return false
	}
	for _, chart := range charts {
		resources, err := resourceFactory.SliceFromBytes(chart.manifest)
		if err != nil {
			return true
		}
		for _, r := range resources {
			if slices.Contains(wanted, key(r.GetKind(), r.GetNamespace(), r.GetName())) {
				return true
			}
		}
	}
	return false
}
