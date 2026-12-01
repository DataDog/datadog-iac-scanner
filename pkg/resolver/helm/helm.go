package helm

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/helminstall"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
)

// credit: https://github.com/helm/helm

// Fixed dry-run cluster version for Helm scan rendering.
const defaultDryRunKubeVersion = "v1.30.0"

// Search bounds when the default does not satisfy a chart's kubeVersion.
const (
	maxCandidateMinor = 40
	minCandidateMinor = 0
	maxCandidatePatch = 30

	crdDirPrefix = "crds/"
	extYAML      = ".yaml"
	extYML       = ".yml"
	extJSON      = ".json"
	crdDirName   = "crds"
)

var (
	kubeVersionOnce   sync.Once
	cachedKubeVersion *chartutil.KubeVersion
)

// filesystem returns the resolver's scan FS, defaulting to the real disk.
func (r *Resolver) filesystem() vfs.FS {
	if r.fsys != nil {
		return r.fsys
	}
	return vfs.Default()
}

func dryRunKubeVersion() *chartutil.KubeVersion {
	kubeVersionOnce.Do(func() {
		cachedKubeVersion, _ = chartutil.ParseKubeVersion(defaultDryRunKubeVersion)
	})
	return cachedKubeVersion
}

// resolveChartKubeVersion returns a version satisfying constraint; unsatisfiable
// means nothing in range satisfies it (caller should drop the constraint).
func resolveChartKubeVersion(constraint string) (kv *chartutil.KubeVersion, unsatisfiable bool) {
	def := dryRunKubeVersion()
	if constraint == "" || chartutil.IsCompatibleRange(constraint, def.Version) {
		return def, false
	}
	defMinor, _ := strconv.Atoi(def.Minor)
	// Walk minors outward from the default, probing all patch levels per minor.
	minors := []int{defMinor}
	for d := 1; d <= maxCandidateMinor+1; d++ {
		for _, minor := range minors {
			if minor < minCandidateMinor || minor > maxCandidateMinor {
				continue
			}
			for patch := 0; patch <= maxCandidatePatch; patch++ {
				candidate := fmt.Sprintf("v1.%d.%d", minor, patch)
				if candidate == def.Version {
					continue // already checked at the top
				}
				if chartutil.IsCompatibleRange(constraint, candidate) {
					if kv, err := chartutil.ParseKubeVersion(candidate); err == nil {
						return kv, false
					}
				}
			}
		}
		minors = []int{defMinor - d, defMinor + d}
	}
	return def, true
}

func chartKubeVersionConstraint(ch *chart.Chart) string {
	if ch == nil || ch.Metadata == nil {
		return ""
	}
	return ch.Metadata.KubeVersion
}

// renderRequest is one installation of a chart to render: its release name,
// namespace and values, with the templates rewritten to level.
type renderRequest struct {
	install *helminstall.Installation
	level   rewriteLevel
	// rewrote, when set, receives what rewriting the templates did.
	rewrote *rewriteSummary
}

// unknownNamespace is the release namespace of an installation no descriptor
// gives one.
const unknownNamespace = "dd-namespace"

// releaseSentinel stands for a release name Helm would reject, as one holding
// a placeholder, during the render; the rendered manifest gets the name back.
const releaseSentinel = "ddscan-release-sentinel"

// runInstall renders the chart at chartPath. With attach false no dependency
// is attached from outside charts/. The locator is returned with a render
// error too, which says whether any was.
//
// nolint:gocritic
func runInstall(ctx context.Context, chartPath string, fsys vfs.FS, index *chartIndex, attach bool, client *action.Install,
	req renderRequest, marks *invocationMarks) (*release.Release, *chart.Chart, stampedSources, []string, *fileLocator, error) {
	contextLogger := logger.FromContext(ctx)
	defer logger.SilenceStdLog()()

	contextLogger.Debug().Msgf("Starting helm install process for chart path: %s", chartPath)

	// Check chart dependencies to make sure all are present in /charts
	contextLogger.Debug().Msgf("Loading chart from path: '%s'", chartPath)
	chartRequested, err := loadChart(ctx, fsys, chartPath, index.loadedFiles())
	if err != nil {
		return nil, nil, nil, []string{}, nil, err
	}
	var locator *fileLocator
	if attach {
		locator = attachMissingDependencies(ctx, fsys, index, chartRequested, chartPath)
	} else {
		locator = locateDependencies(ctx, fsys, chartRequested, chartPath)
	}
	vals := installationValues(ctx, fsys, chartRequested, req.install)
	contextLogger.Debug().Msgf("Merged helm values successfully, values count: %d", len(vals))

	// Set KubeVersion; clear the constraint only when unsatisfiable.
	kubeVersion, dropConstraint := resolveChartKubeVersion(chartKubeVersionConstraint(chartRequested))
	client.KubeVersion = kubeVersion
	if dropConstraint && chartRequested.Metadata != nil {
		chartRequested.Metadata.KubeVersion = ""
	}

	excluded := getExcluded(ctx, chartRequested, chartPath)

	sources := setID(chartRequested, marks)
	// The sources findings are located in are the templates as written: they
	// are rewritten once stamped.
	known := knownRootValues(chartRequested.Values, vals, req.install.ReplaceChartValues)
	rewrote := rewriteChartWithValues(chartRequested, req.level, known)
	if req.rewrote != nil {
		*req.rewrote = rewrote
	}

	if instErr := checkIfInstallable(chartRequested); instErr != nil {
		return nil, nil, nil, []string{}, locator, instErr
	}
	contextLogger.Debug().Msg("Chart installability check passed")

	helmRelease, err := executeInstall(ctx, client, chartRequested, vals, req.install)
	if err != nil {
		return nil, nil, nil, []string{}, locator, err
	}

	contextLogger.Debug().Msgf("Successfully rendered helm chart '%s', manifest length: %d bytes",
		chartRequested.Metadata.Name, len(helmRelease.Manifest))
	return helmRelease, chartRequested, sources, excluded, locator, nil
}

// executeInstall runs Helm's client.Run for inst and attaches non-test hooks
// and placeholder release names.
func executeInstall(
	ctx context.Context, client *action.Install, ch *chart.Chart,
	vals map[string]interface{}, inst *helminstall.Installation,
) (*release.Release, error) {
	contextLogger := logger.FromContext(ctx)
	client.Namespace = inst.Namespace
	if client.Namespace == "" {
		client.Namespace = unknownNamespace
	}
	client.ReleaseName = inst.Release
	if chartutil.ValidateReleaseName(client.ReleaseName) != nil {
		client.ReleaseName = releaseSentinel
	}
	contextLogger.Debug().Msgf("Running helm chart with namespace: '%s', release name: '%s'", client.Namespace, inst.Release)
	helmRelease, err := client.Run(ch, vals)
	if err != nil {
		return nil, err
	}
	helmRelease.Manifest = withHooks(helmRelease)
	if client.ReleaseName != inst.Release {
		helmRelease.Manifest = strings.ReplaceAll(helmRelease.Manifest, releaseSentinel, inst.Release)
	}
	return helmRelease, nil
}

// preparedChart holds a chart loaded, stamped, marked, and rewritten once so
// multiple installations of the same chart can render from lightweight clones
// without re-reading disk, re-stamping, or re-parsing templates.
type preparedChart struct {
	chart    *chart.Chart
	sources  stampedSources
	excluded []string
	locator  *fileLocator
	rewrote  rewriteSummary
	kubeVer  *chartutil.KubeVersion
	idMaps   map[string]map[int]interface{}
}

// prepareChart loads, attaches dependencies, stamps, and rewrites chartPath
// once for rendering installations at rewritePlaceholders.
func prepareChart(ctx context.Context, fsys vfs.FS, index *chartIndex, chartPath string,
	instVals []map[string]interface{}, anyReplace bool) (*preparedChart, error) {
	defer logger.SilenceStdLog()()
	ch, err := loadChart(ctx, fsys, chartPath, index.loadedFiles())
	if err != nil {
		return nil, err
	}
	locator := attachMissingDependencies(ctx, fsys, index, ch, chartPath)
	if err := checkIfInstallable(ch); err != nil {
		return nil, err
	}
	kubeVersion, dropConstraint := resolveChartKubeVersion(chartKubeVersionConstraint(ch))
	if dropConstraint && ch.Metadata != nil {
		ch.Metadata.KubeVersion = ""
	}
	excluded := getExcluded(ctx, ch, chartPath)
	marks := newInvocationMarks()
	sources := setID(ch, marks)
	known := commonKnownRootValues(ch.Values, instVals, anyReplace)
	rewrote := rewriteChartWithValues(ch, rewritePlaceholders, known)
	return &preparedChart{
		chart:    ch,
		sources:  sources,
		excluded: excluded,
		locator:  locator,
		rewrote:  rewrote,
		kubeVer:  kubeVersion,
		idMaps:   map[string]map[int]interface{}{},
	}, nil
}

// cloneChartForRender copies the mutable chart shell (Metadata, Values, and
// dependency slice) while sharing the immutable Templates, Files, Raw, and
// Schema slices so stampedSources and fileLocator pointers remain valid.
func cloneChartForRender(ch *chart.Chart) *chart.Chart {
	if ch == nil {
		return nil
	}
	cp := *ch
	if ch.Metadata != nil {
		md := *ch.Metadata
		if len(ch.Metadata.Dependencies) > 0 {
			md.Dependencies = make([]*chart.Dependency, len(ch.Metadata.Dependencies))
			for i, d := range ch.Metadata.Dependencies {
				if d != nil {
					dc := *d
					md.Dependencies[i] = &dc
				}
			}
		}
		cp.Metadata = &md
	}
	cp.Values = cloneValueMap(ch.Values)
	deps := ch.Dependencies()
	if len(deps) > 0 {
		clonedDeps := make([]*chart.Chart, len(deps))
		for i, dep := range deps {
			clonedDeps[i] = cloneChartForRender(dep)
		}
		cp.SetDependencies(clonedDeps...)
	}
	return &cp
}

func cloneValueMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		return cloneValueMap(x)
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = cloneValue(e)
		}
		return out
	default:
		return v
	}
}

// knownRootValues returns the non-nil root values present for one installation.
func knownRootValues(chartVals, instVals map[string]interface{}, replace bool) map[string]interface{} {
	if replace {
		return instVals
	}
	if len(instVals) == 0 {
		return chartVals
	}
	return helminstall.MergeValues(chartVals, instVals)
}

// commonKnownRootValues returns the subset of root values guaranteed present
// and non-nil across every installation in instVals.
func commonKnownRootValues(chartVals map[string]interface{}, instVals []map[string]interface{}, anyReplace bool) map[string]interface{} {
	if len(instVals) == 0 {
		if anyReplace {
			return nil
		}
		return chartVals
	}
	if len(instVals) == 1 {
		return knownRootValues(chartVals, instVals[0], anyReplace)
	}
	var common map[string]interface{}
	if !anyReplace {
		common = cloneNonNilMap(chartVals)
	}
	for i, vals := range instVals {
		merged := vals
		if !anyReplace {
			merged = helminstall.MergeValues(chartVals, vals)
		}
		if i == 0 && anyReplace {
			common = cloneNonNilMap(merged)
			continue
		}
		common = intersectNonNilMaps(common, merged)
		if len(common) == 0 {
			return nil
		}
	}
	return common
}

func cloneNonNilMap(m map[string]interface{}) map[string]interface{} {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if v == nil {
			continue
		}
		if sub, ok := v.(map[string]interface{}); ok {
			out[k] = cloneNonNilMap(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

func intersectNonNilMaps(a, b map[string]interface{}) map[string]interface{} {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	out := make(map[string]interface{}, min(len(a), len(b)))
	for k, av := range a {
		bv, ok := b[k]
		if !ok || av == nil || bv == nil {
			continue
		}
		am, aMap := av.(map[string]interface{})
		bm, bMap := bv.(map[string]interface{})
		if aMap && bMap {
			if sub := intersectNonNilMaps(am, bm); len(sub) > 0 {
				out[k] = sub
			}
			continue
		}
		if aMap != bMap {
			continue
		}
		// Keep empty string if either installation has empty string so required()
		// still rewrites it.
		if as, ok := av.(string); ok && as == "" {
			out[k] = ""
		} else if bs, ok := bv.(string); ok && bs == "" {
			out[k] = ""
		} else {
			out[k] = av
		}
	}
	return out
}

// withHooks returns the manifest of rel with its hooks, as helm template
// prints them: a hook, as a migration job, is deployed like any resource.
// Test hooks are not: only helm test creates them.
func withHooks(rel *release.Release) string {
	var hooks []*release.Hook
	for _, h := range rel.Hooks {
		if h == nil || onlyTestHook(h) {
			continue
		}
		hooks = append(hooks, h)
	}
	if len(hooks) == 0 {
		return rel.Manifest
	}
	if len(hooks) > 1 {
		slices.SortStableFunc(hooks, func(a, b *release.Hook) int {
			return cmp.Or(
				cmp.Compare(a.Path, b.Path),
				cmp.Compare(a.Name, b.Name),
				cmp.Compare(a.Manifest, b.Manifest),
			)
		})
	}
	var b strings.Builder
	b.Grow(len(rel.Manifest) + len(hooks)*256)
	b.WriteString(rel.Manifest)
	for _, h := range hooks {
		fmt.Fprintf(&b, "---\n# Source: %s\n%s\n", h.Path, h.Manifest)
	}
	return b.String()
}

func onlyTestHook(h *release.Hook) bool {
	for _, e := range h.Events {
		if e != release.HookTest {
			return false
		}
	}
	return len(h.Events) > 0
}

// installationValues returns the values an installation gives the chart: its
// layers, then the test and lint values filling what they leave unset, then
// the values the chart's schema requires that are still missing.
func installationValues(ctx context.Context, fsys vfs.FS, ch *chart.Chart, inst *helminstall.Installation) map[string]interface{} {
	contextLogger := logger.FromContext(ctx)
	vals, fills := inst.Resolve(fsys, func(err error) {
		contextLogger.Debug().Msgf("Skipping values of the installation %s: %v", inst.String(), err)
	})
	if inst.ReplaceChartValues {
		ch.Values = map[string]interface{}{}
	}
	if len(fills) == 0 && !hasSchema(ch) {
		return vals
	}
	coalesced, err := chartutil.CoalesceValues(ch, vals)
	if err != nil {
		return vals
	}
	for _, fill := range fills {
		missing := helminstall.Missing(coalesced, fill)
		vals = helminstall.MergeValues(vals, missing)
		coalesced = helminstall.MergeValues(coalesced, missing)
	}
	return helminstall.MergeValues(vals, requiredBySchema(ch, coalesced))
}

// Application chart type is only installable
func checkIfInstallable(ch *chart.Chart) error {
	switch ch.Metadata.Type {
	case "", "application":
		return nil
	}
	return errors.Errorf("%s charts are not installable (only 'application' type charts are supported)", ch.Metadata.Type)
}

// newClient will create a new instance on helm client used to render the chart
func newClient(ctx context.Context) *action.Install {
	contextLogger := logger.FromContext(ctx)
	contextLogger.Debug().Msg("Creating new helm client for chart rendering")

	cfg := new(action.Configuration)
	client := action.NewInstall(cfg)
	client.DryRun = true
	client.Replace = true // Skip the name check
	client.ClientOnly = true
	client.APIVersions = chartutil.VersionSet([]string{})
	client.IncludeCRDs = true
	// The scan renders what is deployed, whatever the values: a schema that
	// requires a value only supplied when deploying does not stop it.
	client.SkipSchemaValidation = true

	contextLogger.Debug().Msgf("Configured helm client - DryRun: %t, ClientOnly: %t, IncludeCRDs: %t",
		client.DryRun, client.ClientOnly, client.IncludeCRDs)

	return client
}

// normalizeChartPath converts a chart file path to forward-slash form.
func normalizeChartPath(name string) string {
	return strings.ReplaceAll(filepath.ToSlash(name), "\\", "/")
}

// isCRDManifest reports whether a chart file is a CRD manifest under crds/.
func isCRDManifest(name string) bool {
	name = normalizeChartPath(name)
	ext := strings.ToLower(filepath.Ext(name))
	if ext != extYAML && ext != extYML && ext != extJSON {
		return false
	}
	return strings.HasPrefix(name, crdDirPrefix)
}

// isYAMLCRD reports whether a raw chart file is a YAML CRD. JSON is excluded
// because addID stamps files with YAML comments that would corrupt JSON content.
func isYAMLCRD(name string) bool {
	name = normalizeChartPath(name)
	ext := strings.ToLower(filepath.Ext(name))
	if ext != extYAML && ext != extYML {
		return false
	}
	return strings.HasPrefix(name, crdDirPrefix)
}

// crdChartRelativePath returns the chart-relative crds/ path for a CRD file name.
func crdChartRelativePath(name string) string {
	name = normalizeChartPath(name)
	if strings.HasPrefix(name, crdDirPrefix) {
		return name
	}
	if idx := strings.Index(name, "/crds/"); idx >= 0 {
		return name[idx+1:]
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == crdDirName && i+1 < len(parts) {
			return strings.Join(parts[i:], "/")
		}
	}
	return name
}

// resolvedChartFilePath maps a chart-relative path to a path beside chartPath.
// slashPaths forces forward slashes, so a pushed chart's findings match the
// pushed path shape on every platform; otherwise (the CLI on disk) the OS
// separator is kept.
func resolvedChartFilePath(chartPath, chartRelative string, slashPaths bool) string {
	subFolder := filepath.Base(chartPath)
	joined := filepath.Join(filepath.Dir(chartPath), subFolder, filepath.FromSlash(chartRelative))
	if slashPaths {
		joined = filepath.ToSlash(joined)
	}
	return joined
}

func localCRDFiles(ch *chart.Chart) []*chart.File {
	if ch == nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]*chart.File, 0)
	add := func(f *chart.File) {
		if f == nil || !isCRDManifest(f.Name) {
			return
		}
		key := chartSourceKey(crdChartRelativePath(f.Name))
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, f)
	}
	for _, f := range ch.Files {
		add(f)
	}
	return out
}

// getExcluded will return all files rendered to be excluded from scan
func getExcluded(ctx context.Context, charterino *chart.Chart, chartpath string) []string {
	contextLogger := logger.FromContext(ctx)
	excluded := make([]string, 0)
	for _, file := range charterino.Raw {
		excluded = append(excluded, filepath.Join(chartpath, file.Name))
	}

	contextLogger.Debug().Msgf("Found %d excluded files from chart", len(excluded))
	return excluded
}

// archiveLocations says where to report a file of a dependency vendored as a
// packaged chart (charts/name-1.2.3.tgz). Helm names its files as if the
// archive were unpacked, which are not paths of the repository, and a line
// inside a compressed archive cannot be opened either. The dependency is
// reported where the repository declares it: its entry in the Chart.yaml or
// requirements.yaml of the chart holding the archive. Every file of one archive
// is reported at the same place.
type archiveLocations struct {
	fsys  vfs.FS
	byDep map[*packagedDependency]packagedSource
	// archives holds the packaged charts under each parent's charts/, read once
	// for all the parent's dependencies.
	archives map[string][]packagedArchive
}

// packagedSource is where a packaged dependency's findings are reported, and
// the archive file they are rendered from, which ignore-paths can name.
type packagedSource struct {
	reported *model.ReportedLocation
	archive  string
}

// packagedArchive is a chart archive under a parent's charts/ and the chart it holds.
type packagedArchive struct {
	path  string
	chart *chart.Chart
}

func newArchiveLocations(fsys vfs.FS) *archiveLocations {
	return &archiveLocations{
		fsys:     fsys,
		byDep:    map[*packagedDependency]packagedSource{},
		archives: map[string][]packagedArchive{},
	}
}

// of returns where to report a packaged dependency. pushed is set for the
// server, which reports packaged subcharts through its archive_files map, so
// only the archive is named; a disk scan also names the declaration.
func (a *archiveLocations) of(dep *packagedDependency, pushed bool) packagedSource {
	source, known := a.byDep[dep]
	if !known {
		source = packagedSource{archive: a.archiveOf(dep.parent, dep.chart)}
		if pushed {
			source.archive = filepath.ToSlash(source.archive)
		} else {
			source.reported = dependencyDeclaration(a.fsys, dep.parent, dep.name)
		}
		a.byDep[dep] = source
	}
	return source
}

// archiveOf returns the archive under parent's charts/ that holds ch, the first
// one with the same files when several hold them. The name is not compared: an
// aliased dependency is renamed to its alias, while its files keep the names
// they have in the archive. It is empty when none is found.
func (a *archiveLocations) archiveOf(parent string, ch *chart.Chart) string {
	if ch == nil || ch.Metadata == nil {
		return ""
	}
	for _, archived := range a.packagedIn(parent) {
		if archived.chart.Metadata.Version == ch.Metadata.Version && sameRawFiles(archived.chart.Raw, ch.Raw) {
			return archived.path
		}
	}
	return ""
}

// packagedIn returns the chart archives under parent's charts/. Helm loads only
// archives named *.tgz there.
func (a *archiveLocations) packagedIn(parent string) []packagedArchive {
	if loaded, ok := a.archives[parent]; ok {
		return loaded
	}
	var loaded []packagedArchive
	chartsDir := filepath.Join(parent, dependenciesDirName)
	entries, err := a.fsys.ReadDir(chartsDir)
	if err != nil {
		a.archives[parent] = nil
		return nil
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".tgz" {
			continue
		}
		file := filepath.Join(chartsDir, entry.Name())
		data, err := a.fsys.ReadFile(file)
		if err != nil {
			continue
		}
		archived, err := loader.LoadArchive(bytes.NewReader(data))
		if err != nil || archived.Metadata == nil {
			continue
		}
		loaded = append(loaded, packagedArchive{path: file, chart: archived})
	}
	a.archives[parent] = loaded
	return loaded
}

// sameRawFiles reports whether two charts hold the same files under the same names.
func sameRawFiles(a, b []*chart.File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || !bytes.Equal(a[i].Data, b[i].Data) {
			return false
		}
	}
	return true
}

// dependencyDeclaration locates the dependency rendered as name in the parent
// chart's Chart.yaml, then requirements.yaml. The declaration does not depend
// on which archive provides the dependency, so it is found even when several
// versions are vendored. A dependency Helm loaded from charts/ without a
// declaration is reported at the top of the parent's Chart.yaml. nil means the
// parent has neither file.
func dependencyDeclaration(fsys vfs.FS, parent, name string) *model.ReportedLocation {
	var fallback *model.ReportedLocation
	for _, file := range []string{"Chart.yaml", "requirements.yaml"} {
		path := filepath.Join(parent, file)
		if _, err := fsys.Stat(path); err != nil {
			continue
		}
		data, err := fsys.ReadFile(path)
		if err != nil {
			continue
		}
		if line := declaredDependencyLine(data, name); line > 0 {
			return reportedAt(path, data, line)
		}
		if fallback == nil {
			fallback = reportedAt(path, data, 1)
		}
	}
	return fallback
}

// declaredDependencyLine returns the line of the dependencies entry rendered
// as name (its alias when it has one), or 0.
func declaredDependencyLine(data []byte, name string) int {
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return 0
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "dependencies" || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, entry := range root.Content[i+1].Content {
			var dep struct {
				Name  string `yaml:"name"`
				Alias string `yaml:"alias"`
			}
			if entry.Decode(&dep) != nil {
				continue
			}
			rendered := dep.Alias
			if rendered == "" {
				rendered = dep.Name
			}
			if rendered == name {
				return entry.Line
			}
		}
	}
	return 0
}

// reportedLines is how many lines around the reported one are kept as context.
const reportedLines = 2

func reportedAt(path string, data []byte, line int) *model.ReportedLocation {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n")
	reported := &model.ReportedLocation{Path: path, Line: line}
	if line < 1 || line > len(lines) {
		return reported
	}
	reported.LineText = lines[line-1]
	for n := max(1, line-reportedLines); n <= min(len(lines), line+reportedLines); n++ {
		reported.Snippet = append(reported.Snippet, model.CodeLine{Position: n, Line: lines[n-1]})
	}
	return reported
}
