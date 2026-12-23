package helm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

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
	"helm.sh/helm/v3/pkg/releaseutil"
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
	// defaultReleaseName is used only when a chart's Chart.yaml has no valid name.
	defaultReleaseName = "dd-helm"
	// releaseNamespace is the namespace every chart is rendered in; fallback
	// scans use it for .Release.Namespace too.
	releaseNamespace = "dd-namespace"
	// maxReleaseNameLen is Helm's maximum DNS-1123 release name length.
	maxReleaseNameLen = 53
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

// runInstall renders the chart at chartPath with the values of source, or
// those of inflation. With attach false no dependency is attached from
// outside charts/. The locator is returned with a render error too, which
// says whether any was.
//
// nolint:gocritic
func runInstall(ctx context.Context, chartPath string, fsys vfs.FS, files *chartFiles, index *chartIndex, attach bool,
	client *action.Install, source *valuesSource, inflation *Inflation,
) (*release.Release, *chart.Chart, *renderSources, []string, *fileLocator, error) {
	contextLogger := logger.FromContext(ctx)
	defer logger.SilenceStdLog()()

	contextLogger.Debug().Msgf("Starting helm install process for chart path: %s", chartPath)

	// The release name is fixed in newClient and the chart path is local, so
	// LocateChart's disk stat and repository resolution is unnecessary.

	vals := installValues(source, inflation)
	contextLogger.Debug().Msgf("Merged helm values successfully, values count: %d", len(vals))

	load := func() (*chart.Chart, *fileLocator, error) {
		contextLogger.Debug().Msgf("Loading chart from path: '%s'", chartPath)
		ch, err := files.load(ctx, fsys, chartPath)
		if err != nil {
			// Chart.yaml alone may still say what a chart is called.
			name, _, _ := readChartMetadata(fsys, chartPath)
			return nil, nil, renderFailure(name, err)
		}
		if attach {
			return ch, attachMissingDependencies(ctx, fsys, index, ch, chartPath), nil
		}
		return ch, locateDependencies(ctx, fsys, ch, chartPath), nil
	}
	chartRequested, locator, err := load()
	if err != nil {
		return nil, nil, nil, []string{}, nil, err
	}

	dropConstraint, err := applyKubeVersion(client, chartRequested, inflation)
	if err != nil {
		return nil, nil, nil, []string{}, locator, renderFailure(chartRequested.Name(), err)
	}

	excluded := getExcluded(ctx, chartRequested, chartPath)

	unknown, err := source.completeParents(chartRequested, vals)
	if err != nil {
		return nil, nil, nil, []string{}, locator, renderFailure(chartRequested.Name(), err)
	}

	written := recordWritten(chartRequested, writtenSources{})

	failed := func(err error) error { return renderFailure(chartRequested.Name(), err) }
	if err := configureRelease(client, chartRequested, inflation); err != nil {
		return nil, nil, nil, []string{}, locator, failed(err)
	}

	if instErr := checkIfInstallable(chartRequested); instErr != nil {
		return nil, nil, nil, []string{}, locator, failed(instErr)
	}
	contextLogger.Debug().Msg("Chart installability check passed")

	contextLogger.Debug().Msgf("Running helm chart with namespace: '%s', release name: '%s'", client.Namespace, client.ReleaseName)
	expansion := maxTemplateExpansion
	rewritten := rewriteEnabledTemplates(chartRequested, vals, &expansion)
	helmRelease, err := client.Run(chartRequested, vals)
	if err != nil && rewritten {
		contextLogger.Debug().Msgf("Rendering chart '%s' again with its original templates after deterministic substitutions failed", chartPath)
		// Helm mutates the chart and its dependency aliases while running.
		// Reload for the retry so it starts with the original dependency graph.
		chartRequested, locator, err = load()
		if err != nil {
			return nil, nil, nil, []string{}, locator, err
		}
		if dropConstraint {
			chartRequested.Metadata.KubeVersion = ""
		}
		written = recordWritten(chartRequested, writtenSources{})
		helmRelease, err = client.Run(chartRequested, vals)
	}
	if err != nil {
		return nil, nil, nil, []string{}, locator, failed(valuesError{err})
	}
	if inflation.keepsHooks() {
		helmRelease.Manifest = withHooks(helmRelease)
	}

	contextLogger.Debug().Msgf("Successfully rendered helm chart '%s', manifest length: %d bytes",
		chartRequested.Metadata.Name, len(helmRelease.Manifest))
	sources := &renderSources{written: written, unknown: len(unknown) > 0}
	// An inflated chart's manifest is read whole, never mapped to a template.
	if inflation == nil {
		sources.mapRelease(chartRequested, client, vals, helmRelease.Manifest, newUnknownValues(chartRequested, vals, unknown))
	}
	return helmRelease, chartRequested, sources, excluded, locator, nil
}

// applyKubeVersion sets the Kubernetes version the chart renders against. An
// inflated entry uses the version it sets, which must parse, or the default one,
// and the chart's own constraint is checked against it. A scan picks a version
// the constraint accepts, dropping the constraint when nothing satisfies it. It
// reports whether it was dropped.
func applyKubeVersion(client *action.Install, ch *chart.Chart, inflation *Inflation) (dropped bool, err error) {
	if inflation != nil {
		// As `helm template`: the version the entry sets or the default one, and
		// the chart's own constraint is checked against it, never adjusted.
		if inflation.KubeVersion == "" {
			client.KubeVersion = dryRunKubeVersion()
			return false, nil
		}
		client.KubeVersion, err = chartutil.ParseKubeVersion(inflation.KubeVersion)
		return false, err
	}
	var unsatisfiable bool
	client.KubeVersion, unsatisfiable = resolveChartKubeVersion(chartKubeVersionConstraint(ch))
	if unsatisfiable && ch.Metadata != nil {
		ch.Metadata.KubeVersion = ""
	}
	return unsatisfiable, nil
}

// configureRelease names the release and its namespace: the scanner's own, or
// those of an inflated entry.
func configureRelease(client *action.Install, ch *chart.Chart, inflation *Inflation) error {
	client.ReleaseName = defaultReleaseNameFor(ch.Name())
	client.Namespace = releaseNamespace
	if inflation == nil {
		return nil
	}
	return inflation.configure(client, ch)
}

// installValues returns the values of the render, laid over the chart's
// values.yaml: the entry's when a Kustomize helmCharts entry is inflated, a
// copy of the source's otherwise.
func installValues(source *valuesSource, inflation *Inflation) map[string]interface{} {
	if inflation != nil {
		return inflation.Values
	}
	if source == nil {
		return map[string]interface{}{}
	}
	return deepCopyValues(source.values)
}

// errNothingToComplete is the failure of a completed render whose values miss
// no map: it is the render of those values that already failed.
var errNothingToComplete = errors.New("no missing values map to create")

// valuesError is a render that failed while Helm evaluated the templates,
// which other values may let through.
type valuesError struct{ error }

func (e valuesError) Unwrap() error { return e.error }

// renderFailure marks err as the failure to render the chart called name, with
// the release and namespace it is rendered under, so its raw templates are
// named as the rendered ones would be. An unnamed chart leaves err as it is.
func renderFailure(name string, err error) error {
	if name == "" {
		return err
	}
	return &model.ChartRenderError{
		Chart: model.UnrenderedChart{Chart: name, Release: defaultReleaseNameFor(name), Namespace: releaseNamespace},
		Err:   err,
	}
}

// defaultReleaseNameFor derives a valid Helm/Kubernetes DNS-1123 release name
// from chartName, falling back to defaultReleaseName when chartName has no
// usable characters.
func defaultReleaseNameFor(chartName string) string {
	if chartName != "" && chartutil.ValidateReleaseName(chartName) == nil {
		return chartName
	}
	var b strings.Builder
	b.Grow(min(len(chartName), maxReleaseNameLen))
	lastDash := true
	for i := 0; i < len(chartName) && b.Len() < maxReleaseNameLen; i++ {
		c := chartName[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
			lastDash = false
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	sanitized := strings.TrimRight(b.String(), "-")
	if sanitized != "" && chartutil.ValidateReleaseName(sanitized) == nil {
		return sanitized
	}
	return defaultReleaseName
}

// withHooks appends non-test Helm hook manifests (such as pre-install or
// post-upgrade Jobs) to rel.Manifest in a deterministic order so hook
// workloads are scanned alongside regular templates.
func withHooks(rel *release.Release) string {
	var hooks []*release.Hook
	for _, h := range rel.Hooks {
		if h == nil || onlyTestHook(h) || strings.TrimSpace(h.Manifest) == "" {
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
	if rel.Manifest != "" && !strings.HasSuffix(rel.Manifest, "\n") {
		b.WriteByte('\n')
	}
	for _, h := range hooks {
		fmt.Fprintf(&b, "---\n# Source: %s\n%s\n", h.Path, h.Manifest)
	}
	return b.String()
}

// OnlyTestHook reports whether a document whose helm.sh/hook annotation is
// value is a hook a render leaves out (see withHooks): one run only by
// `helm test`. Helm parses the annotation, as it does for a render.
func OnlyTestHook(value string) bool {
	defer logger.SilenceStdLog()()
	head, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]string{release.HookAnnotation: value}},
	})
	if err != nil {
		return false
	}
	hooks, _, err := releaseutil.SortManifests(map[string]string{"hook.yaml": string(head)}, nil, releaseutil.InstallOrder)
	return err == nil && len(hooks) == 1 && onlyTestHook(hooks[0])
}

func onlyTestHook(h *release.Hook) bool {
	for _, e := range h.Events {
		if e != release.HookTest {
			return false
		}
	}
	return len(h.Events) > 0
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
	client.ReleaseName = defaultReleaseName
	client.Replace = true // Skip the name check
	client.ClientOnly = true
	client.APIVersions = chartutil.VersionSet([]string{})
	client.IncludeCRDs = true
	// A values schema may $ref a document at a URL or outside the scan: it is
	// not validated, so the render stays offline and confined.
	client.SkipSchemaValidation = true

	contextLogger.Debug().Msgf("Configured helm client - DryRun: %t, ClientOnly: %t, IncludeCRDs: %t, ReleaseName: '%s'",
		client.DryRun, client.ClientOnly, client.IncludeCRDs, client.ReleaseName)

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
