/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/scanstate"
	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	ansibleConfigParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/config"
	ansibleHostsParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/ansible/ini/hosts"
	bicepParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/bicep"
	buildahParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/buildah"
	dockerParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/docker"
	protoParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/grpc"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	cicdParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/cicd"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
)

func buildDiskServices(t *testing.T, ctx context.Context, paths []string) ([]*Service, *storage.MemoryStorage) {
	t.Helper()

	fsp, err := provider.NewFileSystemSourceProvider(ctx, paths, nil, nil)
	require.NoError(t, err)
	return buildServices(t, ctx, vfs.DiskFS{}, fsp)
}

type safetyNetOverrideRenderer struct {
	kustomizeRenderer
	tripped   bool
	renderErr error
}

func (r safetyNetOverrideRenderer) SafetyNetTripped() bool { return r.tripped }

func (r safetyNetOverrideRenderer) Render(ctx context.Context, root string) (*kustomize.Result, error) {
	if r.renderErr != nil {
		return nil, r.renderErr
	}
	return r.kustomizeRenderer.Render(ctx, root)
}

func TestRenderKustomizeRootsReportsSafetyNetOnce(t *testing.T) {
	originalFactory := newKustomizeRenderer
	t.Cleanup(func() { newKustomizeRenderer = originalFactory })
	for _, tt := range []struct {
		name               string
		tripped            bool
		wantWarnCount      int
		wantSkippedTimeout bool
		renderErr          error
	}{
		{name: "tripped", tripped: true, wantWarnCount: 1},
		{name: "not tripped", tripped: false, wantWarnCount: 0},
		{
			name:               "tripped with timed-out root",
			tripped:            true,
			renderErr:          &kustomize.RenderError{Reason: kustomize.ReasonTimeout},
			wantWarnCount:      1,
			wantSkippedTimeout: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			kustomization := filepath.Join(root, "app", "kustomization.yaml")
			manifest := filepath.Join(root, "app", "deployment.yaml")
			writeFile(t, kustomization, "resources: [deployment.yaml]\n")
			writeFile(t, manifest, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")

			services, _ := buildDiskServices(t, t.Context(), []string{root})
			var service *Service
			for _, candidate := range services {
				if candidate.Parser.Parsers.GetKind() != model.KindYAML {
					continue
				}
				candidate.Parser.Platform = []string{"kubernetes"}
				candidate.Platforms = []string{"kubernetes"}
				candidate.ScanRoot = root
				candidate.FilePlatform = map[string]string{
					filepath.ToSlash(kustomization): "kubernetes",
					filepath.ToSlash(manifest):      "kubernetes",
				}
				service = candidate
				break
			}
			require.NotNil(t, service)

			newKustomizeRenderer = func(fsys vfs.FS, confine string, maxFileBytes int64) kustomizeRenderer {
				return safetyNetOverrideRenderer{
					kustomizeRenderer: originalFactory(fsys, confine, maxFileBytes),
					tripped:           tt.tripped,
					renderErr:         tt.renderErr,
				}
			}
			var logBuf bytes.Buffer
			ctx, state := scanstate.WithState(zerolog.New(&logBuf).Level(zerolog.DebugLevel).WithContext(t.Context()))
			files := []provider.InventoryFile{{Path: kustomization, Ext: ".yaml"}, {Path: manifest, Ext: ".yaml"}}
			_ = renderKustomizeRoots(ctx, &provider.KustomizeSettings{
				Roots: []string{filepath.Join(root, "app")}, RepoPath: root, MaxFileBytes: 5 << 20,
			}, nil, []*Service{service}, files, "safety-net", false, 15)

			require.Equal(t, tt.tripped, state.KustomizeSafetyNet())
			if tt.wantSkippedTimeout {
				require.Contains(t, logBuf.String(), `"skipped_timeout":1`)
			}
			require.Equal(t, tt.wantWarnCount, strings.Count(logBuf.String(), `"level":"warn"`), logBuf.String())
			if tt.tripped {
				require.Contains(t, logBuf.String(), "Kustomize rendering safety net tripped")
			} else {
				require.NotContains(t, logBuf.String(), "Kustomize rendering safety net tripped")
			}
		})
		newKustomizeRenderer = originalFactory
	}
}

func kustomizeTestServices(t *testing.T, root string, paths ...string) []*Service {
	t.Helper()
	services, _ := buildDiskServices(t, t.Context(), []string{root})
	for _, candidate := range services {
		if candidate.Parser.Parsers.GetKind() == model.KindYAML {
			candidate.Parser.Platform = []string{"kubernetes"}
			candidate.Platforms = []string{"kubernetes"}
			candidate.ScanRoot = root
			candidate.FilePlatform = map[string]string{}
			for _, p := range paths {
				candidate.FilePlatform[filepath.ToSlash(p)] = "kubernetes"
			}
			return []*Service{candidate}
		}
	}
	t.Fatal("no Kubernetes YAML service")
	return nil
}

func TestRenderKustomizePlanningCancellationKeepsInventoryRaw(t *testing.T) {
	root := t.TempDir()
	kustomization := filepath.Join(root, "app", "kustomization.yaml")
	manifest := filepath.Join(root, "app", "deployment.yaml")
	writeFile(t, kustomization, "resources: [deployment.yaml]\n")
	writeFile(t, manifest, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
	services := kustomizeTestServices(t, root, kustomization, manifest)
	files := []provider.InventoryFile{{Path: kustomization, Ext: ".yaml"}, {Path: manifest, Ext: ".yaml"}}

	ctx, state := scanstate.WithState(t.Context())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	got := renderKustomizeRoots(canceled, &provider.KustomizeSettings{
		Roots: []string{filepath.Join(root, "app")}, RepoPath: root, MaxFileBytes: 5 << 20,
	}, nil, services, files, "canceled-plan", false, 15)
	require.Equal(t, files, got, "a canceled planner must not consume a partial inventory")
	require.False(t, state.KustomizeSafetyNet(), "caller cancellation is not a safety-net timeout")
}

func TestRootFileListChecksSourceAndListedPathBeforeRewrite(t *testing.T) {
	sourcePath := filepath.Join(string(filepath.Separator), "repo", "canonical", "manifest")
	originPath := filepath.Join(string(filepath.Separator), "repo", "alias", "manifest")
	reportPath := filepath.Join(string(filepath.Separator), "repo", "listed", "manifest")
	result := &kustomize.Result{Documents: []model.ResolvedHelm{{
		FileName: sourcePath, Kustomize: &model.KustomizeAttribution{SourcePaths: []string{originPath, sourcePath}},
	}}}

	tests := []struct {
		name         string
		ignoredPath  string
		wantCount    int
		wantFileName string
	}{
		{name: "canonical source ignored", ignoredPath: sourcePath},
		{name: "lexical origin ignored", ignoredPath: originPath},
		{name: "listed report path ignored", ignoredPath: reportPath},
		{name: "both paths in scope", ignoredPath: filepath.Join(string(filepath.Separator), "repo", "other"), wantCount: 1, wantFileName: reportPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := provider.NewPathFilter([]string{tt.ignoredPath}, nil)
			got := rootFileList(result, "app", map[string]string{sourcePath: reportPath}, scope)
			require.Len(t, got.File, tt.wantCount)
			if tt.wantCount > 0 {
				require.Equal(t, tt.wantFileName, got.File[0].FileName)
			}
		})
	}
}

func TestRenderKustomizeUnknownFieldParentKeepsBaseRaw(t *testing.T) {
	root := t.TempDir()
	parentKust := filepath.Join(root, "app", "kustomization.yaml")
	baseKust := filepath.Join(root, "base", "kustomization.yaml")
	manifest := filepath.Join(root, "base", "deployment.yaml")
	writeFile(t, parentKust, "resources: [../base]\nunknownField: retained-by-render-rejection\n")
	writeFile(t, baseKust, "resources: [deployment.yaml]\n")
	writeFile(t, manifest, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
	services := kustomizeTestServices(t, root, parentKust, baseKust, manifest)
	files := []provider.InventoryFile{
		{Path: parentKust, Ext: ".yaml"}, {Path: baseKust, Ext: ".yaml"}, {Path: manifest, Ext: ".yaml"},
	}
	got := renderKustomizeRoots(t.Context(), &provider.KustomizeSettings{
		Roots: []string{filepath.Join(root, "app"), filepath.Join(root, "base")}, RepoPath: root, MaxFileBytes: 5 << 20,
	}, nil, services, files, "unknown-field", false, 15)
	require.Equal(t, files, got, "the rejected parent and its referenced base must be left for the raw scan")
}

type deadlineObservingYAMLParser struct {
	*yamlParser.Parser
	deadlines chan bool
}

func (p *deadlineObservingYAMLParser) Parse(ctx context.Context, content []byte, filename string,
	resolve bool, depth int) ([]byte, []model.Document, []int, map[string]model.ResolvedFile, error) {
	_, hasDeadline := ctx.Deadline()
	select {
	case p.deadlines <- hasDeadline:
	default:
	}
	return p.Parser.Parse(ctx, content, filename, resolve, depth)
}

func TestRenderKustomizeStoresAcceptedRootWithCallerContext(t *testing.T) {
	root := t.TempDir()
	kustomization := filepath.Join(root, "app", "kustomization.yaml")
	manifest := filepath.Join(root, "app", "deployment.yaml")
	writeFile(t, kustomization, "resources: [deployment.yaml]\n")
	writeFile(t, manifest, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
	services := kustomizeTestServices(t, root, kustomization, manifest)
	observer := &deadlineObservingYAMLParser{Parser: &yamlParser.Parser{}, deadlines: make(chan bool, 1)}
	services[0].Parser.Parsers = observer
	files := []provider.InventoryFile{{Path: kustomization, Ext: ".yaml"}, {Path: manifest, Ext: ".yaml"}}

	got := renderKustomizeRoots(context.Background(), &provider.KustomizeSettings{
		Roots: []string{filepath.Join(root, "app")}, RepoPath: root, MaxFileBytes: 5 << 20,
	}, nil, services, files, "caller-context", false, 15)

	require.Empty(t, got)
	select {
	case hasDeadline := <-observer.deadlines:
		require.False(t, hasDeadline, "storage should use caller context, which has no phase deadline")
	default:
		t.Fatal("rendered YAML was not parsed during storage")
	}
}

func TestPrepareDiskSourcesStableDocumentIDs(t *testing.T) {
	ctx := t.Context()
	const multi = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: first\n" +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: second\n"
	writeFiles := func(root string) {
		for _, path := range []string{"b.yaml", "a.yaml"} {
			require.NoError(t, os.WriteFile(filepath.Join(root, path), []byte(multi), 0600))
		}
	}
	scan := func(root string) []string {
		services, store := buildDiskServices(t, ctx, []string{root})
		services = servicesForPlatformAndParserKind(services, "kubernetes", model.KindYAML)
		for _, service := range services {
			service.ScanRoot = root
			service.Platforms = []string{"kubernetes"}
		}
		fsp, ok := DiskSourceProvider(services)
		require.True(t, ok)
		require.NoError(t, PrepareDiskSources(ctx, fsp, services, "test", false, 15))
		files, err := store.GetFiles(ctx, "test")
		require.NoError(t, err)
		require.Len(t, files, 4)
		require.Zero(t, store.DuplicateDocumentIDs())
		wantPaths := []string{"a.yaml", "a.yaml", "b.yaml", "b.yaml"}
		ids := make([]string, len(files))
		for i, file := range files {
			require.Equal(t, model.DocumentPath(wantPaths[i], "", nil), file.DocumentKey.Path)
			require.Equal(t, i%2, file.DocumentKey.DocumentIndex)
			ids[i] = file.ID
		}
		require.Len(t, slices.Compact(slices.Sorted(slices.Values(ids))), len(ids))
		return ids
	}
	first, second := t.TempDir(), t.TempDir()
	writeFiles(first)
	writeFiles(second)
	want := scan(first)
	require.Equal(t, want, scan(first))
	require.Equal(t, want, scan(second))
}

func TestPrepareOverlappingPathsParsesFileOnce(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	filename := filepath.Join(root, "object.yaml")
	require.NoError(t, os.WriteFile(filename, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n"), 0600))
	services, store := buildDiskServices(t, ctx, []string{root, filename})
	services = servicesForPlatformAndParserKind(services, "kubernetes", model.KindYAML)
	services[0].ScanRoot = root
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "overlap", false, 15))
	files, err := store.GetFiles(ctx, "overlap")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Zero(t, store.DuplicateDocumentIDs())
}

func buildServices(
	t *testing.T, ctx context.Context, fsys vfs.FS, src provider.SourceProvider, chartRoots ...string,
) ([]*Service, *storage.MemoryStorage) {
	t.Helper()

	trk, err := tracker.NewTracker(1)
	require.NoError(t, err)

	combinedParser, err := parser.NewBuilder(ctx).
		WithFS(fsys).
		Add(&yamlParser.Parser{}).
		Add(terraformParser.NewDefault()).
		Add(&bicepParser.Parser{}).
		Add(&cicdParser.Parser{}).
		Add(&dockerParser.Parser{}).
		Add(&protoParser.Parser{}).
		Add(&buildahParser.Parser{}).
		Add(&ansibleConfigParser.Parser{}).
		Add(&ansibleHostsParser.Parser{}).
		Add(&jsonParser.Parser{}).
		Build([]string{""}, []string{""})
	require.NoError(t, err)

	combinedResolver, err := resolver.NewBuilder().Add(ctx, helm.NewResolver(fsys).WithChartRoots(chartRoots)).Build(ctx)
	require.NoError(t, err)

	var filter provider.FileFilter
	switch s := src.(type) {
	case *provider.FileSystemSourceProvider:
		filter = s.ChartFilter()
	case *provider.MemorySourceProvider:
		filter = s
	}
	store := storage.NewMemoryStorage()
	services := make([]*Service, 0, len(combinedParser))
	for _, p := range combinedParser {
		services = append(services, &Service{
			SourceProvider:     src,
			Storage:            store,
			Parser:             p,
			Tracker:            trk,
			Resolver:           combinedResolver,
			RenderedFileFilter: filter,
			MaxFileSize:        100,
			Platforms:          []string{""},
		})
	}
	return services, store
}

// documentFingerprint keys prepared documents by platform, kind, path, helm id, and size.
func documentFingerprint(t *testing.T, store *storage.MemoryStorage) map[string]int {
	t.Helper()
	files, err := store.GetFiles(context.Background(), "parity")
	require.NoError(t, err)
	fp := make(map[string]int, len(files))
	for _, f := range files {
		key := fmt.Sprintf("%s|%s|%s|%s|%d", f.Platform, f.Kind, f.FilePath, f.HelmID, len(f.OriginalData))
		fp[key]++
	}
	return fp
}

func TestPrepareDiskSources_RoutesHelmToKubernetesParser(t *testing.T) {
	ctx := context.Background()
	chartPath, err := filepath.Abs("../../test/fixtures/test_helm_with_crds")
	require.NoError(t, err)
	services, _ := buildDiskServices(t, ctx, []string{chartPath})
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "helm-routing", false, 5))

	for _, service := range services {
		helmDocs := 0
		crdDocs := 0
		for _, file := range service.files {
			if file.Kind != model.KindHELM {
				continue
			}
			helmDocs++
			if file.Document["kind"] == "CustomResourceDefinition" {
				crdDocs++
			}
		}
		switch service.Parser.Parsers.(type) {
		case *cicdParser.Parser:
			require.Zero(t, helmDocs)
		case *yamlParser.Parser:
			require.Equal(t, 7, helmDocs)
			require.Equal(t, 6, crdDocs)
		}
	}
}

func TestPrepareDiskSources_RoutesKnownYAMLPlatforms(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	deployPath := filepath.Join(dir, "deploy.yaml")
	workflowPath := filepath.Join(dir, "workflow.yaml")
	writeFile(t, deployPath, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
	writeFile(t, workflowPath, "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n")

	services, _ := buildDiskServices(t, ctx, []string{dir})
	filePlatforms := map[string]string{
		filepath.ToSlash(deployPath):   "kubernetes",
		filepath.ToSlash(workflowPath): "cicd",
	}
	for _, service := range services {
		service.FilePlatform = filePlatforms
	}
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "routing", false, 5))

	for _, service := range services {
		paths := make([]string, 0, len(service.files))
		for _, file := range service.files {
			paths = append(paths, filepath.ToSlash(file.FilePath))
		}
		switch service.Parser.Parsers.(type) {
		case *cicdParser.Parser:
			require.Equal(t, []string{filepath.ToSlash(workflowPath)}, paths)
		case *yamlParser.Parser:
			require.Equal(t, []string{filepath.ToSlash(deployPath)}, paths)
		}
	}
}

func TestPrepareMemorySources_RoutesPushedYAMLByContent(t *testing.T) {
	ctx := context.Background()
	deployPath := "k8s/deploy.yaml"
	workflowPath := ".github/workflows/ci.yaml"
	memfs := vfs.NewMemFS(map[string][]byte{
		deployPath:   []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"),
		workflowPath: []byte("name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n"),
	})
	mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), nil, nil)
	services, _ := buildServices(t, ctx, memfs, mp)
	shared, ok := MemorySourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "routing", false, 5))

	for _, service := range services {
		paths := make([]string, 0, len(service.files))
		for _, file := range service.files {
			paths = append(paths, filepath.ToSlash(file.FilePath))
		}
		switch service.Parser.Parsers.(type) {
		case *cicdParser.Parser:
			require.Equal(t, []string{workflowPath}, paths)
		case *yamlParser.Parser:
			require.Equal(t, []string{deployPath}, paths)
		}
	}
}

// A pushed file whose content rules out every platform is skipped, as the
// analyzer skips it on disk, rather than handed to every parser that accepts
// its extension.
func TestPrepareMemorySources_SkipsFilesExcludedByContent(t *testing.T) {
	ctx := context.Background()
	memfs := vfs.NewMemFS(map[string][]byte{
		"setup.cfg":           []byte("[metadata]\nname = x\n"),
		"pytest.ini":          []byte("[pytest]\naddopts = -p auto\n"),
		"catalog/entity.yaml": []byte("apiVersion: v3\nkind: service\nmetadata:\n  name: web\n"),
		"ansible.cfg":         []byte("[defaults]\nno_log = False\n"),
		"Dockerfile.prod":     []byte("FROM scratch\nCOPY app /app\n"),
		"Dockerfile.txt":      []byte("notes mentioning FROM and RUN\n"),
		"decoy.debian":        []byte("not a dockerfile\n"),
		"dockerfile":          []byte("FROM alpine:3.20\n"),
		"app.DOCKERFILE":      []byte("FROM alpine:3.20\n"),
		"Dockerfile.yaml":     []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"),
	})
	mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), nil, nil)
	services, _ := buildServices(t, ctx, memfs, mp)
	shared, ok := MemorySourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "excluded", false, 5))

	var paths []string
	for _, service := range services {
		for _, file := range service.files {
			paths = append(paths, filepath.ToSlash(file.FilePath))
		}
	}
	require.ElementsMatch(t, []string{
		"ansible.cfg",
		"Dockerfile.prod",
		"dockerfile",
		"app.DOCKERFILE",
		"Dockerfile.yaml",
	}, paths)

	// Parser extensions stay in sync with the shared file-type registry.
	extMap := buildExtensionRouting(services)
	registered := make([]string, 0, len(extMap))
	for ext := range extMap {
		registered = append(registered, ext)
	}
	sort.Strings(registered)
	require.Equal(t, utils.SupportedFileTypes(), registered)
}

func TestServicesForPlatformAndParserKindFallsBackWhenUnmatched(t *testing.T) {
	ctx := context.Background()
	services, _ := buildDiskServices(t, ctx, []string{t.TempDir()})

	routed := servicesForPlatformAndParserKind(services, "kubernetes", model.KindYAML)
	require.Len(t, routed, 1)
	_, ok := routed[0].Parser.Parsers.(*yamlParser.Parser)
	require.True(t, ok)

	cicdServices := make([]*Service, 0, 1)
	for _, service := range services {
		if _, ok := service.Parser.Parsers.(*cicdParser.Parser); ok {
			cicdServices = append(cicdServices, service)
		}
	}
	require.Equal(t, cicdServices,
		servicesForPlatformAndParserKind(cicdServices, "kubernetes", model.KindYAML))

	yamlServices := buildExtensionRouting(services)[".yaml"]
	require.Equal(t, yamlServices, servicesForPlatform(yamlServices, ""))
	require.Equal(t, yamlServices, servicesForPlatform(yamlServices, "unknown"))
}

func TestPrepareDiskSources_DanglingChartYamlSymlinkStillScansTerraform(t *testing.T) {
	ctx := context.Background()

	dir := t.TempDir()
	chartDir := filepath.Join(dir, "mixed")
	require.NoError(t, os.MkdirAll(chartDir, 0o755))
	require.NoError(t, os.Symlink("/nonexistent/Chart.yaml", filepath.Join(chartDir, "Chart.yaml")))
	mainTF := filepath.Join(chartDir, "main.tf")
	writeFile(t, mainTF, `resource "aws_s3_bucket" "b" { bucket = "my-bucket" }`)

	analyzed, err := analyzer.Analyze(ctx, &analyzer.Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{"terraform"},
		MaxFileSize: 100,
	})
	require.NoError(t, err)
	require.Contains(t, analyzed.Inventory, filepath.ToSlash(mainTF))

	services, store := buildDiskServices(t, ctx, []string{dir})
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	fsp.SetPrebuiltWalk(analyzed.Inventory, analyzed.ChartRoots, analyzed.ContentCache)
	for _, s := range services {
		s.FilePlatform = analyzed.FilePlatform
	}
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "dangling-chart", false, 5))

	prepared := documentFingerprint(t, store)
	require.NotEmpty(t, prepared)
	found := false
	for key := range prepared {
		if strings.Contains(key, "main.tf") {
			found = true
			break
		}
	}
	require.True(t, found, "terraform file under dangling Chart.yaml symlink must be prepared")
}

func TestPrepareDiskSources_RenderedChartStillScansTerraform(t *testing.T) {
	ctx := context.Background()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Chart.yaml"), "apiVersion: v2\nname: root\nversion: 0.1.0\n")
	writeFile(t, filepath.Join(dir, "templates", "deployment.yaml"),
		"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n")
	mainTF := filepath.Join(dir, "infra", "main.tf")
	writeFile(t, mainTF, `resource "aws_s3_bucket" "b" { bucket = "my-bucket" }`)

	analyzed, err := analyzer.Analyze(ctx, &analyzer.Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{""},
		MaxFileSize: 100,
	})
	require.NoError(t, err)

	services, store := buildDiskServices(t, ctx, []string{dir})
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	fsp.SetPrebuiltWalk(analyzed.Inventory, analyzed.ChartRoots, analyzed.ContentCache)
	for _, s := range services {
		s.FilePlatform = analyzed.FilePlatform
	}
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "rendered-chart", false, 5))

	found := false
	for key := range documentFingerprint(t, store) {
		if strings.Contains(key, "main.tf") {
			found = true
			break
		}
	}
	require.True(t, found, "terraform beside a rendered root chart must still be prepared")
}

// A disk scan keeps the Terraform variable files the analyzer lists and prepares
// them beside the configs they feed.
func TestPrepareDiskSources_PreparesTfvars(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "main.tf"), `variable "name" {}`+"\n"+
		`resource "aws_s3_bucket" "b" { bucket = var.name }`)
	tfvars := filepath.Join(dir, "terraform.tfvars")
	writeFile(t, tfvars, "name = \"my-bucket\"\n")

	analyzed, err := analyzer.Analyze(ctx, &analyzer.Analyzer{
		RepoPath:    dir,
		Paths:       []string{dir},
		Types:       []string{"terraform"},
		MaxFileSize: 100,
	})
	require.NoError(t, err)
	require.Contains(t, analyzed.Inventory, filepath.ToSlash(tfvars))

	services, store := buildDiskServices(t, ctx, []string{dir})
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	fsp.SetPrebuiltWalk(analyzed.Inventory, analyzed.ChartRoots, analyzed.ContentCache)
	for _, s := range services {
		s.FilePlatform = analyzed.FilePlatform
	}
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "tfvars", false, 5))

	found := false
	for key := range documentFingerprint(t, store) {
		if strings.Contains(key, "terraform.tfvars") {
			found = true
			break
		}
	}
	require.True(t, found, "the variable file beside a Terraform config must be prepared")
}

// TestContentLineCountParity guards that chunked reads (getContent) and cached
// bytes (contentFromBytes) report identical line counts, including large files
// with no trailing newline that span multiple read chunks.
func TestContentLineCountParity(t *testing.T) {
	cases := map[string][]byte{
		"empty":             {},
		"no trailing nl":    []byte("a\nb\nc"),
		"trailing nl":       []byte("a\nb\nc\n"),
		"multi-mb no nl":    bytes.Repeat([]byte("x"), 3*mbConst+123),
		"multi-mb with nls": bytes.Repeat([]byte("line\n"), mbConst),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			buf := make([]byte, mbConst)
			chunked, err := getContent(bytes.NewReader(content), buf, 100, name)
			require.NoError(t, err)
			cached, err := contentFromBytes(content, 100, name)
			require.NoError(t, err)
			require.Equal(t, cached.CountLines, chunked.CountLines,
				"cached and chunked line counts must match")
		})
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// A chart that fails to render for an unexpected reason is reported at error,
// and its raw templates, which are never valid YAML, still do not each add a
// parse error of their own.
func TestPrepareDiskSources_UnexpectedRenderErrorStillSilencesRawTemplates(t *testing.T) {
	var logBuf bytes.Buffer
	ctx := zerolog.New(&logBuf).Level(zerolog.WarnLevel).WithContext(context.Background())
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Chart.yaml"), "apiVersion: v2\nname: web\nversion: 0.1.0\nkubeVersion: \"<1.0.0\"\n")
	writeFile(t, filepath.Join(dir, "templates", "cm.yaml"), "kind: [unclosed\n")

	services, _ := buildDiskServices(t, ctx, []string{dir})
	fsp, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "unexpected-render", false, 5))

	logged := logBuf.String()
	require.Contains(t, logged, "failed to render file content")
	require.Contains(t, logged, `"level":"error"`)
	require.NotContains(t, logged, "failed to parse file content")
	require.NotContains(t, logged, "Helm charts could not be rendered", "an unexpected failure is not summarized")
}

// libAppCharts is chart app depending, through file://, on its sibling lib,
// whose helper app's template includes.
var libAppCharts = map[string]string{
	"lib/Chart.yaml":            "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
	"lib/templates/_labels.tpl": "{{- define \"lib.labels\" -}}\napp: {{ .Chart.Name }}\n{{- end -}}\n",
	"lib/templates/cm.yaml":     "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: lib\n",
	"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
		"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
	"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
		"  name: app\n  labels:\n    {{- include \"lib.labels\" . | nindent 4 }}\n",
}

// storedFiles counts the files the YAML parser services stored, by slash path
// relative to dir.
func storedFiles(t *testing.T, services []*Service, dir string) map[string]int {
	t.Helper()
	stored := map[string]int{}
	for _, service := range services {
		if service.Parser.Parsers.GetKind() != model.KindYAML {
			continue
		}
		for _, file := range service.files {
			rel, err := filepath.Rel(dir, file.FilePath)
			require.NoError(t, err)
			stored[filepath.ToSlash(rel)]++
		}
	}
	return stored
}

// A chart renders with its dependency wherever the dependency lies, but the
// dependency's files are reported only when the scan's path filters keep them,
// and once even when the dependency is also scanned as a chart of its own.
func TestPrepareDiskSources_DependencyChartFiles(t *testing.T) {
	tests := []struct {
		name   string
		ignore []string
		only   []string
		want   map[string]int
	}{
		{name: "both in scope",
			want: map[string]int{"app/templates/cm.yaml": 1, "lib/templates/cm.yaml": 1}},
		{name: "dependency outside only-paths", only: []string{"app"},
			want: map[string]int{"app/templates/cm.yaml": 1}},
		{name: "dependency in an ignored directory", ignore: []string{"lib"},
			want: map[string]int{"app/templates/cm.yaml": 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			for rel, body := range libAppCharts {
				writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), body)
			}
			inDir := func(rels []string) []string {
				var paths []string
				for _, rel := range rels {
					paths = append(paths, filepath.Join(dir, rel))
				}
				return paths
			}
			fsp, err := provider.NewFileSystemSourceProvider(ctx, []string{dir}, inDir(tt.ignore), inDir(tt.only))
			require.NoError(t, err)
			services, _ := buildServices(t, ctx, vfs.DiskFS{}, fsp, filepath.Join(dir, "app"), filepath.Join(dir, "lib"))
			shared, ok := DiskSourceProvider(services)
			require.True(t, ok)
			require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", false, 5))
			require.Equal(t, tt.want, storedFiles(t, services, dir))
		})
	}
}

// The server renders a pushed chart with the pushed dependencies it declares,
// and drops the rendered files that the request's ignore-paths remove.
func TestPrepareMemorySources_DependencyInIgnorePathsIsNotReported(t *testing.T) {
	ctx := context.Background()
	pushed := make(map[string][]byte, len(libAppCharts))
	for rel, body := range libAppCharts {
		pushed[rel] = []byte(body)
	}
	memfs := vfs.NewMemFS(pushed)
	mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), []string{"lib/**"}, nil)
	services, _ := buildServices(t, ctx, memfs, mp, provider.ChartRoots(memfs.Paths())...)
	shared, ok := MemorySourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "ignore-paths", false, 5))
	require.Equal(t, map[string]int{"app/templates/cm.yaml": 1}, storedFiles(t, services, "."))
}

// The analyzer leaves JSON templates and gitignored files out of the raw scan,
// but their rendered documents are scanned: only the user's filters drop
// rendered files.
func TestPrepareDiskSources_AnalyzerExclusionsKeepRenderedFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pod := "{\"apiVersion\": \"v1\", \"kind\": \"Pod\", \"metadata\": {\"name\": \"{{ .Release.Name }}-%s\"}}\n"
	writeFile(t, filepath.Join(dir, ".gitignore"), "charts/\n")
	writeFile(t, filepath.Join(dir, "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
	writeFile(t, filepath.Join(dir, "app", "templates", "pod.json"), fmt.Sprintf(pod, "json"))
	writeFile(t, filepath.Join(dir, "app", "templates", "pod.yaml"), fmt.Sprintf(pod, "yaml"))
	writeFile(t, filepath.Join(dir, "app", "templates", "ignored.yaml"), fmt.Sprintf(pod, "ignored"))
	writeFile(t, filepath.Join(dir, "app", "charts", "sub", "Chart.yaml"), "apiVersion: v2\nname: sub\nversion: 0.1.0\n")
	writeFile(t, filepath.Join(dir, "app", "charts", "sub", "templates", "pod.yaml"), fmt.Sprintf(pod, "sub"))

	userIgnores := []string{filepath.Join(dir, "app", "templates", "ignored.yaml")}
	a := &analyzer.Analyzer{
		RepoPath:          dir,
		Paths:             []string{dir},
		Types:             []string{""},
		Exc:               append([]string(nil), userIgnores...),
		GitIgnoreFileName: ".gitignore",
		MaxFileSize:       100,
	}
	analyzed, err := analyzer.Analyze(ctx, a)
	require.NoError(t, err)
	require.Contains(t, analyzed.Exc, toSlashPath(filepath.Join(dir, "app", "templates", "pod.json")),
		"the analyzer leaves the JSON template out of the raw scan")
	require.Contains(t, a.Exc, toSlashPath(filepath.Join(dir, "app", "charts")), "and the gitignored directory")

	fsp, err := provider.NewFileSystemSourceProvider(ctx, []string{dir}, append(a.Exc, analyzed.Exc...), a.Only)
	require.NoError(t, err)
	fsp.SetPrebuiltWalk(analyzed.Inventory, analyzed.ChartRoots, analyzed.ContentCache)
	chartFilter, err := provider.ExpandPathFilter(userIgnores, nil)
	require.NoError(t, err)
	fsp.SetChartFilter(chartFilter)
	services, _ := buildServices(t, ctx, vfs.DiskFS{}, fsp, analyzed.ChartRoots...)
	for _, s := range services {
		s.FilePlatform = analyzed.FilePlatform
	}
	shared, ok := DiskSourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", false, 5))
	require.Equal(t, map[string]int{
		"app/templates/pod.json":            1,
		"app/templates/pod.yaml":            1,
		"app/charts/sub/templates/pod.yaml": 1,
	}, storedFiles(t, services, dir))
}

func toSlashPath(p string) string { return filepath.ToSlash(p) }

// Only-paths naming one pushed template still renders its chart, as on disk.
func TestPrepareMemorySources_OnlyPathsTemplateRendersItsChart(t *testing.T) {
	ctx := context.Background()
	pushed := make(map[string][]byte, len(libAppCharts))
	for rel, body := range libAppCharts {
		pushed[rel] = []byte(body)
	}
	memfs := vfs.NewMemFS(pushed)
	mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), nil, []string{"app/templates/cm.yaml"})
	services, _ := buildServices(t, ctx, memfs, mp, provider.ChartRoots(memfs.Paths())...)
	shared, ok := MemorySourceProvider(services)
	require.True(t, ok)
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "only-paths", false, 5))
	require.Equal(t, map[string]int{"app/templates/cm.yaml": 1}, storedFiles(t, services, "."))
	for _, service := range services {
		for _, file := range service.files {
			require.Equal(t, model.KindHELM, file.Kind, "the template is rendered, not scanned raw")
			require.Contains(t, file.OriginalData, "lib.labels")
		}
	}
}

// A dependency whose name only its parent sets renders through the parent, and
// its raw template, which fails to render, is not scanned on top of that
// render: the file is stored once, as rendered.
func TestPrepareDiskSources_RenderedDependencyReplacesRawTemplate(t *testing.T) {
	files := map[string]string{
		"lib/Chart.yaml": "apiVersion: v2\nname: lib\nversion: 1.0.0\n",
		"lib/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n" +
			"  name: {{ required \"name is required\" .Values.name }}\n",
		"app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n" +
			"dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n",
		"app/values.yaml":       "lib:\n  name: web\n",
		"app/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n",
	}
	want := map[string]int{"app/templates/cm.yaml": 1, "lib/templates/cm.yaml": 1}

	t.Run("disk", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		for rel, body := range files {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), body)
		}
		fsp, err := provider.NewFileSystemSourceProvider(ctx, []string{dir}, nil, nil)
		require.NoError(t, err)
		services, _ := buildServices(t, ctx, vfs.DiskFS{}, fsp, filepath.Join(dir, "app"), filepath.Join(dir, "lib"))
		shared, ok := DiskSourceProvider(services)
		require.True(t, ok)
		require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", false, 5))
		require.Equal(t, want, templatesStored(t, services, dir))
		requireRenderedOnce(t, services, dir, "lib/templates/cm.yaml")
	})

	t.Run("memory", func(t *testing.T) {
		ctx := context.Background()
		pushed := make(map[string][]byte, len(files))
		for rel, body := range files {
			pushed[rel] = []byte(body)
		}
		memfs := vfs.NewMemFS(pushed)
		mp := provider.NewMemorySourceProvider(memfs, memfs.Paths(), nil, nil)
		services, _ := buildServices(t, ctx, memfs, mp, provider.ChartRoots(memfs.Paths())...)
		shared, ok := MemorySourceProvider(services)
		require.True(t, ok)
		require.NoError(t, PrepareMemorySources(ctx, shared, services, "scan", false, 5))
		require.Equal(t, want, templatesStored(t, services, "."))
		requireRenderedOnce(t, services, ".", "lib/templates/cm.yaml")
	})
}

// templatesStored is storedFiles limited to the chart templates.
func templatesStored(t *testing.T, services []*Service, dir string) map[string]int {
	t.Helper()
	stored := storedFiles(t, services, dir)
	for rel := range stored {
		if !strings.Contains(rel, "/templates/") {
			delete(stored, rel)
		}
	}
	return stored
}

// requireRenderedOnce checks that the file at rel was stored by a render, not
// as a raw template.
func requireRenderedOnce(t *testing.T, services []*Service, dir, rel string) {
	t.Helper()
	for _, service := range services {
		if service.Parser.Parsers.GetKind() != model.KindYAML {
			continue
		}
		for _, file := range service.files {
			r, err := filepath.Rel(dir, file.FilePath)
			require.NoError(t, err)
			if filepath.ToSlash(r) == rel {
				require.Equal(t, model.KindHELM, file.Kind, "%s is stored as its raw template", rel)
			}
		}
	}
}

// excludesPath is a FileFilter that drops any file whose paths include path.
type excludesPath string

func (p excludesPath) ExcludesAny(paths ...string) bool {
	for _, path := range paths {
		if path == string(p) {
			return true
		}
	}
	return false
}

// An ignore-paths entry naming the archive of a packaged dependency drops the
// files rendered from it, even though neither their names nor the declaration
// they are reported at are inside the ignored path.
func TestWithoutExcludedFiles_PackagedDependencyArchivePath(t *testing.T) {
	const archive = "app/charts/lib-1.0.0.tgz"
	packaged := model.ResolvedHelm{
		FileName: "app/charts/lib/templates/pod.yaml",
		Reported: &model.ReportedLocation{Path: "app/Chart.yaml", Line: 5},
		Archive:  archive,
	}
	own := model.ResolvedHelm{FileName: "app/templates/cm.yaml"}

	got := withoutExcludedFiles(context.Background(), excludesPath(archive), "app",
		model.ResolvedFiles{File: []model.ResolvedHelm{packaged, own}})
	require.Len(t, got.File, 1)
	require.Equal(t, own.FileName, got.File[0].FileName)

	withoutArchive := packaged
	withoutArchive.Archive = ""
	got = withoutExcludedFiles(context.Background(), excludesPath(archive), "app",
		model.ResolvedFiles{File: []model.ResolvedHelm{withoutArchive}})
	require.Len(t, got.File, 1, "a file without an archive is not dropped for the archive's path")
}
