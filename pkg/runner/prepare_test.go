/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/analyzer"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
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
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func buildDiskServices(t *testing.T, ctx context.Context, paths []string) ([]*Service, *storage.MemoryStorage) {
	t.Helper()

	fsp, err := provider.NewFileSystemSourceProvider(ctx, paths, nil, nil)
	require.NoError(t, err)
	return buildServices(t, ctx, vfs.DiskFS{}, fsp)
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
	}, nil, services, files, "unknown-field", 15)
	require.Equal(t, files, got, "the rejected parent and its referenced base must be left for the raw scan")
}

func TestRenderKustomizeCanceledPlanningScansEverythingRaw(t *testing.T) {
	root := t.TempDir()
	kust := filepath.Join(root, "app", "kustomization.yaml")
	manifest := filepath.Join(root, "app", "deployment.yaml")
	writeFile(t, kust, "resources: [deployment.yaml]\n")
	writeFile(t, manifest, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
	services := kustomizeTestServices(t, root, kust, manifest)
	files := []provider.InventoryFile{{Path: kust, Ext: ".yaml"}, {Path: manifest, Ext: ".yaml"}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got := renderKustomizeRoots(ctx, &provider.KustomizeSettings{
		Roots: []string{filepath.Join(root, "app")}, RepoPath: root, MaxFileBytes: 5 << 20,
	}, nil, services, files, "canceled-plan", 15)
	require.Equal(t, files, got, "a scan whose planning was stopped keeps every file for the raw scan")
}

func TestRenderKustomizeDropsPatchFilesOnlyWhereRendersReplaceThem(t *testing.T) {
	const remote = "  - https://example.invalid/extra.yaml\n"
	for name, extra := range map[string]string{
		"refused root":           remote,
		"root failing to render": "  - missing.yaml\n",
		"rendered root":          "",
	} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, reversed %t", name, reverse), func(t *testing.T) {
				root := t.TempDir()
				app := filepath.Join(root, "overlays", "stage")
				kust := filepath.Join(app, "kustomization.yaml")
				deploy := filepath.Join(app, "deploy.yaml")
				replicas := filepath.Join(app, "replicas.yaml")
				shared := filepath.Join(app, "shared.yaml")
				config := filepath.Join(app, "config.yaml")
				embedded := filepath.Join(app, "embedded.yaml")
				otherKust := filepath.Join(root, "other", "kustomization.yaml")
				writeFile(t, kust, "resources:\n  - deploy.yaml\n"+extra+
					"patches:\n  - path: replicas.yaml\n  - path: shared.yaml\n  - path: embedded.yaml\nconfigurations:\n  - config.yaml\n"+
					"configMapGenerator:\n  - name: manifests\n    files: [embedded.yaml]\n")
				writeFile(t, deploy, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n")
				writeFile(t, replicas, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n")
				writeFile(t, shared, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 3\n")
				writeFile(t, config, "nameReference: []\n")
				writeFile(t, embedded, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 4\n")
				writeFile(t, otherKust, "resources:\n  - ../overlays/stage/shared.yaml\n"+remote)
				// Links another platform scans: each inventory entry answers for itself.
				workflows := filepath.Join(root, ".github", "workflows")
				require.NoError(t, os.MkdirAll(workflows, 0o755))
				replicasAlias, deployAlias := filepath.Join(workflows, "replicas.yaml"), filepath.Join(workflows, "deploy.yaml")
				kustAlias := filepath.Join(workflows, "pipeline.yaml")
				if err := os.Symlink(replicas, replicasAlias); err != nil {
					t.Skipf("symlinks unsupported: %v", err)
				}
				require.NoError(t, os.Symlink(deploy, deployAlias))
				require.NoError(t, os.Symlink(kust, kustAlias))
				// config.yaml is not classified as Kubernetes: the raw scan never reads it as a manifest.
				// Neither is the kustomization, which a render still consumes.
				services := kustomizeTestServices(t, root, deploy, replicas, shared, embedded, otherKust)
				services[0].FilePlatform[filepath.ToSlash(replicasAlias)] = "cicd"
				services[0].FilePlatform[filepath.ToSlash(deployAlias)] = "cicd"
				services[0].FilePlatform[filepath.ToSlash(kustAlias)] = "cicd"
				files := []provider.InventoryFile{
					{Path: replicasAlias, Ext: ".yaml"}, {Path: deployAlias, Ext: ".yaml"}, {Path: kustAlias, Ext: ".yaml"},
					{Path: kust, Ext: ".yaml"}, {Path: deploy, Ext: ".yaml"}, {Path: replicas, Ext: ".yaml"},
					{Path: shared, Ext: ".yaml"}, {Path: config, Ext: ".yaml"}, {Path: embedded, Ext: ".yaml"},
					{Path: otherKust, Ext: ".yaml"},
				}
				// Either entry of a link may come last: neither decides whether the other leaves the raw scan.
				if reverse {
					slices.Reverse(files)
				}
				got := renderKustomizeRoots(t.Context(), &provider.KustomizeSettings{
					Roots: []string{app, filepath.Dir(otherKust)}, RepoPath: root, MaxFileBytes: 5 << 20,
				}, nil, services, slices.Clone(files), "fragments", 15)
				paths := map[string]bool{}
				for _, f := range got {
					paths[f.Path] = true
				}
				require.Equal(t, extra == "", !paths[replicas], "a patch leaves the raw scan only when its root renders")
				require.True(t, paths[shared], "a patch another kustomization lists as a resource stays as today")
				require.True(t, paths[config], "only Kubernetes files are taken from the raw scan")
				require.True(t, paths[embedded], "a patch a generator also embeds stays as today")
				require.Equal(t, extra != "", paths[deploy], "a resource leaves the raw scan only when rendered")
				require.Equal(t, extra != "", paths[kust], "a kustomization leaves the raw scan when rendered")
				require.True(t, paths[replicasAlias], "a link another platform scans keeps its scan")
				require.True(t, paths[deployAlias], "a link another platform scans keeps its scan")
				require.True(t, paths[kustAlias], "a link another platform scans keeps its scan")
			})
		}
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
		require.NoError(t, PrepareDiskSources(ctx, fsp, services, "test", 15))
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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "overlap", 15))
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
		Build([]string{""})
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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "helm-routing", 5))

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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "routing", 5))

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
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "routing", 5))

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
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "excluded", 5))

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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "dangling-chart", 5))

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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "rendered-chart", 5))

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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "tfvars", 5))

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

// TestGetContentNegativeLimitIsUnlimited checks that a negative limit reads the whole file.
func TestGetContentNegativeLimitIsUnlimited(t *testing.T) {
	content := bytes.Repeat([]byte("x"), 3*mbConst)
	c, err := getContent(bytes.NewReader(content), make([]byte, mbConst), -1, "plan.json")
	require.NoError(t, err)
	require.Len(t, *c.Content, len(content))

	_, err = getContent(bytes.NewReader(content), make([]byte, mbConst), 1, "plan.json")
	require.Error(t, err)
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
	require.NoError(t, PrepareDiskSources(ctx, fsp, services, "unexpected-render", 5))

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
			require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", 5))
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
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "ignore-paths", 5))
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
	require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", 5))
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
	require.NoError(t, PrepareMemorySources(ctx, shared, services, "only-paths", 5))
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
		require.NoError(t, PrepareDiskSources(ctx, shared, services, "scan", 5))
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
		require.NoError(t, PrepareMemorySources(ctx, shared, services, "scan", 5))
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

const kustomizeDeployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: nginx\n"

// kustomizeRun is the outcome of one renderKustomizeRoots call over files.
type kustomizeRun struct {
	root   string
	stored model.FileMetadatas
	kept   []provider.InventoryFile
}

func (r kustomizeRun) keptPaths() []string {
	var out []string
	for _, f := range r.kept {
		rel, _ := filepath.Rel(r.root, f.Path)
		out = append(out, filepath.ToSlash(rel))
	}
	sort.Strings(out)
	return out
}

func (r kustomizeRun) storedRendered() model.FileMetadatas {
	var out model.FileMetadatas
	for _, f := range r.stored {
		if f.Kind == model.KindKUSTOMIZE {
			out = append(out, f)
		}
	}
	return out
}

// kustomizeOptions adjusts a runKustomize call.
type kustomizeOptions struct {
	// Settings edits the Kustomize settings, given the repository root.
	Settings func(root string, s *provider.KustomizeSettings)
	// Inventory narrows the files listed for the scan, given the repository root.
	Inventory func(root string, all []provider.InventoryFile) []provider.InventoryFile
	// Logs, when set, receives the render's logs, down to debug, as JSON lines.
	Logs *bytes.Buffer
}

func without(root string, names ...string) func(string, []provider.InventoryFile) []provider.InventoryFile {
	return func(root string, all []provider.InventoryFile) []provider.InventoryFile {
		drop := map[string]bool{}
		for _, n := range names {
			drop[filepath.Join(root, filepath.FromSlash(n))] = true
		}
		var kept []provider.InventoryFile
		for _, f := range all {
			if !drop[f.Path] {
				kept = append(kept, f)
			}
		}
		return kept
	}
}

// runKustomize writes files under a temp repo (a value starting with
// "symlink:" is written as a symlink to the rest of it), lists every YAML file
// in the inventory and renders the given root directories.
func runKustomize(t *testing.T, files map[string]string, roots []string, opts kustomizeOptions) kustomizeRun {
	t.Helper()
	root := t.TempDir()
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	var inventory []provider.InventoryFile
	var paths []string
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if target, ok := strings.CutPrefix(content, "symlink:"); ok {
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			if err := os.Symlink(filepath.FromSlash(target), path); err != nil {
				t.Skipf("symlinks unsupported: %v", err)
			}
		} else {
			writeFile(t, path, content)
		}
		if ext := filepath.Ext(name); ext == ".yaml" || ext == ".yml" {
			inventory = append(inventory, provider.InventoryFile{Path: path, Ext: ext})
			paths = append(paths, path)
		}
	}
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].Path < inventory[j].Path })
	services, store := buildDiskServices(t, t.Context(), []string{root})
	for _, candidate := range services {
		if candidate.Parser.Parsers.GetKind() == model.KindYAML {
			candidate.Parser.Platform = []string{"kubernetes"}
			candidate.Platforms = []string{"kubernetes"}
			candidate.ScanRoot = root
			candidate.FilePlatform = map[string]string{}
			for _, p := range paths {
				candidate.FilePlatform[filepath.ToSlash(p)] = "kubernetes"
			}
			services = []*Service{candidate}
			break
		}
	}
	settings := &provider.KustomizeSettings{RepoPath: root, MaxFileBytes: 5 << 20}
	for _, r := range roots {
		settings.Roots = append(settings.Roots, filepath.Join(root, filepath.FromSlash(r)))
	}
	if opts.Settings != nil {
		opts.Settings(root, settings)
	}
	// A scan applies the same path filters to the services' rendered files.
	if settings.Scope != nil {
		for _, s := range services {
			s.RenderedFileFilter = settings.Scope
		}
	}
	if opts.Inventory != nil {
		inventory = opts.Inventory(root, inventory)
	}
	ctx := t.Context()
	if opts.Logs != nil {
		ctx = zerolog.New(opts.Logs).Level(zerolog.DebugLevel).WithContext(ctx)
	}
	kept := renderKustomizeRoots(ctx, settings, nil, services, inventory, "kustomize", 15)
	stored, err := store.GetFiles(t.Context(), "kustomize")
	require.NoError(t, err)
	return kustomizeRun{root: root, stored: stored, kept: kept}
}

// TestKustomizeRenderedContentIsNotReferenceResolved: scalars in
// rendered output that name a YAML file are values, never references to read.
func TestKustomizeRenderedContentIsNotReferenceResolved(t *testing.T) {
	deployment := kustomizeDeployment +
		"        env:\n        - name: FROM_PARENT\n          value: ../outside.yml\n" +
		"        volumeMounts:\n        - name: cfg\n          mountPath: /etc/app\n          subPath: app.yaml\n"
	run := runKustomize(t, map[string]string{
		"app/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: cfg\n  files: [app.yaml]\n",
		"app/deploy.yaml":        deployment,
		"app/app.yaml":           "greeting: sibling-marker\n",
		"outside.yml":            "secret: outside-marker\n",
	}, []string{"app"}, kustomizeOptions{})

	rendered := run.storedRendered()
	require.NotEmpty(t, rendered)
	var deployed *model.FileMetadata
	for _, f := range rendered {
		text := fmt.Sprint(f.Document)
		require.NotContains(t, text, "outside-marker", "a file outside the render was read through a scalar")
		if f.Kustomize != nil && f.Kustomize.Kind == "Deployment" {
			deployed = f
		}
	}
	require.NotNil(t, deployed, "the Deployment must be stored")
	text := fmt.Sprint(deployed.Document)
	require.NotContains(t, text, "sibling-marker", "subPath must stay the scalar app.yaml")
	require.Contains(t, text, "subPath:app.yaml")
	require.Contains(t, text, "value:../outside.yml")
	require.True(t, strings.Contains(deployed.OriginalData, "subPath"))
}

// TestKustomizeSymlinkScopeKeepsRawCoverage: when one side of a symlinked source
// is out of scope, the render drops its copy and the raw scan keeps the side
// that is in scope.
func TestKustomizeSymlinkScopeKeepsRawCoverage(t *testing.T) {
	for name, tc := range map[string]struct{ excluded, kept string }{
		"ignored symlink, in-scope target": {excluded: "app/link.yaml", kept: "real/deploy.yaml"},
		"ignored target, in-scope symlink": {excluded: "real/deploy.yaml", kept: "app/link.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			run := runKustomize(t, map[string]string{
				"app/kustomization.yaml": "resources: [link.yaml]\n",
				"app/link.yaml":          "symlink:../real/deploy.yaml",
				"real/deploy.yaml":       kustomizeDeployment,
			}, []string{"app"}, kustomizeOptions{
				Settings: func(root string, s *provider.KustomizeSettings) {
					s.Scope = provider.NewPathFilter([]string{filepath.Join(root, filepath.FromSlash(tc.excluded))}, nil)
				},
				Inventory: without("", tc.excluded),
			})
			require.Empty(t, run.storedRendered(), "the only rendered document is reached through the excluded path")
			require.Contains(t, run.keptPaths(), tc.kept, "the raw scan keeps the in-scope side")
		})
	}
}

// TestKustomizeBaseConsumedWhenRenderRemovesItsObjects documents the decision taken as the
// default: a source file the render read is consumed even when the overlay
// deletes its objects or removes the fields a rule would flag. Scanning the
// base raw as well would report objects and settings that no longer exist in
// what is deployed.
func TestKustomizeBaseConsumedWhenRenderRemovesItsObjects(t *testing.T) {
	privileged := kustomizeDeployment + "        securityContext:\n          privileged: true\n"
	for name, overlay := range map[string]map[string]string{
		"patch delete": {
			"overlay/kustomization.yaml": "resources: [../base]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    $patch: delete\n    apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: web\n",
		},
		"json6902 remove": {
			"overlay/kustomization.yaml": "resources: [../base]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    - op: remove\n      path: /spec/template/spec/containers/0/securityContext\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\n",
				"base/deploy.yaml":        privileged,
			}
			for k, v := range overlay {
				files[k] = v
			}
			run := runKustomize(t, files, []string{"overlay"}, kustomizeOptions{})
			for _, f := range run.storedRendered() {
				require.NotContains(t, fmt.Sprint(f.Document), "privileged:true", "the render removed the setting")
			}
			require.NotContains(t, run.keptPaths(), "base/deploy.yaml", "the base must not be scanned raw once the render consumed it")
		})
	}
}

// TestKustomizeOnlyPathsKeepsDocumentsOfAnInScopeRoot is the scope rule: a
// rendered document is kept when its render root or its source is in scope, and
// dropped when any path it is known by is excluded.
func TestKustomizeOnlyPathsKeepsDocumentsOfAnInScopeRoot(t *testing.T) {
	files := map[string]string{
		"base/kustomization.yaml":    "resources: [deploy.yaml]\n",
		"base/deploy.yaml":           kustomizeDeployment,
		"overlay/kustomization.yaml": "resources: [../base]\nnamePrefix: dev-\n",
	}
	for name, tc := range map[string]struct {
		ignore, only []string
		inventory    []string
		// targets are the files the scan was pointed at; tree replaces files.
		targets      []string
		tree         map[string]string
		wantRendered bool
	}{
		"a target kustomization that is a symlink": {
			targets: []string{"overlay/kustomization.yaml"}, wantRendered: true,
			tree: map[string]string{
				"base/kustomization.yaml":    "resources: [deploy.yaml]\n",
				"base/deploy.yaml":           kustomizeDeployment,
				"overlay/real.yaml":          "resources: [../base]\nnamePrefix: dev-\n",
				"overlay/kustomization.yaml": "symlink:real.yaml",
			},
		},
		"a target source next to a kustomization": {targets: []string{"base/deploy.yaml"}, wantRendered: true},
		"only the overlay: root in scope, source outside": {
			only: []string{"overlay"}, inventory: []string{"base/kustomization.yaml", "base/deploy.yaml"}, wantRendered: true,
		},
		"only the base: source in scope, root outside": {
			only: []string{"base"}, inventory: []string{"overlay/kustomization.yaml"}, wantRendered: true,
		},
		"only an unrelated directory": {
			only: []string{"elsewhere"}, inventory: []string{"base/kustomization.yaml", "base/deploy.yaml", "overlay/kustomization.yaml"}, wantRendered: false,
		},
		"root in scope but the source ignored": {
			only: []string{"overlay"}, ignore: []string{"base/deploy.yaml"}, inventory: []string{"base/kustomization.yaml"}, wantRendered: false,
		},
		"nothing restricted": {wantRendered: true},
	} {
		t.Run(name, func(t *testing.T) {
			tree := files
			if tc.tree != nil {
				tree = tc.tree
			}
			run := runKustomize(t, tree, []string{"overlay"}, kustomizeOptions{
				Settings: func(root string, s *provider.KustomizeSettings) {
					abs := func(names []string) []string {
						var out []string
						for _, n := range names {
							out = append(out, filepath.Join(root, filepath.FromSlash(n)))
						}
						return out
					}
					var only []string
					if tc.only != nil {
						only = abs(tc.only)
					}
					s.Scope = provider.NewPathFilter(abs(tc.ignore), only)
					if tc.targets != nil {
						s.Scope = s.Scope.WithTargets(abs(tc.targets))
					}
				},
			})
			if tc.wantRendered {
				require.NotEmpty(t, run.storedRendered())
			} else {
				require.Empty(t, run.storedRendered())
			}
		})
	}
}

// TestKustomizeListSourceFallsBackToFileLevel: Kustomize inlines the items of a
// kind: List source, so one source document renders several objects. They cannot
// be told apart in the source: each is stored without a source document and the
// scan neither fails nor crashes.
func TestKustomizeListSourceFallsBackToFileLevel(t *testing.T) {
	list := "apiVersion: v1\nkind: List\nitems:\n" +
		"- apiVersion: v1\n  kind: ConfigMap\n  metadata:\n    name: one\n" +
		"- apiVersion: v1\n  kind: ConfigMap\n  metadata:\n    name: two\n"
	run := runKustomize(t, map[string]string{
		"app/kustomization.yaml": "resources: [list.yaml]\n",
		"app/list.yaml":          list,
	}, []string{"app"}, kustomizeOptions{})
	rendered := run.storedRendered()
	require.Len(t, rendered, 2)
	for _, f := range rendered {
		require.Negative(t, f.SourceDocumentIndex, "an object of a List has no source document of its own")
	}
	require.Empty(t, run.keptPaths(), "the List source and its kustomization are consumed")
}

// TestKustomizeBadKustomizationDoesNotStopOtherRoots end to end.
func TestKustomizeBadKustomizationDoesNotStopOtherRoots(t *testing.T) {
	run := runKustomize(t, map[string]string{
		"bad/kustomization.yaml":  "resources: not-a-list\nunknownField: refused\n",
		"bad/deploy.yaml":         kustomizeDeployment,
		"good/kustomization.yaml": "resources: [deploy.yaml]\n",
		"good/deploy.yaml":        kustomizeDeployment,
	}, []string{"bad", "good"}, kustomizeOptions{})
	rendered := run.storedRendered()
	require.NotEmpty(t, rendered, "the good root still renders")
	for _, f := range rendered {
		require.Equal(t, "good", f.RenderRoot)
	}
	require.Equal(t, []string{"bad/deploy.yaml", "bad/kustomization.yaml"}, run.keptPaths(),
		"the bad root's files are scanned as written")
}

// TestKustomizeLogsAMappingPanic: a root whose mapping panicked is logged at
// warn with its root, reason and redacted detail, and its stack at debug.
func TestKustomizeLogsAMappingPanic(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).Level(zerolog.DebugLevel).WithContext(t.Context())
	logUnrendered(ctx, "boom", kustomize.ReasonPanic,
		&kustomize.RenderError{Reason: kustomize.ReasonPanic, Detail: "string", Stack: []byte("goroutine 1 [running]:\nmapRecovered")})
	warn := logLine(t, &logs, "Kustomize root not rendered; its files are scanned as written")
	require.Equal(t, map[string]any{"level": "warn", "root": "boom", "reason": "panic", "detail": "string"},
		pick(warn, "level", "root", "reason", "detail"))
	stack := logLine(t, &logs, "Kustomize mapping panic")
	require.Equal(t, "debug", stack["level"])
	require.Contains(t, stack["stack"], "mapRecovered")
}

// TestKustomizeLogsWhyARootDidNotRender: the debug line of a root that did not
// render gives the start of Kustomize's error, never what it quotes of the
// input.
func TestKustomizeLogsWhyARootDidNotRender(t *testing.T) {
	for root, tc := range map[string]struct {
		kustomization, detail string
	}{
		"missing": {"resources: [nope.yaml]\n", "accumulating resources; must build at directory; not a valid directory; file does not exist (*errors.Error, *errors.errorString)"},
		// Kustomize prints the value of the source field, unquoted.
		"replacement": {
			"resources: [deploy.yaml]\nconfigMapGenerator:\n- name: s\n  literals: [P=CANARYREPLACED]\n  options: {disableNameSuffixHash: true}\n" +
				"replacements:\n- source: {kind: ConfigMap, name: s, fieldPath: data.P, options: {delimiter: \"-\", index: 3}}\n" +
				"  targets:\n  - select: {kind: Deployment}\n    fieldPaths: [metadata.annotations.a]\n    options: {create: true}\n",
			"out of bounds (*errors.errorString)",
		},
		"literal": {
			"secretGenerator:\n- name: s\n  literals: [CANARYLITERAL]\n", "loading KV pairs (*errors.Error, *errors.errorString)",
		},
		"patch": {
			"resources: [deploy.yaml]\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: test\n" +
				"      path: /spec/template/spec/containers/0/image\n      value: CANARYPATCH\n",
			"test failed (*errors.Error, *fmt.wrapError, *errors.errorString)",
		},
	} {
		var logs bytes.Buffer
		runKustomize(t, map[string]string{root + "/kustomization.yaml": tc.kustomization, root + "/deploy.yaml": kustomizeDeployment},
			[]string{root}, kustomizeOptions{Logs: &logs})
		line := logLine(t, &logs, "Kustomize root '"+root+"' not rendered: render_error")
		require.Equal(t, map[string]any{"level": "debug", "detail": tc.detail}, pick(line, "level", "detail"), root)
		require.NotContains(t, logs.String(), "CANARY", root)
	}
}

// TestKustomizeLogsUnmappedObjects: each object not mapped to its source
// document gets a debug line with why, never its kind, name or namespace,
// which may come from data.
func TestKustomizeLogsUnmappedObjects(t *testing.T) {
	unmappedLines := func(files map[string]string) ([]map[string]any, string) {
		var logs bytes.Buffer
		runKustomize(t, files, []string{"app"}, kustomizeOptions{Logs: &logs})
		var got []map[string]any
		for _, line := range logLines(t, &logs) {
			if line["message"] == "Kustomize object not mapped to its source" {
				got = append(got, line)
			}
		}
		return got, logs.String()
	}
	line := func(reason string) map[string]any {
		return map[string]any{"level": "debug", "root": "app", "reason": reason,
			"message": "Kustomize object not mapped to its source"}
	}
	got, _ := unmappedLines(map[string]string{
		"app/kustomization.yaml": "namespace: prod\nresources: [list.yaml]\n",
		"app/list.yaml": "apiVersion: v1\nkind: ConfigMapList\nitems:\n- apiVersion: v1\n  kind: ConfigMap\n  metadata:\n    name: one\n" +
			"- apiVersion: v1\n  kind: ConfigMap\n  metadata:\n    name: two\n",
	})
	require.Equal(t, []map[string]any{line("no_source_document"), line("no_source_document")}, got)

	// A replacement copies a value into a kind and a name.
	got, logs := unmappedLines(map[string]string{
		"app/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: s\n  literals: [P=CANARYNAME]\n" +
			"  options: {disableNameSuffixHash: true}\nreplacements:\n- source: {kind: ConfigMap, name: s, fieldPath: data.P}\n" +
			"  targets:\n  - select: {kind: Deployment}\n    fieldPaths: [metadata.name, kind]\n",
		"app/deploy.yaml": kustomizeDeployment,
	})
	require.ElementsMatch(t, []map[string]any{line("no_source_document"), line("generator_entry_not_matched")}, got)
	require.NotContains(t, logs, "CANARY")
}

// logLines decodes the JSON log lines in logs.
func logLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var line map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &line), raw)
		out = append(out, line)
	}
	return out
}

// logLine returns the only log line with message.
func logLine(t *testing.T, logs *bytes.Buffer, message string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, line := range logLines(t, logs) {
		if line["message"] == message {
			found = append(found, line)
		}
	}
	require.Len(t, found, 1, "log lines %q in %s", message, logs.String())
	return found[0]
}

// pick returns the fields of line named by keys.
func pick(line map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := line[k]; ok {
			out[k] = v
		}
	}
	return out
}

// TestKustomizeConsumesOnlyWhatTheRenderDelivered: a file is dropped from the raw
// scan only when a successful render delivered what it holds. A file shared with
// a root that did not render is scanned as written, and a manifest the render
// only embeds through a generator is no document of the render.
func TestKustomizeConsumesOnlyWhatTheRenderDelivered(t *testing.T) {
	privilegedPod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: job\nspec:\n  containers:\n  - name: c\n    image: busybox\n    securityContext:\n      privileged: true\n"
	for name, tc := range map[string]struct {
		files      map[string]string
		roots      []string
		wantKept   []string
		wantAbsent []string
	}{
		"a base shared with a root that failed": {
			files: map[string]string{
				"base/kustomization.yaml":          "resources: [deploy.yaml]\n",
				"base/deploy.yaml":                 kustomizeDeployment,
				"overlays/dev/kustomization.yaml":  "resources: [../../base]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    $patch: delete\n    apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: web\n",
				"overlays/prod/kustomization.yaml": "resources: [../../base, missing.yaml]\n",
			},
			roots:    []string{"overlays/dev", "overlays/prod"},
			wantKept: []string{"base/deploy.yaml", "overlays/prod/kustomization.yaml"},
		},
		"a manifest shared with a failed root that lists it directly": {
			files: map[string]string{
				"shared/deploy.yaml":      kustomizeDeployment,
				"good/kustomization.yaml": "resources: [../shared/deploy.yaml]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    $patch: delete\n    apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: web\n",
				"bad/kustomization.yaml":  "resources: [../shared/deploy.yaml, missing.yaml]\n",
			},
			roots:    []string{"good", "bad"},
			wantKept: []string{"shared/deploy.yaml"},
		},
		"a manifest in a plain directory shared with a failed root": {
			files: map[string]string{
				"base/kustomization.yaml": "resources: [sub/cm.yaml]\n",
				"base/sub/cm.yaml":        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
				"dev/kustomization.yaml":  "resources: [../base]\npatches:\n- target: {kind: ConfigMap, name: cm}\n  patch: |-\n    $patch: delete\n    apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: cm\n",
				"prod/kustomization.yaml": "resources: [../base, missing.yaml]\n",
			},
			roots:    []string{"dev", "prod"},
			wantKept: []string{"base/sub/cm.yaml"},
		},
		"a generator input of a symlinked kustomization": {
			files: map[string]string{
				"app/kustomization.yaml":         "symlink:../shared/real-kustomization.yaml",
				"shared/real-kustomization.yaml": "configMapGenerator:\n- name: templates\n  files: [job-template.yaml]\n",
				"app/job-template.yaml":          privilegedPod,
			},
			roots:    []string{"app"},
			wantKept: []string{"app/job-template.yaml"},
		},
		"a manifest read only as generator input": {
			files: map[string]string{
				"app/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: templates\n  files: [job-template.yaml]\n",
				"app/deploy.yaml":        kustomizeDeployment,
				"app/job-template.yaml":  privilegedPod,
			},
			roots:      []string{"app"},
			wantKept:   []string{"app/job-template.yaml"},
			wantAbsent: []string{"app/deploy.yaml", "app/kustomization.yaml"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := runKustomize(t, tc.files, tc.roots, kustomizeOptions{})
			kept := run.keptPaths()
			for _, p := range tc.wantKept {
				require.Contains(t, kept, p)
			}
			for _, p := range tc.wantAbsent {
				require.NotContains(t, kept, p)
			}
		})
	}
}

// TestKustomizePatchInExcludedDirectoryStillRenders: a patch file the scan scope
// excludes is still read by the render, and is not itself scanned.
func TestKustomizePatchInExcludedDirectoryStillRenders(t *testing.T) {
	run := runKustomize(t, map[string]string{
		"app/kustomization.yaml": "resources: [deploy.yaml]\npatches:\n- path: patches/fix.yaml\n",
		"app/deploy.yaml":        kustomizeDeployment,
		"app/patches/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n" +
			"      - name: c\n        securityContext:\n          privileged: true\n",
	}, []string{"app"}, kustomizeOptions{
		Settings: func(root string, s *provider.KustomizeSettings) {
			s.Scope = provider.NewPathFilter([]string{filepath.Join(root, "app", "patches")}, nil)
		},
		Inventory: without("", "app/patches/fix.yaml"),
	})
	rendered := run.storedRendered()
	require.NotEmpty(t, rendered)
	require.Contains(t, fmt.Sprint(rendered[0].Document), "privileged:true", "the excluded patch still applied")
	require.Empty(t, run.keptPaths())
}
