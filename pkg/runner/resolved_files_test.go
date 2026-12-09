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
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/storage"
	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/helm"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
)

func newYAMLResolvedService(
	t *testing.T, ctx context.Context,
) (*Service, *storage.MemoryStorage) {
	t.Helper()
	parsers, err := parser.NewBuilder(ctx).
		WithFS(vfs.DiskFS{}).
		Add(&yamlParser.Parser{}).
		Build([]string{"kubernetes"})
	require.NoError(t, err)
	require.Len(t, parsers, 1)

	trk, err := tracker.NewTracker(1)
	require.NoError(t, err)
	store := storage.NewMemoryStorage()
	service := &Service{
		Storage:   store,
		Parser:    parsers[0],
		Tracker:   trk,
		Platforms: []string{"kubernetes"},
	}
	return service, store
}

func TestPrepareResolvedScanDocumentPreparesHelmInPlace(t *testing.T) {
	nested := map[string]interface{}{
		"_dd_lines": map[string]interface{}{"name": 2},
		"name":      "widget",
	}
	document := map[string]interface{}{
		"_dd_lines": map[string]interface{}{"metadata": 1},
		"metadata":  nested,
		"versions": []interface{}{
			map[string]interface{}{
				"_dd_lines": map[string]interface{}{"name": 5},
				"name":      "v1",
			},
		},
	}

	prepared, err := prepareResolvedScanDocument(document, model.KindHELM)
	require.NoError(t, err)
	require.NotContains(t, prepared, "_dd_lines")
	require.NotContains(t, nested, "_dd_lines")
	require.NotContains(t, prepared["versions"].([]interface{})[0], "_dd_lines")
	prepared["prepared-only"] = true
	require.True(t, document["prepared-only"].(bool))
}

func TestStoreResolvedFilesParsesHelmJSONWithYAMLParser(t *testing.T) {
	ctx := context.Background()
	chartPath, err := filepath.Abs("../../test/fixtures/test_helm_with_crds")
	require.NoError(t, err)
	resolved, err := (&helm.Resolver{}).Resolve(ctx, chartPath)
	require.NoError(t, err)

	service, store := newYAMLResolvedService(t, ctx)

	service.storeResolvedFiles(ctx, resolved, model.KindHELM, "helm-crds", 15)

	files, err := store.GetFiles(ctx, "helm-crds")
	require.NoError(t, err)
	require.Len(t, files, 7)

	expectedPaths := map[string]int{
		"crds/gadget.json":               1,
		"crds/multi.yaml":                2,
		"crds/nested/device.yaml":        1,
		"crds/nested/crds/repeated.yaml": 1,
		"crds/widget.yaml":               1,
		"templates/service.yaml":         1,
	}
	for _, file := range files {
		normalized := filepath.ToSlash(file.FilePath)
		for suffix, remaining := range expectedPaths {
			if remaining > 0 && strings.HasSuffix(normalized, suffix) {
				expectedPaths[suffix]--
				if suffix == "crds/gadget.json" {
					require.Equal(t, "CustomResourceDefinition", file.Document["kind"])
					metadata, ok := file.Document["metadata"].(map[string]interface{})
					require.True(t, ok)
					require.Equal(t, "gadgets.example.com", metadata["name"])
				}
				break
			}
		}
	}
	for suffix, remaining := range expectedPaths {
		require.Zero(t, remaining, "missing stored Helm document for %s", suffix)
	}
}

func TestStoreResolvedFilesLazilyReconstructsHelmCRDLineInfo(t *testing.T) {
	ctx := context.Background()
	chartPath, err := filepath.Abs("../../test/fixtures/test_helm_with_crds")
	require.NoError(t, err)
	resolved, err := (&helm.Resolver{}).Resolve(ctx, chartPath)
	require.NoError(t, err)

	service, store := newYAMLResolvedService(t, ctx)
	expectedByName := make(map[string]map[string]interface{})
	for _, rfile := range resolved.File {
		if !rfile.IsCRD {
			continue
		}
		parsed, parseErr := service.parseResolvedFile(
			ctx, rfile.FileName, rfile.OriginalData, model.KindHELM, false, 15)
		require.NoError(t, parseErr)
		require.Greater(t, len(parsed.Docs), rfile.SourceDocumentIndex)
		expectedDocument := parsed.Docs[rfile.SourceDocumentIndex]
		metadata, ok := expectedDocument["metadata"].(map[string]interface{})
		require.True(t, ok)
		name, ok := metadata["name"].(string)
		require.True(t, ok)
		expectedByName[name] = expectedDocument
	}
	require.Len(t, expectedByName, 6)

	service.storeResolvedFiles(ctx, resolved, model.KindHELM, "lazy-crd-line-info", 15)
	files, err := store.GetFiles(ctx, "lazy-crd-line-info")
	require.NoError(t, err)

	actualCRDs := 0
	for _, file := range files {
		if file.Document["kind"] != "CustomResourceDefinition" {
			continue
		}
		actualCRDs++
		metadata, ok := file.Document["metadata"].(map[string]interface{})
		require.True(t, ok)
		name, ok := metadata["name"].(string)
		require.True(t, ok)

		require.Nil(t, file.LineInfoDocument)
		lineBeforeLoad := detector.NewDetectLine(1).DetectLine(ctx, file, "metadata.name")
		require.Greater(t, lineBeforeLoad.Line, 0)
		originalData := file.OriginalData
		require.NoError(t, file.EnsureLineInfoDocument(ctx))
		require.Equal(t, originalData, file.OriginalData)

		eagerJSON, marshalErr := json.Marshal(expectedByName[name])
		require.NoError(t, marshalErr)
		lazyJSON, marshalErr := json.Marshal(file.LineInfoDocument)
		require.NoError(t, marshalErr)
		require.JSONEq(t, string(eagerJSON), string(lazyJSON))

		lineAfterLoad := detector.NewDetectLine(1).DetectLine(ctx, file, "metadata.name")
		require.Equal(t, lineBeforeLoad, lineAfterLoad, name)
	}
	require.Equal(t, len(expectedByName), actualCRDs)
}

func TestStoreResolvedFilesKeepsRenderedLineInfoForHelmTemplates(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	service.storeResolvedFiles(ctx, model.ResolvedFiles{
		File: []model.ResolvedHelm{{
			FileName:     "chart/templates/service.yaml",
			Content:      []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
			OriginalData: []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Values.name }}\n"),
		}},
	}, model.KindHELM, "rendered-template-line-info", 15)

	files, err := store.GetFiles(ctx, "rendered-template-line-info")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.NoError(t, files[0].EnsureLineInfoDocument(ctx))
	metadata, ok := files[0].LineInfoDocument["metadata"].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "api", metadata["name"])
}

func TestStoreResolvedFilesKeepsHelmInvocation(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	original := []byte("{{- include \"first.resource\" . }}\n{{- include \"second.resource\" . }}\n")
	service.storeResolvedFiles(ctx, model.ResolvedFiles{
		File: []model.ResolvedHelm{
			{
				FileName:        "chart/templates/resources.yaml",
				Content:         []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: first\n"),
				OriginalData:    original,
				HelmInvocations: model.HelmInvocations{{RenderedLine: 1, Position: model.ResourceLine{Line: 1, Col: 0}}},
			},
			{
				FileName:        "chart/templates/resources.yaml",
				Content:         []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: second\n"),
				OriginalData:    original,
				HelmInvocations: model.HelmInvocations{{RenderedLine: 1, Position: model.ResourceLine{Line: 2, Col: 0}}},
			},
		},
	}, model.KindHELM, "helm-source-document-index", 15)

	files, err := store.GetFiles(ctx, "helm-source-document-index")
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.Equal(t, model.ResourceLine{Line: 1, Col: 0}, files[0].HelmAttribution.First())
	require.Equal(t, model.ResourceLine{Line: 2, Col: 0}, files[1].HelmAttribution.First())
}

func TestStoreResolvedFilesKeepsRenderedContentOfInvocations(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	content := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n")
	service.storeResolvedFiles(ctx, model.ResolvedFiles{
		File: []model.ResolvedHelm{{
			FileName:        "chart/templates/pod.yaml",
			Content:         content,
			OriginalData:    []byte("{{ include \"header\" . }}\n"),
			HelmInvocations: model.HelmInvocations{{RenderedLine: 1, RenderedEnd: 5, Position: model.ResourceLine{Line: 1}}},
		}},
	}, model.KindHELM, "helm-invocations", 15)

	files, err := store.GetFiles(ctx, "helm-invocations")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, string(content), files[0].HelmAttribution.RenderedContent)
}

func TestStoreResolvedFilesKeepsCRDSuppressionLines(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	original := []byte("# dd-iac-scan ignore-block\n# KICS_HELM_ID_0_1:\napiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n")
	content := []byte("\n# Source: chart/crds/widget.yaml\n" + string(original))
	service.storeResolvedFiles(ctx, model.ResolvedFiles{
		File: []model.ResolvedHelm{{
			FileName:     "chart/crds/widget.yaml",
			Content:      content,
			OriginalData: original,
			IsCRD:        true,
		}},
	}, model.KindHELM, "crd-suppression", 15)

	files, err := store.GetFiles(ctx, "crd-suppression")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, []int{1, 2, 3}, files[0].LinesIgnore)
}

func TestNewResolvedSourceDataReadsKustomizeDirectivesWithoutExtension(t *testing.T) {
	service, _ := newYAMLResolvedService(t, t.Context())
	rfile := &model.ResolvedHelm{
		FileName:     filepath.Join("repo", "app", "generated-resource"),
		OriginalData: []byte("# dd-iac-scan disable=RULE_ID\n---\napiVersion: v1\nkind: ConfigMap\n"),
		Kustomize:    &model.KustomizeAttribution{},
	}

	got := newResolvedSourceData(t.Context(), service, rfile)
	require.Equal(t, "RULE_ID", got.commands["disable"])
}

func TestStoreResolvedFilesContinuesAfterUnsupportedFile(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	resolved := model.ResolvedFiles{
		File: []model.ResolvedHelm{
			{FileName: "chart/notes.txt", Content: []byte("unsupported")},
			{
				FileName:     "chart/templates/service.yaml",
				Content:      []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
				OriginalData: []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
			},
		},
	}

	service.storeResolvedFiles(ctx, resolved, model.KindHELM, "unsupported-sibling", 15)

	files, err := store.GetFiles(ctx, "unsupported-sibling")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "chart/templates/service.yaml", files[0].FilePath)
}

func TestStoreResolvedFilesContinuesAfterMalformedFile(t *testing.T) {
	ctx := context.Background()
	service, store := newYAMLResolvedService(t, ctx)
	resolved := model.ResolvedFiles{
		File: []model.ResolvedHelm{
			{FileName: "chart/crds/broken.yaml", Content: []byte("spec: [")},
			{
				FileName:     "chart/templates/service.yaml",
				Content:      []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
				OriginalData: []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
			},
		},
	}

	service.storeResolvedFiles(ctx, resolved, model.KindHELM, "malformed-sibling", 15)

	files, err := store.GetFiles(ctx, "malformed-sibling")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "chart/templates/service.yaml", files[0].FilePath)
}

// TestStoreResolvedFilesSkipsCommentOnlyRenderedTemplate verifies that a
// rendered template that contains only comments (all range iterations
// conditionally skipped) is silently skipped — not stored and without an
// error log — while a valid sibling document of the same render is stored.
func TestStoreResolvedFilesSkipsCommentOnlyRenderedTemplate(t *testing.T) {
	var logBuf bytes.Buffer
	ctx := zerolog.New(&logBuf).WithContext(context.Background())
	service, store := newYAMLResolvedService(t, ctx)

	service.storeResolvedFiles(ctx, model.ResolvedFiles{
		File: []model.ResolvedHelm{
			{
				FileName:     "chart/templates/empty.yaml",
				Content:      []byte("# Source: chart/templates/empty.yaml\n# all iterations disabled\n"),
				OriginalData: []byte("{{- range .Values.items }}\napiVersion: v1\n{{- end }}\n"),
			},
			{
				FileName:     "chart/templates/service.yaml",
				Content:      []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
				OriginalData: []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n"),
			},
		},
	}, model.KindHELM, "comment-only-sibling", 15)

	files, err := store.GetFiles(ctx, "comment-only-sibling")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "chart/templates/service.yaml", files[0].FilePath)
	require.NotContains(t, logBuf.String(), `"level":"error"`, "comment-only output must be skipped silently, got %q", logBuf.String())
}

func TestStoreResolvedFilesSkipsHelmJSONOnJSONParser(t *testing.T) {
	ctx := context.Background()
	parsers, err := parser.NewBuilder(ctx).
		Add(&jsonParser.Parser{}).
		Build([]string{"kubernetes"})
	require.NoError(t, err)
	require.Len(t, parsers, 1)

	trk, err := tracker.NewTracker(1)
	require.NoError(t, err)
	store := storage.NewMemoryStorage()
	service := &Service{
		Storage: store,
		Parser:  parsers[0],
		Tracker: trk,
	}
	resolved := model.ResolvedFiles{
		File: []model.ResolvedHelm{{
			FileName: "chart/crds/gadget.json",
			Content:  []byte(`{"apiVersion":"v1","kind":"ConfigMap"}`),
		}},
	}

	service.storeResolvedFiles(ctx, resolved, model.KindHELM, "json-parser", 15)

	files, err := store.GetFiles(ctx, "json-parser")
	require.NoError(t, err)
	require.Empty(t, files)
}

// TestLogResolverResolveError_RedactsCredentials verifies that render failures
// are logged with URL credentials stripped. Helm surfaces the offending
// template/values fragment inside its error, so a chart whose values embed a
// database connection string would otherwise copy those credentials into the
// scanner's logs.
func TestLogResolverResolveError_RedactsCredentials(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantLevel string
	}{
		{
			name:      "unexpected render error logs at error",
			err:       errors.New(`template: chart/templates/a.yaml:3: mysql://svc:sup3rs3cret@db:3306/app`),
			wantLevel: `"level":"error"`,
		},
		{
			name:      "expected missing-values render error logs at debug",
			err:       errors.New(`nil pointer evaluating interface {}.url: mysql://svc:sup3rs3cret@db:3306/app`),
			wantLevel: `"level":"debug"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			ctx := zerolog.New(&logBuf).WithContext(context.Background())

			service := &Service{}
			reportRenderFailure(ctx, []*Service{service}, model.KindHELM, "chart", tt.err)

			logged := logBuf.String()
			require.Contains(t, logged, tt.wantLevel)
			require.Contains(t, logged, "mysql://db:3306/app")
			require.NotContains(t, logged, "sup3rs3cret")
			// Any render failure silences the raw templates' parse errors.
			require.True(t, service.isUnderFailedHelmChart("chart/templates/a.yaml"))
		})
	}
}

func TestIsExpectedHelmRenderError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil error", nil, false},
		{"nil pointer evaluating", errors.New("template: chart/templates/deploy.yaml:5:14: executing \"deploy\" at <.Values.global.name>: nil pointer evaluating interface {}.name"), true},
		{"map has no entry for key", errors.New("map has no entry for key \"datacenter\""), true},
		{"can't evaluate field", errors.New("can't evaluate field Images in type interface {}"), true},
		{"required rewritten by helm", errors.New("execution error at (chart/templates/wpa.yaml:17:3): .Values.datadog.service is required"), true},
		{"dig on nil values", errors.New("error calling dig: interface conversion: interface {} is nil, not map[string]interface {}"), true},
		{"index of nil", errors.New("error calling index: index of untyped nil"), true},
		{"len of nil", errors.New("error calling len: len of nil pointer"), true},
		{"empty value of a typed argument", errors.New("at <$.Values.image.tag>: wrong type for value; expected string; got interface {}"), true},
		{"nested in an include", errors.New(`at <include "streaming.apps.serviceAccount" $>: error calling include: template: ` +
			`c/charts/commons/templates/_labels.tpl:7:87: executing "ep.labels" at <$.Values.image.tag>: ` +
			`wrong type for value; expected string; got interface {}`), true},
		{"missing value of a typed argument", errors.New("at <$.Values.port>: invalid value; expected int"), true},
		{"wrong type for value", errors.New("at <$.Values.global.datacenter.arm_enabled>: wrong type for value; expected bool; got string"), false},
		{"range over a non-collection", errors.New("at <$.Values.shards>: range can't iterate over REPLACE_ME"), false},
		{"missing include", errors.New("error calling include: template: no template \"crawler.serviceAccountName\" associated with template \"gotpl\""), true},
		{"undefined named template", errors.New("executing \"webservice/templates/tests/tests.yaml\" at <{{template \"fullname\" .}}>: template \"fullname\" not defined"), true},
		{"invalid rendered yaml", errors.New("YAML parse error on chart/templates/job.yaml: error converting YAML to JSON: yaml: line 5"), false},
		{"unrelated render failure", errors.New("chart requires kubeVersion: >=1.20.0 which is incompatible with Kubernetes v1.14.0"), false},
		{"load error", errors.New("failed to load chart from '/repo/chart': no Chart.yaml found"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isExpectedHelmRenderError(tt.err))
		})
	}
}

func TestHelmRenderNeedsNoFiles(t *testing.T) {
	require.True(t, helmRenderNeedsNoFiles(errors.New("nil pointer evaluating interface {}.name")))
	require.True(t, helmRenderNeedsNoFiles(errors.New("execution error at (chart/templates/deploy.yaml:3:22): replicas")))
	require.True(t, helmRenderNeedsNoFiles(errors.New("execution error at (chart/templates/deploy.yaml:2:5): env required")))
	require.False(t, helmRenderNeedsNoFiles(errors.New(`error calling include: template: no template "e2e.labels" associated with template "gotpl"`)))
	require.True(t, helmRenderNeedsNoFiles(errors.New("error calling index: index of untyped nil")))
	require.True(t, helmRenderNeedsNoFiles(errors.New("wrong type for value; expected string; got interface {}")))
	require.False(t, helmRenderNeedsNoFiles(errors.New("wrong type for value; expected bool; got string")),
		"an unexpected failure still asks for the chart's files")
	require.False(t, helmRenderNeedsNoFiles(nil))
}

func TestClassifyHelmRenderError(t *testing.T) {
	require.Equal(t, helmRenderDeployTimeValue,
		classifyHelmRenderError(errors.New("execution error at (c/templates/a.yaml:3:5): value is required")))
	require.Equal(t, helmRenderMissingHelper,
		classifyHelmRenderError(errors.New(`error calling include: template: no template "common.names.fullname" associated with template "gotpl"`)))
	require.Equal(t, helmRenderUnexpected, classifyHelmRenderError(errors.New(`template: c/templates/a.yaml:3: function "tpll" not defined`)))
	require.Equal(t, helmRenderUnexpected, classifyHelmRenderError(nil))
}

func TestUnrenderedHelmChartsSummary(t *testing.T) {
	var logBuf bytes.Buffer
	ctx := zerolog.New(&logBuf).Level(zerolog.WarnLevel).WithContext(context.Background())
	u := &unrenderedHelmCharts{}
	u.log(ctx)
	require.Empty(t, logBuf.String(), "nothing to report")

	u.record(errors.New("nil pointer evaluating interface {}.name"))
	u.record(errors.New("execution error at (c/templates/a.yaml:1:1): required"))
	u.record(errors.New(`no template "lib.name" associated with template "gotpl"`))
	u.record(errors.New("chart requires kubeVersion"))
	u.log(ctx)

	require.Contains(t, logBuf.String(), `"level":"warn"`)
	require.Contains(t, logBuf.String(), "3 Helm charts could not be rendered")
	require.Contains(t, logBuf.String(), "deploy-time values: 2, helpers from charts outside the scan: 1")
}

func TestUnrenderedHelmChartsReportsFilledCharts(t *testing.T) {
	var logBuf bytes.Buffer
	ctx := zerolog.New(&logBuf).Level(zerolog.InfoLevel).WithContext(context.Background())
	u := &unrenderedHelmCharts{}
	u.recordRendered(&model.ResolvedFiles{})
	u.log(ctx)
	require.Empty(t, logBuf.String(), "charts rendered as they are need no report")

	u.recordRendered(&model.ResolvedFiles{DeployTimeValuesFilled: true})
	u.recordRendered(&model.ResolvedFiles{DeployTimeValuesFilled: true})
	u.log(ctx)
	require.Contains(t, logBuf.String(), `"level":"info"`)
	require.Contains(t, logBuf.String(), "2 Helm charts need values only a deployment supplies")
}

func TestIsUnderFailedHelmChart(t *testing.T) {
	svc := &Service{}
	svc.recordFailedHelmChart("/repo/charts/watchdog", nil)
	svc.recordFailedHelmChart("/repo/charts/ingester/", nil)

	tests := []struct {
		name     string
		filePath string
		want     bool
	}{
		{"direct child template", "/repo/charts/watchdog/templates/deploy.yaml", true},
		{"nested path", "/repo/charts/watchdog/templates/subdir/cm.yaml", true},
		{"trailing-slash chart normalised", "/repo/charts/ingester/templates/svc.yaml", true},
		{"sibling chart not matched", "/repo/charts/other/templates/deploy.yaml", false},
		{"chart root itself not matched", "/repo/charts/watchdog", false},
		{"unrelated file", "/repo/main.tf", false},
		// Non-template chart files must not be suppressed: genuine YAML errors there
		// are real bugs, not expected Go-template fallout.
		{"values.yaml not suppressed", "/repo/charts/watchdog/values.yaml", false},
		{"crds not suppressed", "/repo/charts/watchdog/crds/my-crd.yaml", false},
		{"Chart.yaml not suppressed", "/repo/charts/watchdog/Chart.yaml", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, svc.isUnderFailedHelmChart(tt.filePath))
		})
	}
}

func TestUnrenderedHelmChart_DeepestChartRenders(t *testing.T) {
	svc := &Service{}
	parent := &model.UnrenderedChart{Chart: "parent"}
	sub := &model.UnrenderedChart{Chart: "sub"}
	svc.recordFailedHelmChart("/repo/parent", parent)
	svc.recordFailedHelmChart("/repo/parent/charts/sub", sub)

	require.Same(t, parent, svc.unrenderedHelmChart("/repo/parent/templates/deploy.yaml"))
	require.Same(t, parent, svc.unrenderedHelmChart("/repo/parent/templates/nested/cm.yaml"))
	require.Same(t, sub, svc.unrenderedHelmChart("/repo/parent/charts/sub/templates/deploy.yaml"))
	require.Nil(t, svc.unrenderedHelmChart("/repo/parent/charts/sub/values.yaml"))
	require.Nil(t, svc.unrenderedHelmChart("/repo/other/templates/deploy.yaml"))
}

func TestIsUnderFailedHelmChart_NilMap(t *testing.T) {
	// Before any chart has failed, the map is nil; iterating it must be a no-op.
	svc := &Service{}
	require.False(t, svc.isUnderFailedHelmChart("/repo/charts/anything/templates/deploy.yaml"))
}

func TestIsUnderFailedHelmChart_RelativeRoot(t *testing.T) {
	// filepath.Walk(".") reports children as "templates/deploy.yaml" (no leading "./"),
	// so prefix matching must work even when the chart dir is relative.
	svc := &Service{}
	svc.recordFailedHelmChart(".", nil)

	require.True(t, svc.isUnderFailedHelmChart("templates/deploy.yaml"))
	require.True(t, svc.isUnderFailedHelmChart("templates/subdir/cm.yaml"))
	// Non-template files in the same chart must not be suppressed.
	require.False(t, svc.isUnderFailedHelmChart("values.yaml"))
	require.False(t, svc.isUnderFailedHelmChart("crds/my-crd.yaml"))
	// An absolute path outside cwd must not match.
	require.False(t, svc.isUnderFailedHelmChart("/other/repo/templates/deploy.yaml"))
}

func TestIsCommentOnlyContent(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
		want    bool
	}{
		{"empty", []byte(""), true},
		{"blank lines only", []byte("\n\n"), true},
		{"all comments", []byte("# foo\n# bar"), true},
		// isCommentOnlyContent is called on post-split segments, so --- never
		// appears in practice, but the function correctly rejects it as a non-comment.
		{"yaml separator is not a comment", []byte("---\n# comment"), false},
		{"real yaml line", []byte("foo: 1"), false},
		{"comment then yaml", []byte("# ok\nfoo: 1"), false},
		{"whitespace then yaml", []byte("  foo: bar"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isCommentOnlyContent(tt.content))
		})
	}
}

func TestFilterHelmGeneratedLines(t *testing.T) {
	// Rendered Helm split content that resembles real scanner output.
	// Line 1: empty
	// Line 2: # Source: … (Helm-generated)
	// Line 3: # KICS_HELM_ID_0_2: (scanner-injected)
	// Line 4: apiVersion: apps/v1
	// Line 5: kind: Deployment
	// Line 6: # some user comment
	// Line 7: metadata:
	renderedContent := []byte("\n# Source: dsm-demo/templates/deployment.yaml\n# KICS_HELM_ID_0_2:\napiVersion: apps/v1\nkind: Deployment\n# some user comment\nmetadata:\n")

	tests := []struct {
		name        string
		content     []byte
		ignoreLines []int
		want        []int
	}{
		{
			name:        "removes Source and KICS_HELM_ID lines",
			content:     renderedContent,
			ignoreLines: []int{2, 3, 6},
			want:        []int{6},
		},
		{
			name:        "keeps user comment lines untouched",
			content:     renderedContent,
			ignoreLines: []int{6, 7},
			want:        []int{6, 7},
		},
		{
			name:        "no generated lines present — input unchanged",
			content:     renderedContent,
			ignoreLines: []int{4, 5, 7},
			want:        []int{4, 5, 7},
		},
		{
			name:        "empty ignore list stays empty",
			content:     renderedContent,
			ignoreLines: []int{},
			want:        []int{},
		},
		{
			name:        "out-of-range line numbers are kept as-is",
			content:     renderedContent,
			ignoreLines: []int{99, 100},
			want:        []int{99, 100},
		},
		{
			name:        "only generated lines — all removed",
			content:     renderedContent,
			ignoreLines: []int{2, 3},
			want:        []int{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filterHelmGeneratedLines(tt.content, tt.ignoreLines)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestFilterHelmGeneratedLines_DDIacScanCommentKept(t *testing.T) {
	// Content where the dd-iac-scan directive appears alongside generated headers.
	// Line 1: empty
	// Line 2: # Source: chart/templates/deploy.yaml
	// Line 3: # KICS_HELM_ID_0_0:
	// Line 4: # dd-iac-scan ignore-block
	// Line 5: apiVersion: apps/v1
	content := []byte("\n# Source: chart/templates/deploy.yaml\n# KICS_HELM_ID_0_0:\n# dd-iac-scan ignore-block\napiVersion: apps/v1\n")

	// Suppose processBlock added lines 4 and 5 (not 2 and 3, since it anchors to
	// apiVersion.Line and apiVersion.Line-1). But even if 2 and 3 were included,
	// they should be removed while 4 stays.
	ignoreLines := []int{2, 3, 4, 5}
	got := filterHelmGeneratedLines(content, ignoreLines)

	// Lines 2 and 3 are generated; lines 4 and 5 are real content.
	require.Equal(t, []int{4, 5}, got)
}

type excludedPaths map[string]bool

func (e excludedPaths) ExcludesAny(paths ...string) bool {
	for _, p := range paths {
		if e[p] {
			return true
		}
	}
	return false
}

// A rendered file is dropped when the filters leave out the file it was
// detected in or the place it is reported at.
func TestWithoutExcludedFiles(t *testing.T) {
	archived := &model.ReportedLocation{Path: "app/Chart.yaml", Line: 5}
	resFiles := model.ResolvedFiles{File: []model.ResolvedHelm{
		{FileName: "app/templates/cm.yaml"},
		{FileName: "lib/templates/cm.yaml"},
		{FileName: "app/charts/pkg/templates/cm.yaml", Reported: archived},
		{FileName: "web/charts/pkg/templates/cm.yaml", Reported: &model.ReportedLocation{Path: "web/Chart.yaml"}},
	}}
	got := withoutExcludedFiles(context.Background(), excludedPaths{
		"lib/templates/cm.yaml":            true,
		"app/charts/pkg/templates/cm.yaml": true,
		"web/Chart.yaml":                   true,
	}, "app", resFiles)
	require.Equal(t, []model.ResolvedHelm{{FileName: "app/templates/cm.yaml"}}, got.File)
}

func TestPrepareChartBatchesOrdersSharedRenders(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	lib := filepath.Join(root, "lib")
	web := filepath.Join(root, "web")
	roots := []string{app, lib, web}
	const dependency = "dependencies:\n- name: lib\n  version: 1.0.0\n  repository: file://../lib\n"
	writeFile(t, filepath.Join(app, "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 1.0.0\n"+dependency)
	writeFile(t, filepath.Join(web, "Chart.yaml"), "apiVersion: v2\nname: web\nversion: 1.0.0\n"+dependency)
	writeFile(t, filepath.Join(web, "values.yaml"), "lib:\n  message: overridden\n")
	writeFile(t, filepath.Join(lib, "Chart.yaml"), "apiVersion: v2\nname: lib\nversion: 1.0.0\n")
	writeFile(t, filepath.Join(lib, "templates", "cm.yaml"), `apiVersion: v1
kind: ConfigMap
metadata: {name: lib}
data:
  message: {{ .Values.message | default "original" | quote }}
`)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	service, storage := newYAMLResolvedService(t, ctx)
	service.ScanRoot = root
	resolver := helm.NewResolver(nil).WithChartRoots(roots)
	libRendered := make(chan struct{})
	webStarted := make(chan struct{})
	const scanID = "shared-helm-render"
	render := prepareChartBatches(utils.PoolOptions{Workers: 2}, func(ctx context.Context, chartRoot string) (resolvedChart, bool) {
		switch chartRoot {
		case app:
			select {
			case <-libRendered:
			case <-ctx.Done():
				return resolvedChart{}, false
			}
		case lib:
			defer close(libRendered)
		case web:
			close(webStarted)
		}
		files, err := resolver.Resolve(ctx, chartRoot)
		if !assert.NoError(t, err) || !assert.Len(t, files.File, 1) {
			return resolvedChart{}, false
		}
		return resolvedChart{path: chartRoot, kind: model.KindHELM, files: files}, true
	}, func(ctx context.Context, chart *resolvedChart) {
		if chart.path == app {
			// Completing the other worker's store lets Web start while
			// App is still storing its render.
			select {
			case <-webStarted:
			case <-ctx.Done():
				assert.NoError(t, ctx.Err(), "a completed worker must let the next render start")
			}
		}
		service.storeResolvedFiles(ctx, chart.files, chart.kind, scanID, 15)
	})
	rendered, err := render(ctx, roots)
	require.NoError(t, err)
	require.Equal(t, []bool{true, true, true}, rendered)

	files, err := storage.GetFiles(ctx, scanID)
	require.NoError(t, err)
	require.Len(t, files, 2)
	files.SortByDocumentKey()
	for i, chart := range []string{"app", "web"} {
		key := model.DocumentKey{
			Path:          model.DocumentPath("lib/templates/cm.yaml", "", nil),
			Kind:          model.KindHELM,
			Platform:      service.Parser.DocumentPlatform(),
			ResolverRoot:  model.DocumentPath(chart, "", nil),
			RenderedPath:  chart + "/charts/lib/templates/cm.yaml",
			SplitPosition: 1,
		}
		require.Equal(t, key, files[i].DocumentKey)
		require.Equal(t, key.ID(), files[i].ID)
	}
	require.Equal(t, map[string]any{"message": "original"}, files[0].Document["data"])
	require.Equal(t, map[string]any{"message": "overridden"}, files[1].Document["data"])
}

func TestPrepareChartBatchesReturnsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	go func() {
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
		}
	}()
	render := prepareChartBatches(utils.PoolOptions{Workers: 2, CPUBound: true},
		func(workerCtx context.Context, root string) (resolvedChart, bool) {
			if root == "first" {
				close(started)
				<-workerCtx.Done()
			}
			return resolvedChart{}, false
		}, func(context.Context, *resolvedChart) {})
	_, err := render(ctx, []string{"first", "second"})
	require.ErrorIs(t, err, context.Canceled)
}

func TestBlankPlainComments(t *testing.T) {
	content := "# header\na: 1\n# dd-iac-scan ignore-line\n# note\nb: 2\n  # plain\n\n#\nc: 3 # inline\n"
	want := "\na: 1\n# dd-iac-scan ignore-line\n# note\nb: 2\n\n\n\nc: 3 # inline\n"
	require.Equal(t, want, string(blankPlainComments([]byte(content))))
}

func TestHelmOrdinaryCommentDoesNotSuppressTheLineBelowIt(t *testing.T) {
	template := "kind: Pod\nspec:\n  initContainers:\n    # Wait for tracking service\n" +
		"    {{- include \"wait\" . | nindent 4 }}\n  containers:\n    - name: a\n"
	suppressed := "kind: Pod\nspec:\n  initContainers:\n    # dd-iac-scan ignore-line\n" +
		"    - name: init\n  containers:\n    - name: a\n"
	s := &Service{Parser: yamlParserOf(t)}
	lines, err := s.getOriginalIgnoreLines(context.Background(), "t.yaml", []byte(template), model.KindHELM, false, 15)
	require.NoError(t, err)
	require.Empty(t, lines)
	lines, err = s.getOriginalIgnoreLines(context.Background(), "t.yaml", []byte(suppressed), model.KindHELM, false, 15)
	require.NoError(t, err)
	require.Contains(t, lines, 5)
}

func TestBlankPlainCommentsKeepsOnlyDirectives(t *testing.T) {
	for _, tt := range []struct {
		name, comment string
		kept          bool
	}{
		{"mention", "# Report this init container through dd-iac-scan", false},
		{"mention at start", "# dd-iac-scan is run in CI", false},
		{"ignore-line", "# dd-iac-scan ignore-line", true},
		{"ignore-block", "  #dd-iac-scan ignore-block", true},
		{"disable rule", "# dd-iac-scan disable=Some_Rule", true},
		{"uppercase", "# DD-IAC-SCAN ignore-line", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := string(blankPlainComments([]byte("a: 1\n" + tt.comment + "\nb: 2\n")))
			if tt.kept {
				require.Contains(t, got, tt.comment)
			} else {
				require.Equal(t, "a: 1\n\nb: 2\n", got)
			}
		})
	}
}

func TestBlankPlainCommentsLeavesScalarsAlone(t *testing.T) {
	for _, tt := range []struct{ name, content, kept string }{
		{"double quoted", "k: \"first\n  # last\"\n# gone\nb: 2\n", "# last\""},
		{"single quoted", "k: 'it''s\n  # last'\n# gone\nb: 2\n", "# last'"},
		{"escaped quote", "k: \"a \\\"\n  # still\"\n# gone\nb: 2\n", "# still\""},
		{"block scalar", "k: |\n  one\n  # two\n# gone\nb: 2\n", "# two"},
		{"quote in a word", "k: it's\n# gone\nb: 2\n", "it's"},
		{"quote in a note", "k: v # it's\n# gone\nb: 2\n", "# it's"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := string(blankPlainComments([]byte(tt.content)))
			require.NotContains(t, got, "# gone")
			require.Contains(t, got, tt.kept)
			require.Equal(t, strings.Count(tt.content, "\n"), strings.Count(got, "\n"))
		})
	}
}

func TestHelmQuotedScalarEndingInHashDoesNotLoseSuppression(t *testing.T) {
	template := "kind: ConfigMap\nmetadata:\n  annotations:\n    note: \"first\n      # last\"\n  name: x\n" +
		"# dd-iac-scan ignore-line\ndata: {{ .V }}\n"
	s := &Service{Parser: yamlParserOf(t)}
	lines, err := s.getOriginalIgnoreLines(context.Background(), "t.yaml", []byte(template), model.KindHELM, false, 15)
	require.NoError(t, err)
	require.Contains(t, lines, 8)
}

func TestHelmOrdinaryMentionDoesNotSuppressTheLineBelowIt(t *testing.T) {
	template := "kind: Pod\nspec:\n  initContainers:\n    # Report this init container through dd-iac-scan\n" +
		"    {{- include \"wait\" . | nindent 4 }}\n  containers:\n    - name: a\n"
	s := &Service{Parser: yamlParserOf(t)}
	lines, err := s.getOriginalIgnoreLines(context.Background(), "t.yaml", []byte(template), model.KindHELM, false, 15)
	require.NoError(t, err)
	require.Empty(t, lines)
}

func yamlParserOf(t *testing.T) *parser.Parser {
	t.Helper()
	parsers, err := parser.NewBuilder(context.Background()).Add(&yamlParser.Parser{}).Build([]string{""})
	require.NoError(t, err)
	require.NotEmpty(t, parsers)
	return parsers[0]
}
