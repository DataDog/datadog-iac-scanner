/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/stretchr/testify/assert"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/open-policy-agent/opa/v1/cover"
)

// stubQueriesSource is an in-memory [source.QueriesSource] that returns a
// fixed slice of query metadata and a trivial rego library for any platform.
type stubQueriesSource struct {
	queries []model.QueryMetadata
}

func (s *stubQueriesSource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *stubQueriesSource) GetQueryLibrary(_ context.Context, platform string) (source.RegoLibraries, error) {
	return source.RegoLibraries{
		LibraryCode:      "package generic." + platform + "\n",
		LibraryInputData: "{}",
	}, nil
}

// inspectorOpts configures [newTestInspector]; zero values yield an inspector
// with no rules. Set `querySource` to plug in a custom QueriesSource (e.g. a
// gomock) instead of the default in-memory stub backed by `queries`.
type inspectorOpts struct {
	queries                 []model.QueryMetadata
	querySource             source.QueriesSource
	queryParameters         *source.QueryInspectorParameters
	repoPath                string
	needsLog                bool
	numWorkers              int
	vb                      VulnerabilityBuilder
	tracker                 Tracker
	flagEvaluator           featureflags.FlagEvaluator
	useRulesCache           bool
	inventory               InventorySink
	compactFindingsAtDecode bool
	scopedValidator         ScopedValidator
	// fs is the filesystem of the inspector, the disk when nil.
	fs vfs.FS
}

// newTestInspector runs the real [NewInspector] against a configurable
// [source.QueriesSource] so callers get the production constructor wiring
// without loading any rules from disk.
func newTestInspector(t testing.TB, opts inspectorOpts) *Inspector {
	t.Helper()

	if opts.querySource == nil {
		opts.querySource = &stubQueriesSource{queries: opts.queries}
	}
	if opts.queryParameters == nil {
		opts.queryParameters = &source.QueryInspectorParameters{}
	}
	if opts.repoPath == "" {
		opts.repoPath = "."
	}
	if opts.numWorkers == 0 {
		opts.numWorkers = 1
	}
	if opts.vb == nil {
		opts.vb = func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
			_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
			return &model.Vulnerability{}, nil
		}
	}
	if opts.tracker == nil {
		opts.tracker = &tracker.CITracker{}
	}
	if opts.flagEvaluator == nil {
		opts.flagEvaluator = featureflags.NewLocalEvaluator()
	}
	if opts.fs == nil {
		opts.fs = vfs.DiskFS{}
	}

	ins, err := NewInspector(context.Background(), &InspectorOptions{
		QueriesSource:           opts.querySource,
		VulnBuilder:             opts.vb,
		Tracker:                 opts.tracker,
		QueryParams:             opts.queryParameters,
		RepoPath:                opts.repoPath,
		NeedsLog:                opts.needsLog,
		NumWorkers:              opts.numWorkers,
		FlagEvaluator:           opts.flagEvaluator,
		FS:                      opts.fs,
		UseRulesCache:           opts.useRulesCache,
		Inventory:               opts.inventory,
		CompactFindingsAtDecode: opts.compactFindingsAtDecode,
		ScopedValidator:         opts.scopedValidator,
	})
	require.NoError(t, err)
	return ins
}

func TestInspector_CoverageReport(t *testing.T) {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: io.Discard})

	report := cover.Report{Coverage: 75.5, Files: map[string]*cover.FileReport{}}
	c := &Inspector{coverageReport: report}

	c.EnableCoverageReport()
	require.True(t, c.enableCoverageReport)
	require.Equal(t, report, c.GetCoverageReport())
}

// TestNewInspector smoke-tests the [NewInspector] wiring: vb, tracker, and
// the queries returned by the source must flow through to the resulting
// inspector unchanged.
func TestNewInspector(t *testing.T) {
	track := &tracker.CITracker{}
	queries := []model.QueryMetadata{
		{
			Query:       "stub_terraform_rule",
			Content:     "package stub_terraform_rule\n",
			InputData:   "{}",
			Platform:    "terraform",
			Metadata:    map[string]interface{}{"id": "stub-terraform"},
			Aggregation: 1,
		},
		{
			Query:       "stub_common_rule",
			Content:     "package stub_common_rule\n",
			InputData:   "{}",
			Platform:    "common",
			Metadata:    map[string]interface{}{"id": "stub-common"},
			Aggregation: 1,
		},
	}

	ins := newTestInspector(t, inspectorOpts{
		queries:  queries,
		tracker:  track,
		needsLog: true,
	})

	require.NotNil(t, ins.vb, "vulnerability builder should be wired")
	require.Same(t, track, ins.tracker, "tracker should be the one we passed in")
	require.NotNil(t, ins.QueryLoader, "query loader should be initialized")
	require.Equal(t, queries, ins.QueryLoader.QueriesMetadata,
		"queries supplied by the source should flow through to QueryLoader")
}

func TestEngine_contains(t *testing.T) {
	type args struct {
		s []string
		e string
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "test_contains_common",
			args: args{
				s: []string{""},
				e: "common",
			},
			want: true,
		},
		{
			name: "test_contains_k8s",
			args: args{
				s: []string{"kubernetes"},
				e: "k8s",
			},
			want: true,
		},
		{
			name: "test_contains_terraform",
			args: args{
				s: []string{"terraform", "cloudformation"},
				e: "terraform",
			},
			want: true,
		},
		{
			name: "test_not_contains",
			args: args{
				s: []string{"cloudformation"},
				e: "terraform",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := contains(tt.args.s, tt.args.e)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestEngine_canonicalPlatformKey(t *testing.T) {
	cases := map[string]string{
		"k8s":                  "kubernetes",
		"Kubernetes":           "kubernetes",
		"K8S":                  "kubernetes",
		"bicep":                "azureresourcemanager",
		"Bicep":                "azureresourcemanager",
		"azureResourceManager": "azureresourcemanager",
		"cloudFormation":       "cloudformation",
		"serverlessFW":         "serverlessfw",
		"Ansible":              "ansible",
		"terraform":            "terraform",
		"common":               "common",
	}
	for in, want := range cases {
		require.Equal(t, want, canonicalPlatformKey(in), "canonicalPlatformKey(%q)", in)
	}
}

func TestEngine_platformBucketKeys(t *testing.T) {
	cases := map[string][]string{
		"":           nil,
		"ansible":    {"ansible"},
		"k8s":        {"kubernetes"},
		"kubernetes": {"kubernetes"},
		"bicep":      {"azureresourcemanager"},
		"terraform":  {"terraform"},
		"knative":    {"knative", "kubernetes"},
		"Knative":    {"knative", "kubernetes"},
		// Crossplane has its own queries and is classified consistently by the
		// sink, so it maps to a single bucket (no kubernetes fan-out).
		"crossplane":   {"crossplane"},
		"serverlessfw": {"serverlessfw", "cloudformation"},
		"serverlessFW": {"serverlessfw", "cloudformation"},
	}
	for in, want := range cases {
		require.Equal(t, want, platformBucketKeys(in), "platformBucketKeys(%q)", in)
	}
}

func Test_partitionDocsByPlatform(t *testing.T) {
	filesMap := map[string]*model.FileMetadata{
		"ansible-id":      {ID: "ansible-id", Platform: "ansible"},
		"k8s-id":          {ID: "k8s-id", Platform: "kubernetes"},
		"unknown-id":      {ID: "unknown-id", Platform: ""},
		"query-k8s-id":    {ID: "query-k8s-id", Platform: "k8s"},
		"knative-id":      {ID: "knative-id", Platform: "knative"},
		"crossplane-id":   {ID: "crossplane-id", Platform: "crossplane"},
		"serverlessfw-id": {ID: "serverlessfw-id", Platform: "serverlessfw"},
	}
	combined := []model.Document{
		{"id": "ansible-id", "playbooks": []interface{}{}},
		{"id": "k8s-id", "apiVersion": "v1", "kind": "Pod"},
		{"id": "unknown-id", "foo": "bar"},
		{"id": "query-k8s-id", "apiVersion": "v1", "kind": "Service"},
		{"id": "knative-id", "apiVersion": "serving.knative.dev/v1", "kind": "Service"},
		{"id": "crossplane-id", "apiVersion": "s3.aws.crossplane.io/v1beta1", "kind": "Bucket"},
		{"id": "serverlessfw-id", "service": "my-svc", "provider": map[string]interface{}{}},
	}

	all, bucketsPerDoc, unknown := partitionDocsByPlatform(filesMap, combined, nil)

	require.Len(t, all, 7)
	require.Len(t, unknown, 1)
	require.Equal(t, "unknown-id", all[unknown[0]].(map[string]interface{})["id"])
	bucketOf := func(id string) []string {
		for i, doc := range all {
			if doc.(map[string]interface{})["id"] == id {
				return bucketsPerDoc[i]
			}
		}
		return nil
	}
	require.Equal(t, []string{"ansible"}, bucketOf("ansible-id"))
	// Knative docs are also scanned by Kubernetes rules; the kubernetes bucket
	// holds the two k8s docs plus the knative one.
	require.Equal(t, []string{"knative", "kubernetes"}, bucketOf("knative-id"))
	require.Equal(t, []string{"kubernetes"}, bucketOf("k8s-id"))
	// Crossplane is classified consistently and has its own queries, so it maps
	// to a single bucket and is not mirrored into kubernetes.
	require.Equal(t, []string{"crossplane"}, bucketOf("crossplane-id"))
	// Serverless Framework docs are scanned by both ServerlessFW and CloudFormation rules.
	require.Equal(t, []string{"serverlessfw", "cloudformation"}, bucketOf("serverlessfw-id"))
	require.Nil(t, bucketOf("unknown-id"))
}

func TestInterfaceToPayloadValueMatchesExistingTransformation(t *testing.T) {
	shared := map[string]interface{}{"name": "example", "encoded": `jsonencode({foo = "bar"})`}
	input := map[string]interface{}{
		"document": []interface{}{
			map[string]interface{}{
				"id":       "one",
				"resource": shared,
				"mirror":   map[string]interface{}{"resource": shared},
			},
		},
	}
	inspector := &Inspector{}

	raw, err := ast.InterfaceToValue(input)
	require.NoError(t, err)
	want := inspector.TransformJsonencodeInPayload(context.Background(), raw)
	got, err := inspector.interfaceToPayloadValue(
		context.Background(),
		input,
		newPayloadHashCons(),
	)

	require.NoError(t, err)
	require.Equal(t, want.String(), got.String())
}

func TestTransformJsonencodeInPayloadLeavesSuffixExpressionUnchanged(t *testing.T) {
	input := ast.String(`${jsonencode(each.value.role_name_patterns)}.exists(r, attribute.aws_role.matches(r))`)
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())

	got := (&Inspector{}).TransformJsonencodeInPayload(ctx, input)

	require.Equal(t, input, got)
	require.Empty(t, logs.String())
}

func TestBuildPlatformPayloadsReusesEquivalentFullPayload(t *testing.T) {
	filesMap := map[string]*model.FileMetadata{
		"terraform-id": {ID: "terraform-id", Platform: "terraform"},
	}
	documents := []model.Document{
		{"id": "terraform-id", "resource": map[string]interface{}{"test": map[string]interface{}{}}},
	}
	queries := []model.QueryMetadata{
		{Platform: "terraform"},
		{Platform: "common"},
	}

	payloads, err := (&Inspector{}).buildPlatformPayloads(
		context.Background(),
		filesMap,
		documents,
		nil,
		queries,
	)

	require.NoError(t, err)
	require.Equal(
		t,
		reflect.ValueOf(payloads.full).Pointer(),
		reflect.ValueOf(payloads.byPlatform["terraform"]).Pointer(),
	)
}

func TestBuildPlatformPayloadsSharesSubtreesAndReleases(t *testing.T) {
	// Two kubernetes files with identical content share every child map (the
	// shared-parse cache hands each file a fresh top-level map), exactly like
	// duplicate files in community-operators.
	sharedChild := map[string]interface{}{"spec": map[string]interface{}{"paused": false}}
	filesMap := map[string]*model.FileMetadata{
		"k8s-1": {ID: "k8s-1", Platform: "kubernetes", Document: model.Document{
			"id": "k8s-1", "file": "a.yaml", "kind": "Pod", "metadata": sharedChild}},
		"k8s-2": {ID: "k8s-2", Platform: "kubernetes", Document: model.Document{
			"id": "k8s-2", "file": "b.yaml", "kind": "Pod", "metadata": sharedChild}},
	}
	combined := []model.Document{filesMap["k8s-1"].Document, filesMap["k8s-2"].Document}
	queries := []model.QueryMetadata{{Platform: "k8s"}}

	inspector := &Inspector{releaseDocumentsAfterPayload: true}
	payloads, err := inspector.buildPlatformPayloads(
		context.Background(), filesMap, combined, nil, queries)
	require.NoError(t, err)

	// Progressive release: every source document is dropped after conversion.
	for id, f := range filesMap {
		require.Nil(t, f.Document, "document for %s should be released", id)
	}

	// The shared child subtree converts to a single ast.Value: both payload
	// entries hold the same metadata object.
	obj := payloads.byPlatform["kubernetes"].(ast.Object)
	docs := obj.Get(ast.StringTerm("document"))
	arr := docs.Value.(*ast.Array)
	require.Equal(t, 2, arr.Len())
	meta1 := arr.Elem(0).Value.(ast.Object).Get(ast.StringTerm("metadata")).Value
	meta2 := arr.Elem(1).Value.(ast.Object).Get(ast.StringTerm("metadata")).Value
	require.Equal(t, reflect.ValueOf(meta1).Pointer(), reflect.ValueOf(meta2).Pointer(),
		"shared child subtrees must map to one ast.Value")
}

// scopeDocIDs decodes the ids of the documents held by a scope payload.
func scopeDocIDs(t *testing.T, payload ast.Value) []string {
	t.Helper()
	docs := payload.(ast.Object).Get(ast.StringTerm("document")).Value.(*ast.Array)
	ids := make([]string, 0, docs.Len())
	for i := 0; i < docs.Len(); i++ {
		id := docs.Elem(i).Value.(ast.Object).Get(ast.StringTerm("id")).Value.(ast.String)
		ids = append(ids, string(id))
	}
	return ids
}

func TestRenderRootsPerDoc(t *testing.T) {
	filesMap := map[string]*model.FileMetadata{
		"root-a":  {ID: "root-a", Platform: "kubernetes", RenderRoot: "overlays/a"},
		"root-b":  {ID: "root-b", Platform: "kubernetes", RenderRoot: "."},
		"raw":     {ID: "raw", Platform: "kubernetes"},
		"unknown": {ID: "unknown", Platform: ""},
	}
	docs := []interface{}{
		map[string]interface{}{"id": "root-a"},
		map[string]interface{}{"id": "unknown"},
		map[string]interface{}{"id": "raw"},
		map[string]interface{}{"id": "root-b"},
	}

	require.Nil(t, renderRootsPerDoc(map[string]*model.FileMetadata{}, docs))

	roots := renderRootsPerDoc(filesMap, docs)
	require.NotNil(t, roots)
	require.Equal(t, []string{"overlays/a", "", "", "."}, roots)
}

func TestKubernetesScopes(t *testing.T) {
	docTerm := func(id string) *ast.Term {
		return ast.MustParseTerm(fmt.Sprintf(`{"id": %q}`, id))
	}

	// No render root anywhere: no scopes, rules evaluate the plain payload.
	require.Nil(t, kubernetesScopes(nil, nil, [][]string{{"kubernetes"}}, nil))

	// Every Kubernetes doc is raw: one implicit scope, not worth splitting.
	terms := []*ast.Term{docTerm("raw-1"), docTerm("raw-2")}
	require.Nil(t, kubernetesScopes([]string{"", ""}, terms, [][]string{{"kubernetes"}, {"kubernetes"}}, nil))

	// Two roots: one payload each, sorted by root; raw docs land in their own
	// scope (sorted first, empty key) and knative docs follow their kubernetes
	// bucket.
	terms = []*ast.Term{
		docTerm("b-1"), docTerm("raw"), docTerm("a-1"), docTerm("kna"),
	}
	scopes := kubernetesScopes(
		[]string{"overlays/b", "", "overlays/a", "overlays/a"},
		terms,
		[][]string{{"kubernetes"}, nil, {"kubernetes"}, {"knative", "kubernetes"}},
		[]int{1},
	)
	require.Len(t, scopes, 3)
	require.Equal(t, []string{"raw"}, scopeDocIDs(t, scopes[0]))
	require.Equal(t, []string{"a-1", "kna"}, scopeDocIDs(t, scopes[1]))
	require.Equal(t, []string{"b-1"}, scopeDocIDs(t, scopes[2]))

	// A document of unknown platform is visible to the scope it belongs to: a
	// rendered one stays with its root, and a raw one with the raw scope.
	scopes = kubernetesScopes(
		[]string{"overlays/a", "", "overlays/a", "overlays/b"},
		[]*ast.Term{docTerm("a-1"), docTerm("raw"), docTerm("a-unknown"), docTerm("b-1")},
		[][]string{{"kubernetes"}, {"kubernetes"}, nil, {"kubernetes"}},
		[]int{2},
	)
	require.Len(t, scopes, 3)
	require.Equal(t, []string{"raw"}, scopeDocIDs(t, scopes[0]))
	require.Equal(t, []string{"a-1", "a-unknown"}, scopeDocIDs(t, scopes[1]))
	require.Equal(t, []string{"b-1"}, scopeDocIDs(t, scopes[2]))

	// A non-Kubernetes doc is not scoped at all: only the root holding the
	// Kubernetes doc forms a scope.
	scopes = kubernetesScopes(
		[]string{"overlays/a", "overlays/b"},
		[]*ast.Term{docTerm("tf"), docTerm("a-1")},
		[][]string{{"terraform"}, {"kubernetes"}},
		nil,
	)
	require.Len(t, scopes, 1)
	require.Equal(t, []string{"a-1"}, scopeDocIDs(t, scopes[0]))
}

func TestBuildPlatformPayloadsScopesKubernetesByRenderRoot(t *testing.T) {
	filesMap := map[string]*model.FileMetadata{
		"a": {ID: "a", Platform: "kubernetes", RenderRoot: "overlays/dev"},
		"b": {ID: "b", Platform: "kubernetes", RenderRoot: "overlays/prod"},
		"r": {ID: "r", Platform: "kubernetes"},
	}
	documents := []model.Document{
		{"id": "a", "kind": "Pod"},
		{"id": "b", "kind": "Pod"},
		{"id": "r", "kind": "Pod"},
	}

	// Kubernetes queries are needed: scopes split the payload by root, and
	// every scope document also belongs to the plain kubernetes payload.
	payloads, err := (&Inspector{}).buildPlatformPayloads(
		context.Background(), filesMap, documents, nil,
		[]model.QueryMetadata{{Platform: "k8s"}})
	require.NoError(t, err)
	require.Len(t, payloads.kubernetesScopes, 3)
	full := scopeDocIDs(t, payloads.byPlatform["kubernetes"])
	require.ElementsMatch(t, []string{"a", "b", "r"}, full)
	scoped := map[string][]string{}
	for _, s := range payloads.kubernetesScopes {
		scoped[fmt.Sprint(scopeDocIDs(t, s))] = nil
		require.Subset(t, full, scopeDocIDs(t, s))
	}
	require.Len(t, scoped, 3)

	// No Kubernetes query needs the platform: no scopes are built.
	payloads, err = (&Inspector{}).buildPlatformPayloads(
		context.Background(), filesMap, documents, nil,
		[]model.QueryMetadata{{Platform: "terraform"}})
	require.NoError(t, err)
	require.Nil(t, payloads.kubernetesScopes)

	// A single render root and no raw Kubernetes doc still scopes (the rule
	// sees exactly that root), but raw-only scans keep the plain payload.
	filesMap = map[string]*model.FileMetadata{
		"x": {ID: "x", Platform: "kubernetes", RenderRoot: "overlays/dev"},
		"y": {ID: "y", Platform: "kubernetes"},
	}
	// Mixed raw: one scope per root plus the raw scope.
	payloads, err = (&Inspector{}).buildPlatformPayloads(
		context.Background(), filesMap,
		[]model.Document{{"id": "x"}, {"id": "y"}}, nil,
		[]model.QueryMetadata{{Platform: "k8s"}})
	require.NoError(t, err)
	require.Len(t, payloads.kubernetesScopes, 2)
}

func TestEngine_selectPlatformPayload(t *testing.T) {
	full := ast.String("FULL")
	byPlatform := map[string]ast.Value{
		"ansible":    ast.String("ANSIBLE"),
		"kubernetes": ast.String("K8S"),
	}

	// A query is routed to its own platform's payload.
	require.Equal(t, ast.String("ANSIBLE"), selectPlatformPayload("ansible", byPlatform, full))
	// "k8s" query metadata normalizes to the "kubernetes" bucket.
	require.Equal(t, ast.String("K8S"), selectPlatformPayload("k8s", byPlatform, full))
	// Common rules always see the full payload.
	require.Equal(t, full, selectPlatformPayload("common", byPlatform, full))
	require.Equal(t, full, selectPlatformPayload("Common", byPlatform, full))
	// Defensive fallback: a platform with no built payload uses the full payload.
	require.Equal(t, full, selectPlatformPayload("terraform", byPlatform, full))
}

func TestEngine_LenQueriesByPlat(t *testing.T) {
	queries := []model.QueryMetadata{
		{Query: "tf_rule_a", Content: "package tf_rule_a\n", InputData: "{}", Platform: "terraform", Aggregation: 1},
		{Query: "tf_rule_b", Content: "package tf_rule_b\n", InputData: "{}", Platform: "terraform", Aggregation: 1},
		{Query: "k8s_rule", Content: "package k8s_rule\n", InputData: "{}", Platform: "kubernetes", Aggregation: 1},
	}
	ins := newTestInspector(t, inspectorOpts{queries: queries})

	require.Equal(t, 2, ins.LenQueriesByPlat([]string{"terraform"}))
	require.Equal(t, 1, ins.LenQueriesByPlat([]string{"kubernetes"}))
	require.Equal(t, 3, ins.LenQueriesByPlat([]string{"terraform", "kubernetes"}))
	require.Equal(t, 0, ins.LenQueriesByPlat([]string{"cloudformation"}))
}

func TestEngine_GetFailedQueries(t *testing.T) {
	ins := newTestInspector(t, inspectorOpts{})
	const nrFailedQueries = 5
	for idx := 0; idx < nrFailedQueries; idx++ {
		ins.failedQueries[fmt.Sprint(idx)] = nil
	}
	require.Equal(t, nrFailedQueries, len(ins.GetFailedQueries()))
}

func TestShouldSkipFile(t *testing.T) {
	type args struct {
		commands       model.CommentsCommands
		queryID        string
		legacyQueryID  string
		legacyQueryIDs []string
	}
	tests := []struct {
		name     string
		args     args
		expected bool
	}{
		{
			name: "test_enabled_queries_valid_query_legacy_id",
			args: args{
				commands: model.CommentsCommands{
					"enable": "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09,0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: false,
		},
		{
			name: "test_enabled_queries_valid_query_id",
			args: args{
				commands: model.CommentsCommands{
					"enable": "platform-cloudprovider-slug,0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: false,
		},
		{
			name: "test_enabled_queries_invalid_query",
			args: args{
				commands: model.CommentsCommands{
					"enable": "0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: true,
		},
		{
			name: "test_disabled_queries_valid_query_legacy_id",
			args: args{
				commands: model.CommentsCommands{
					"disable": "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09,0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: true,
		},
		{
			name: "test_disabled_queries_valid_query_id",
			args: args{
				commands: model.CommentsCommands{
					"disable": "platform-cloudprovider-slug,0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: true,
		},
		{
			name: "test_disabled_queries_invalid_query",
			args: args{
				commands: model.CommentsCommands{
					"disable": "0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: false,
		},
		{
			name: "test_withoutCommands",
			args: args{
				commands:      model.CommentsCommands{},
				queryID:       "platform-cloudprovider-slug",
				legacyQueryID: "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
			},
			expected: false,
		},
		{
			name: "test_enabled_queries_valid_legacy_ids_entry",
			args: args{
				commands: model.CommentsCommands{
					"enable": "old-renamed-id,0afa6ab8-a047-48cf-be07-93a2f8c34cf7",
				},
				queryID:        "platform-cloudprovider-slug",
				legacyQueryID:  "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
				legacyQueryIDs: []string{"old-renamed-id", "merged-rule-id"},
			},
			expected: false,
		},
		{
			name: "test_disabled_queries_valid_legacy_ids_entry_case_insensitive",
			args: args{
				commands: model.CommentsCommands{
					"disable": "Merged-Rule-Id",
				},
				queryID:        "platform-cloudprovider-slug",
				legacyQueryID:  "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
				legacyQueryIDs: []string{"old-renamed-id", "merged-rule-id"},
			},
			expected: true,
		},
		{
			name: "test_disabled_queries_invalid_legacy_ids_entry",
			args: args{
				commands: model.CommentsCommands{
					"disable": "unrelated-id",
				},
				queryID:        "platform-cloudprovider-slug",
				legacyQueryID:  "ffdf4b37-7703-4dfe-a682-9d2e99bc6c09",
				legacyQueryIDs: []string{"old-renamed-id", "merged-rule-id"},
			},
			expected: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShouldSkipVulnerability(tt.args.commands, tt.args.queryID, tt.args.legacyQueryID, tt.args.legacyQueryIDs)
			require.Equal(t, tt.expected, got)
		})
	}
}

func TestLookupRuleConfig(t *testing.T) {
	canonicalConfig := config.IacRuleConfig{Severity: strPtr("HIGH")}
	legacyConfig := config.IacRuleConfig{Severity: strPtr("MEDIUM")}
	sortedConfig := config.IacRuleConfig{Severity: strPtr("LOW")}

	tests := []struct {
		name           string
		ruleConfigs    map[string]config.IacRuleConfig
		queryID        string
		legacyQueryID  string
		legacyQueryIDs []string
		found          bool
		severity       string
	}{
		{
			name:        "match_by_canonical_id",
			ruleConfigs: map[string]config.IacRuleConfig{"platform-provider-slug": canonicalConfig},
			queryID:     "platform-provider-slug",
			found:       true,
			severity:    "HIGH",
		},
		{
			name:          "match_by_legacy_id",
			ruleConfigs:   map[string]config.IacRuleConfig{"old-legacy-id": legacyConfig},
			queryID:       "platform-provider-slug",
			legacyQueryID: "old-legacy-id",
			found:         true,
			severity:      "MEDIUM",
		},
		{
			name:           "match_by_each_legacy_ids_entry",
			ruleConfigs:    map[string]config.IacRuleConfig{"merged-b": sortedConfig},
			queryID:        "platform-provider-slug",
			legacyQueryIDs: []string{"merged-a", "merged-b"},
			found:          true,
			severity:       "LOW",
		},
		{
			name:           "no_match",
			ruleConfigs:    map[string]config.IacRuleConfig{"unrelated": canonicalConfig},
			queryID:        "platform-provider-slug",
			legacyQueryID:  "old-legacy-id",
			legacyQueryIDs: []string{"merged-a"},
			found:          false,
		},
		// Precedence: canonical id, then legacy id, then legacy_ids entries in
		// sorted order, when several IDs of one rule have config keys.
		{
			name: "precedence_canonical_id_wins_over_legacy_id",
			ruleConfigs: map[string]config.IacRuleConfig{
				"platform-provider-slug": canonicalConfig,
				"old-legacy-id":          legacyConfig,
			},
			queryID:       "platform-provider-slug",
			legacyQueryID: "old-legacy-id",
			found:         true,
			severity:      "HIGH",
		},
		{
			name: "precedence_canonical_id_wins_over_legacy_ids_entry",
			ruleConfigs: map[string]config.IacRuleConfig{
				"platform-provider-slug": canonicalConfig,
				"merged-a":               sortedConfig,
			},
			queryID:        "platform-provider-slug",
			legacyQueryIDs: []string{"merged-a"},
			found:          true,
			severity:       "HIGH",
		},
		{
			name: "precedence_legacy_id_wins_over_legacy_ids_entry",
			ruleConfigs: map[string]config.IacRuleConfig{
				"old-legacy-id": legacyConfig,
				"merged-a":      sortedConfig,
			},
			queryID:        "platform-provider-slug",
			legacyQueryID:  "old-legacy-id",
			legacyQueryIDs: []string{"merged-a"},
			found:          true,
			severity:       "MEDIUM",
		},
		{
			name: "precedence_legacy_ids_entries_in_sorted_order",
			ruleConfigs: map[string]config.IacRuleConfig{
				"merged-b": sortedConfig,
				"merged-a": legacyConfig,
			},
			queryID:        "platform-provider-slug",
			legacyQueryIDs: []string{"merged-b", "merged-a"},
			found:          true,
			severity:       "MEDIUM",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc, found := LookupRuleConfig(tt.ruleConfigs, tt.queryID, tt.legacyQueryID, tt.legacyQueryIDs)
			require.Equal(t, tt.found, found)
			if tt.found {
				require.NotNil(t, rc.Severity)
				require.Equal(t, tt.severity, *rc.Severity)
			}
		})
	}
}

// TestQueryIDsFromMetadata_LegacyIdsWiring proves the loading path: legacyIds
// entries parsed from metadata.json reach queryIDsFromMetadata.
func TestQueryIDsFromMetadata_LegacyIdsWiring(t *testing.T) {
	ctx := context.Background()
	queryDir := t.TempDir()
	metadata := `{
  "id": "platform-provider-slug",
  "legacyId": "old-legacy-id",
  "legacyIds": ["renamed-away-id", "merged-rule-id"],
  "queryName": "Wired rule",
  "severity": "HIGH",
  "category": "Security",
  "platform": "Terraform"
}`
	require.NoError(t, os.WriteFile(filepath.Join(queryDir, "metadata.json"), []byte(metadata), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(queryDir, "query.rego"), []byte("package datadog"), 0o644))
	loaded, err := source.ReadQueryFile(ctx, queryDir)
	require.NoError(t, err)

	queryID, legacyQueryID, legacyQueryIDs := queryIDsFromMetadata(ctx, &loaded)
	require.Equal(t, "platform-provider-slug", queryID)
	require.Equal(t, "old-legacy-id", legacyQueryID)
	require.Equal(t, []string{"renamed-away-id", "merged-rule-id"}, legacyQueryIDs)
}

// TestDoRun_WiresHistoricalIDsThroughConfigAndSuppression drives the real
// production paths end to end: doRun must resolve a rule config keyed only by
// a legacy_ids entry (its arguments gate the rule, so a finding only appears
// when the arguments were forwarded), and the decoded finding — built by the
// real vulnerability builder from a result carrying legacyIds — must be
// severity-overridden and suppressed through the same historical ID.
func TestDoRun_WiresHistoricalIDsThroughConfigAndSuppression(t *testing.T) {
	ctx := context.Background()
	const (
		ruleID       = "platform-provider-slug"
		legacyID     = "old-legacy-id"
		historicalID = "renamed-away-id"
	)
	ruleRego := `package datadog
import rego.v1

DatadogPolicy contains result if {
	input.arguments.strict == "true"
	result := {
		"documentId": "doc-1",
		"resourceType": "AWS::S3::Bucket",
		"resourceName": "Bucket",
		"searchKey": "Bucket.Encryption",
		"id": "platform-provider-slug",
		"legacyId": "old-legacy-id",
		"legacyIds": ["renamed-away-id", "merged-rule-id"],
	}
}`
	metadata := model.QueryMetadata{
		Query: ruleID, Content: ruleRego, Platform: "Terraform",
		Metadata: map[string]interface{}{
			"id": ruleID, "legacyId": legacyID, "legacyIds": []string{historicalID, "merged-rule-id"},
			"queryName": "Wired rule", "severity": "HIGH", "platform": "Terraform",
		},
	}

	prepared, err := rego.New(
		rego.Query(utils.RegoQuery),
		rego.SetRegoVersion(ast.RegoV1),
		rego.Module("Common", "package generic.common\n"),
		rego.Module("Generic", "package generic.terraform\n"),
		rego.Module(ruleID, ruleRego),
	).PrepareForEval(ctx)
	require.NoError(t, err)

	payloadValue, err := ast.InterfaceToValue(map[string]interface{}{
		"document": map[string]interface{}{"id": "doc-1"},
	})
	require.NoError(t, err)

	newInspector := func(ruleConfigs map[string]config.IacRuleConfig) *Inspector {
		ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{metadata}, vb: DefaultVulnerabilityBuilder})
		ins.ruleConfigs = ruleConfigs
		return ins
	}
	newQueryCtx := func(commands model.CommentsCommands) *QueryContext {
		file := &model.FileMetadata{
			ID:                "doc-1",
			FilePath:          "bucket.yaml",
			LinesOriginalData: &[]string{"Bucket:", "  Encryption:"},
			Commands:          commands,
		}
		return &QueryContext{
			Ctx:           ctx,
			scanID:        "scan-id",
			Files:         map[string]*model.FileMetadata{"doc-1": file},
			Query:         &PreparedQuery{OpaQuery: prepared, Metadata: metadata},
			payload:       &payloadValue,
			FlagEvaluator: featureflags.NewLocalEvaluator(),
			findings:      newFindingSet(false, nil),
		}
	}

	t.Run("config_keyed_by_legacy_ids_entry_gates_and_overrides", func(t *testing.T) {
		severity := "CRITICAL"
		ins := newInspector(map[string]config.IacRuleConfig{
			historicalID: {Arguments: map[string]any{"strict": "true"}, Severity: &severity},
		})
		vulns, _, _, err := ins.doRun(ctx, newQueryCtx(model.CommentsCommands{"disable": historicalID}))
		require.NoError(t, err)
		require.Len(t, vulns, 1, "the rule fires only when the config arguments keyed by the legacy_ids entry were forwarded")
		require.Equal(t, model.Severity(model.SeverityCritical), vulns[0].Severity, "the config found via the legacy_ids entry must also override the severity")
		require.Equal(t, []string{historicalID, "merged-rule-id"}, vulns[0].LegacyQueryIDs)
		require.True(t, vulns[0].IsSuppressed)
		require.Equal(t, model.SuppressionJustificationDisableInFile, vulns[0].SuppressionJustification,
			"the decoded finding must be suppressed by a disable comment naming a legacy_ids entry")
	})

	t.Run("without_the_historical_config_key_the_rule_never_fires", func(t *testing.T) {
		severity := "CRITICAL"
		ins := newInspector(map[string]config.IacRuleConfig{
			"unrelated-id": {Arguments: map[string]any{"strict": "true"}, Severity: &severity},
		})
		vulns, _, _, err := ins.doRun(ctx, newQueryCtx(nil))
		require.NoError(t, err)
		require.Empty(t, vulns, "arguments from a config that matches no ID of the rule must not be forwarded")
	})
}

func strPtr(s string) *string {
	return &s
}

// TestGetVulnerabilitiesFromQuery_SuppressionPaths covers the suppression
// gates (`disable:<queryID>`, `ignore-line`) plus the non-suppressed baseline.
func TestGetVulnerabilitiesFromQuery_SuppressionPaths(t *testing.T) {
	const (
		fileID        = "file-1"
		queryID       = "platform-provider-rule"
		legacyQueryID = "legacy-id"
		matchingLine  = 7
	)

	baseFile := func() *model.FileMetadata {
		return &model.FileMetadata{
			ID:       fileID,
			FilePath: "main.tf",
			Commands: model.CommentsCommands{},
		}
	}

	buildVulnerability := func() *model.Vulnerability {
		return &model.Vulnerability{
			FileID:        fileID,
			QueryID:       queryID,
			LegacyQueryID: legacyQueryID,
			QueryName:     "rule",
			Line:          matchingLine,
		}
	}

	cases := []struct {
		name                  string
		file                  *model.FileMetadata
		expectSuppressed      bool
		expectSuppressionKind string
		expectJustification   string
	}{
		{
			name:             "not_suppressed",
			file:             baseFile(),
			expectSuppressed: false,
		},
		{
			name: "disable_directive_in_file",
			file: func() *model.FileMetadata {
				file := baseFile()
				file.Commands = model.CommentsCommands{"disable": queryID}
				return file
			}(),
			expectSuppressed:      true,
			expectSuppressionKind: model.SuppressionKindInSource,
			expectJustification:   model.SuppressionJustificationDisableInFile,
		},
		{
			name: "ignore_comment_directive",
			file: func() *model.FileMetadata {
				file := baseFile()
				file.LinesIgnore = []int{matchingLine}
				return file
			}(),
			expectSuppressed:      true,
			expectSuppressionKind: model.SuppressionKindInSource,
			expectJustification:   model.SuppressionJustificationIgnoreComment,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			built := buildVulnerability()
			ins := newTestInspector(t, inspectorOpts{
				vb: func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
					_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
					return built, nil
				},
			})

			queryCtx := &QueryContext{
				Ctx:   context.Background(),
				Files: map[string]*model.FileMetadata{fileID: tc.file},
				Query: &PreparedQuery{Metadata: model.QueryMetadata{Query: "q"}},
			}

			got, retry := getVulnerabilitiesFromQuery(context.Background(), queryCtx, ins, nil, 0)
			require.NotNil(t, got, "suppressed vulnerabilities must still flow through; got nil")
			require.False(t, retry, "retry flag should never be set for suppression paths")
			require.Equal(t, tc.expectSuppressed, got.IsSuppressed)
			require.Equal(t, tc.expectSuppressionKind, got.SuppressionKind)
			require.Equal(t, tc.expectJustification, got.SuppressionJustification)
		})
	}
}

func TestKustomizeLegacyFallbackSuppressionBoundaries(t *testing.T) {
	ctx := context.Background()
	const fileID, queryID = "kustomize-source", "kustomize-rule"
	base := "# dd-iac-scan ignore-line\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: first\nspec:\n  privileged: true\n" +
		"---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: second\nspec:\n  # dd-iac-scan ignore-line\n  privileged: true\n"
	selfIgnored := strings.Replace(base, "  privileged: true\n---", "  # dd-iac-scan ignore-line\n  privileged: true\n---", 1)
	metadata := model.QueryMetadata{Query: "kustomize-source-query", Platform: "Kubernetes", Metadata: map[string]interface{}{
		"id": queryID, "platform": "Kubernetes", "severity": "HIGH", "queryName": "Kustomize source test",
	}}
	ins := newTestInspector(t, inspectorOpts{vb: DefaultVulnerabilityBuilder})
	type sourceFindingCase struct {
		name, source, searchKey      string
		sourceIndex                  int
		commands                     model.CommentsCommands
		path                         []interface{}
		writers                      model.KustomizeWriters
		wantLine                     int
		wantSuppressed               bool
		wantSuppressionJustification string
		wantEmptySourceText          bool
	}
	build := func(tc sourceFindingCase) (*model.Vulnerability, bool) {
		_, docs, _, _, err := yamlparser.Parse(ctx, nil, []byte(tc.source), "deployments.yaml", 0)
		require.NoError(t, err)
		file := &model.FileMetadata{ID: fileID, FilePath: "deployments.yaml", Kind: model.KindKUSTOMIZE,
			SourceDocumentIndex: tc.sourceIndex, Document: docs[0], LineInfoDocument: docs[0], OriginalData: tc.source,
			Kustomize: &model.KustomizeAttribution{Kind: "Deployment", SourceName: "first", RenderedName: "prod-first", Writers: tc.writers},
			Commands:  tc.commands}
		file.SetLazyLines()
		file.SetLineInfoLoader(func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
			t.Fatal("Kustomize locations must not reparse legacy line-info trees")
			return nil, nil
		})
		file.LinesIgnore = model.GetIgnoreLines(file)
		queryCtx := &QueryContext{Ctx: ctx, scanID: "scan", Files: map[string]*model.FileMetadata{fileID: file},
			Query: &PreparedQuery{Metadata: metadata}, FlagEvaluator: featureflags.NewLocalEvaluator()}
		result := map[string]interface{}{"resourceType": "Deployment", "resourceName": "prod-first"}
		if tc.path != nil {
			result["_dd_id"], result["path"] = fileID, tc.path
		} else {
			result["documentId"], result["searchKey"] = fileID, tc.searchKey
		}
		return getVulnerabilitiesFromQuery(ctx, queryCtx, ins, result, 0)
	}

	cases := []sourceFindingCase{
		{name: "a proven search key is located at its field", source: base, sourceIndex: 0,
			searchKey: "metadata.name={{prod-first}}.spec.privileged", wantLine: 7},
		{name: "a proven search key honors its own ignore line", source: selfIgnored, sourceIndex: 0,
			searchKey: "metadata.name={{prod-first}}.spec.privileged", wantLine: 8, wantSuppressed: true,
			wantSuppressionJustification: model.SuppressionJustificationIgnoreComment},
		{name: "a field a transformer could have written is reported at its document and inherits no suppression", source: base,
			sourceIndex: 0, searchKey: "metadata.name={{prod-first}}.spec.privileged", writers: model.KustomizeWriters{Any: true},
			wantLine: 2, wantEmptySourceText: true},
		{name: "known structured missing leaf cannot inherit fallback suppression", source: base, sourceIndex: 0,
			path: []interface{}{"spec", "renderedOnly"}, wantLine: 2, wantEmptySourceText: true},
		{name: "unknown structured document cannot inherit first-line suppression", source: base, sourceIndex: -1,
			path: []interface{}{"spec", "privileged"}, wantLine: 1, wantEmptySourceText: true},
		{name: "proven structured source still honors its own ignore line", source: selfIgnored, sourceIndex: 0,
			path: []interface{}{"spec", "privileged"}, wantLine: 8, wantSuppressed: true,
			wantSuppressionJustification: model.SuppressionJustificationIgnoreComment},
		{name: "file disable command still applies to fallback", source: base, sourceIndex: -1,
			searchKey: "metadata.name={{prod-first}}.spec.privileged", commands: model.CommentsCommands{"disable": queryID},
			wantLine: 1, wantSuppressed: true, wantSuppressionJustification: model.SuppressionJustificationDisableInFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, retry := build(tc)
			require.False(t, retry)
			require.NotNil(t, got)
			require.Equal(t, tc.wantLine, got.Line)
			if tc.wantEmptySourceText {
				require.Empty(t, got.LineWithVulnerability)
				require.Empty(t, got.ResourceSource)
				require.Empty(t, got.FileSource)
			}
			require.Equal(t, tc.wantSuppressed, got.IsSuppressed)
			require.Equal(t, tc.wantSuppressionJustification, got.SuppressionJustification)
		})
	}
}

// TestGetVulnerabilitiesFromQuery_SuppressedSurvivesUndetectedLine guards
// against a regression where the detect-line failure branch would drop a
// vulnerability already marked as suppressed.
func TestGetVulnerabilitiesFromQuery_SuppressedSurvivesUndetectedLine(t *testing.T) {
	const (
		fileID  = "file-1"
		queryID = "platform-provider-rule"
	)

	file := &model.FileMetadata{
		ID:       fileID,
		FilePath: "main.tf",
		Commands: model.CommentsCommands{"disable": queryID},
	}

	built := &model.Vulnerability{
		FileID:    fileID,
		QueryID:   queryID,
		QueryName: "rule",
		Line:      UndetectedVulnerabilityLine,
	}

	ins := newTestInspector(t, inspectorOpts{
		vb: func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
			_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
			return built, nil
		},
	})

	queryCtx := &QueryContext{
		Ctx:   context.Background(),
		Files: map[string]*model.FileMetadata{fileID: file},
		Query: &PreparedQuery{Metadata: model.QueryMetadata{Query: "q"}},
	}

	got, failedDetect := getVulnerabilitiesFromQuery(context.Background(), queryCtx, ins, nil, 0)
	require.NotNil(t, got, "suppressed vulnerability must not be dropped when the line is undetected")
	require.False(t, failedDetect, "detect-line failure should not be reported for suppressed findings")
	require.True(t, got.IsSuppressed)
	require.Equal(t, model.SuppressionJustificationDisableInFile, got.SuppressionJustification)
}

// TestGetVulnerabilitiesFromQuery_FirstJustificationWins covers the edge case
// where multiple suppression gates match the same vulnerability. The first
// gate to fire must own the justification so the SARIF output stays stable
// for a given input.
func TestGetVulnerabilitiesFromQuery_FirstJustificationWins(t *testing.T) {
	const (
		fileID       = "file-1"
		queryID      = "platform-provider-rule"
		matchingLine = 11
	)

	file := &model.FileMetadata{
		ID:          fileID,
		FilePath:    "main.tf",
		Commands:    model.CommentsCommands{"disable": queryID},
		LinesIgnore: []int{matchingLine},
	}

	built := &model.Vulnerability{
		FileID:    fileID,
		QueryID:   queryID,
		QueryName: "rule",
		Line:      matchingLine,
	}

	ins := newTestInspector(t, inspectorOpts{
		vb: func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
			_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
			return built, nil
		},
	})

	queryCtx := &QueryContext{
		Ctx:   context.Background(),
		Files: map[string]*model.FileMetadata{fileID: file},
		Query: &PreparedQuery{Metadata: model.QueryMetadata{Query: "q"}},
	}

	got, _ := getVulnerabilitiesFromQuery(context.Background(), queryCtx, ins, nil, 0)
	require.NotNil(t, got)
	require.True(t, got.IsSuppressed)
	require.Equal(t, model.SuppressionJustificationDisableInFile, got.SuppressionJustification,
		"the disable-in-file gate runs first and must own the SARIF justification")
}

func TestInspector_DecodeQueryResults(t *testing.T) {
	ctx := context.Background()
	c := newTestInspector(t, inspectorOpts{})

	queryContext := newQueryContext(ctx)

	// Pass a context that is already expired so DecodeQueryResults must short-circuit
	// on its cancellation branch and return no results.
	expiredCtx, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	result, _, _, err := c.DecodeQueryResults(ctx, &queryContext, expiredCtx, newResultset(), 57)
	assert.Nil(t, err, "Error not as expected")
	assert.Equal(t, 0, len(result), "Array size is not as expected")
}

func newResultset() rego.ResultSet {
	myValue := make(map[string]interface{})
	myValue["documentId"] = "3a3be8f7-896e-4ef8-9db3-d6c19e60510b"
	myValue["searchKey"] = "{{ADD ${JAR_FILE} app.jar}}"

	myBinding := make([]interface{}, 1)
	myBinding[0] = myValue

	myresult := rego.Result{
		Bindings: map[string]interface{}{
			"result": myBinding,
		},
	}
	myResultSet := rego.ResultSet{myresult}
	return myResultSet
}

func newQueryContext(ctx context.Context) QueryContext {
	queryMetadata := model.QueryMetadata{
		Platform: "myPlatform",
		Query:    "myQuery"}
	myQuery := PreparedQuery{
		Metadata: queryMetadata,
	}
	queryContext := QueryContext{
		Ctx:   ctx,
		Query: &myQuery,
	}
	return queryContext
}

func TestInspector_checkComment(t *testing.T) {
	tests := []struct {
		name  string
		lines []int
		line  int
		want  bool
	}{
		{
			name:  "test_checkComment_true",
			lines: []int{1, 2, 3, 4, 5, 6},
			line:  3,
			want:  true,
		},
		{
			name:  "test_checkComment_false",
			lines: []int{1, 2, 3, 4, 5, 6},
			line:  7,
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CheckComment(tt.line, tt.lines); got != tt.want {
				t.Errorf("CheckComment() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRulePathExcluded(t *testing.T) {
	tests := []struct {
		name        string
		filePath    string
		ignorePaths []string
		onlyPaths   []string
		want        bool
	}{
		{
			name:        "no filters",
			filePath:    "/repo/src/main.tf",
			ignorePaths: nil,
			onlyPaths:   nil,
			want:        false,
		},
		{
			name:        "ignored by ignore-paths",
			filePath:    "/repo/test/fixture.tf",
			ignorePaths: []string{"/repo/test"},
			onlyPaths:   nil,
			want:        true,
		},
		{
			name:        "not ignored",
			filePath:    "/repo/src/main.tf",
			ignorePaths: []string{"/repo/test"},
			onlyPaths:   nil,
			want:        false,
		},
		{
			name:        "only-paths match",
			filePath:    "/repo/src/main.tf",
			ignorePaths: nil,
			onlyPaths:   []string{"/repo/src"},
			want:        false,
		},
		{
			name:        "only-paths no match",
			filePath:    "/repo/test/fixture.tf",
			ignorePaths: nil,
			onlyPaths:   []string{"/repo/src"},
			want:        true,
		},
		{
			name:        "ignore-paths takes precedence over only-paths",
			filePath:    "/repo/src/main.tf",
			ignorePaths: []string{"/repo/src"},
			onlyPaths:   []string{"/repo/src"},
			want:        true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, RulePathExcluded(tt.filePath, tt.ignorePaths, tt.onlyPaths))
		})
	}
}

// TestInspector_FailedQueriesConcurrentWrites reproduces the data race on
// Inspector.failedQueries.
func TestInspector_FailedQueriesConcurrentWrites(t *testing.T) {
	buildErr := fmt.Errorf("vulnerability build failed")

	ins := newTestInspector(t, inspectorOpts{
		// vb always errors (and never with ErrNoResult), forcing the
		// worker-side failedQueries write in getVulnerabilitiesFromQuery.
		vb: func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
			_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
			return nil, buildErr
		},
	})

	ctx := context.Background()

	const goroutines = 64
	queries := make([]model.QueryMetadata, goroutines)
	for i := range queries {
		queries[i] = model.QueryMetadata{Query: fmt.Sprintf("query-%d", i)}
	}

	var wg sync.WaitGroup
	// start gates every goroutine so the writes overlap instead of running
	// serially as each goroutine is scheduled.
	start := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		i := i

		// Worker path: getVulnerabilitiesFromQuery writes failedQueries on a vb error.
		wg.Add(1)
		go func() {
			defer wg.Done()
			qCtx := &QueryContext{
				Ctx:   ctx,
				Query: &PreparedQuery{Metadata: queries[i]},
				Files: map[string]*model.FileMetadata{},
			}
			<-start
			getVulnerabilitiesFromQuery(ctx, qCtx, ins, struct{}{}, 0)
		}()

		// Collector path: processResult writes failedQueries on a query error.
		wg.Add(1)
		go func() {
			defer wg.Done()
			vulns := make([]model.Vulnerability, 0)
			moduleVulns := make(map[string]moduleVulnCounts)
			result := QueryResult{err: buildErr, queryID: i}
			<-start
			processResult(ctx, &result, &vulns, &moduleVulns, queries, ins)
		}()
	}

	close(start)
	wg.Wait()

	// Sanity: the failures were actually recorded
	require.NotEmpty(t, ins.GetFailedQueries())
}

// The module info log must use a surviving finding's already-resolved
// severity (case-normalized, overridable) rather than the raw pre-decode
// value, which can differ in case or have been overridden downstream.
func TestProcessResult_LogsASurvivingFindingsSeverityOverTheRawOne(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())
	ins := newTestInspector(t, inspectorOpts{})
	queries := []model.QueryMetadata{{Query: "my-rule"}}
	result := QueryResult{
		queryID:             0,
		moduleResultsRaised: 1,
		moduleSeverity:      "high", // raw, lowercase: not a valid model.Severity as-is
		vulnerabilities: []model.Vulnerability{
			{ResourceType: moduleCallRoot, Severity: model.SeverityCritical},
		},
	}
	vulns := make([]model.Vulnerability, 0)
	moduleVulns := make(map[string]moduleVulnCounts)
	processResult(ctx, &result, &vulns, &moduleVulns, queries, ins)
	require.Contains(t, logs.String(), "CRITICAL")
	require.NotContains(t, logs.String(), "high")
}

// When every module result was filtered or deduplicated before decode, the
// raw pre-decode severity is the only one available; it must still be
// normalized the same way a resolved finding's severity would be.
func TestProcessResult_NormalizesTheRawSeverityWhenNothingSurvivedDecode(t *testing.T) {
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())
	ins := newTestInspector(t, inspectorOpts{})
	queries := []model.QueryMetadata{{Query: "my-rule"}}
	result := QueryResult{
		queryID:             0,
		moduleResultsRaised: 1,
		moduleSeverity:      "high",
		// No surviving vulnerabilities: every module result was filtered or
		// deduplicated before decode.
	}
	vulns := make([]model.Vulnerability, 0)
	moduleVulns := make(map[string]moduleVulnCounts)
	processResult(ctx, &result, &vulns, &moduleVulns, queries, ins)
	require.Contains(t, logs.String(), "HIGH")
	require.NotContains(t, logs.String(), "\"high\"")
}

// TestExecuteQueries_CanceledContextReturnsError guards the cancellation
// contract: a scan whose context is canceled must surface ctx.Err() rather than
// be reported as a successful scan with partial/empty results.
func TestExecuteQueries_CanceledContextReturnsError(t *testing.T) {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: io.Discard})

	queries := []model.QueryMetadata{
		{Query: "query-0", Platform: "terraform"},
		{Query: "query-1", Platform: "terraform"},
	}
	inspector := newTestInspector(t, inspectorOpts{numWorkers: len(queries), queries: queries})

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // canceled scan

	vulns, err := inspector.executeQueries(
		ctx,
		"scan-id",
		map[string]*model.FileMetadata{},
		platformPayloads{},
		queries,
		map[string]storage.Store{},
		nil,
		nil,
		nil,
		nil,
	)

	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, vulns)
}

type stubExternalPathHook struct {
	prefix string
}

func (h stubExternalPathHook) PrepareEval(context.Context, *PlatformEvalRequest) (*PlatformEvalPlan, error) {
	return nil, nil
}

func (h stubExternalPathHook) IsExternalPath(filePath string) bool {
	return strings.HasPrefix(filePath, h.prefix)
}

func TestInspectorExternalModulePathBypassesRulePathFilter(t *testing.T) {
	ins := &Inspector{}
	ins.SetPlatformHook(stubExternalPathHook{prefix: "/tmp/remote-module"})

	require.True(t, ins.isExternalModulePath("/tmp/remote-module/main.tf"))
	require.True(t, RulePathExcluded("/tmp/remote-module/main.tf", nil, []string{"/repo/src"}))
	require.False(t, ins.rulePathsExcluded([]string{"/tmp/remote-module/main.tf"}, nil, []string{"/repo/src"}))
	require.False(t, ins.rulePathsExcluded([]string{"/tmp/remote-module/main.tf"}, []string{"/tmp/**"}, nil))
}

// The archive a packaged dependency was rendered from is one more path its
// findings are known by, so a glob naming it drops them.
func TestInspectorRulePathsExcludedNamesArchive(t *testing.T) {
	ins := &Inspector{}
	paths := []string{"app/charts/lib/templates/pod.yaml", "app/Chart.yaml", "app/charts/lib-1.0.0.tgz"}
	require.True(t, ins.rulePathsExcluded(paths, []string{"app/charts/*.tgz"}, nil))
	require.False(t, ins.rulePathsExcluded(paths[:2], []string{"app/charts/*.tgz"}, nil))
}

// A file inside a chart archive is known by its path in the archive and by the
// declaration it is reported at; the rule's filters apply to both.
func TestInspectorRulePathsExcludedArchiveFile(t *testing.T) {
	ins := &Inspector{}
	paths := []string{"app/charts/pkg/templates/pod.yaml", "app/Chart.yaml"}
	tests := []struct {
		name         string
		ignore, only []string
		want         bool
	}{
		{name: "no filters", want: false},
		{name: "ignore matching the archive", ignore: []string{"app/charts/**"}, want: true},
		{name: "ignore matching the declaration", ignore: []string{"app/Chart.yaml"}, want: true},
		{name: "ignore matching neither", ignore: []string{"lib/**"}, want: false},
		{name: "only matching the declaration", only: []string{"app/Chart.yaml"}, want: false},
		{name: "only matching the archive", only: []string{"app/charts/**"}, want: false},
		{name: "only matching neither", only: []string{"lib/**"}, want: true},
		{name: "ignore wins over only", ignore: []string{"app/charts/**"}, only: []string{"app/Chart.yaml"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ins.rulePathsExcluded(paths, tt.ignore, tt.only))
		})
	}
}

// TestNodeFingerprintOf verifies the fingerprint used to validate byPointer
// hits: equal-content nodes at different addresses share a fingerprint,
// different-content nodes do not, and nodes holding non-canonical types have
// no fingerprint at all (their memos can never validate).
func TestNodeFingerprintOf(t *testing.T) {
	child := map[string]interface{}{"a": float64(1)}
	equalA := map[string]interface{}{"k": child, "s": "v", "b": true}
	equalB := map[string]interface{}{"s": "v", "k": child, "b": true}
	fpA, okA := nodeFingerprintOf(equalA)
	fpB, okB := nodeFingerprintOf(equalB)
	assert.True(t, okA)
	assert.True(t, okB)
	assert.Equal(t, fpA, fpB, "same content (shared child) must share a fingerprint regardless of key order")

	different := map[string]interface{}{"k": child, "s": "other", "b": true}
	fpD, okD := nodeFingerprintOf(different)
	assert.True(t, okD)
	assert.NotEqual(t, fpA, fpD, "a different scalar must change the fingerprint")

	otherChild := map[string]interface{}{"a": float64(2)}
	differentChild := map[string]interface{}{"k": otherChild, "s": "v", "b": true}
	fpC, okC := nodeFingerprintOf(differentChild)
	assert.True(t, okC)
	assert.NotEqual(t, fpA, fpC, "a different child object must change the fingerprint")

	// A node sharing the same child objects but with one extra key is a
	// different node and must not validate against the first memo.
	extraKey := map[string]interface{}{"k": child, "s": "v", "b": true, "x": nil}
	fpX, okX := nodeFingerprintOf(extraKey)
	assert.True(t, okX)
	assert.NotEqual(t, fpA, fpX)

	fpArrA, ok := nodeFingerprintOf([]interface{}{child, "x"})
	assert.True(t, ok)
	fpArrB, ok := nodeFingerprintOf([]interface{}{child, "x"})
	assert.True(t, ok)
	assert.Equal(t, fpArrA, fpArrB, "slices of equal content share a fingerprint")

	// Non-canonical child types disable memoization for their parents.
	unmemoizable := map[string]interface{}{"k": struct{ X int }{1}}
	_, ok = nodeFingerprintOf(unmemoizable)
	assert.False(t, ok, "non-canonical child type must yield no fingerprint")
}

// TestPayloadHashConsPointerMemoValidation covers the address-reuse safety of
// byPointer: a memo recorded for one node must not be served for a different
// node that happens to sit at the same address.
func TestPayloadHashConsPointerMemoValidation(t *testing.T) {
	cons := newPayloadHashCons()
	child := map[string]interface{}{"a": float64(1)}
	node := map[string]interface{}{"k": child, "s": "v"}
	// Record a memo for the node (val is irrelevant to validation).
	cons.setPointerMemo(0x1234, node, ast.String("first"))
	if memo, ok := cons.byPointer[0x1234]; ok && cons.pointerMemoMatches(memo, node) {
		// sanity: the fresh memo validates
	} else {
		t.Fatal("expected fresh memo to validate")
	}

	// A different node "reusing" the address must not match the memo.
	impostor := map[string]interface{}{"k": child, "s": "other"}
	memo, ok := cons.byPointer[0x1234]
	assert.True(t, ok)
	assert.False(t, cons.pointerMemoMatches(memo, impostor),
		"a different node at a recorded address must not be served the stale memo")

	// Content-equal but built from distinct child objects: by the runner-side
	// canonicalization guarantee such twins are the same object in practice;
	// at the engine boundary only same-child-pointer twins validate, which is
	// the conservative direction (a miss is safe, a stale hit is not).
	twinChild := map[string]interface{}{"a": float64(1)}
	distinct := map[string]interface{}{"k": twinChild, "s": "v"}
	assert.False(t, cons.pointerMemoMatches(memo, distinct),
		"a node with distinct child objects must not validate (conservative miss)")

	// Non-canizable nodes never validate.
	assert.False(t, cons.pointerMemoMatches(memo, map[string]interface{}{"k": struct{ X int }{}}))
}

func TestIdenticalOrEqualTerms(t *testing.T) {
	doc := ast.MustParseTerm(`{"resource": {"a": [1, {"b": true}]}}`)
	require.True(t, identicalOrEqualTerms(doc, doc))
	require.True(t, identicalOrEqualTerms(doc, &ast.Term{Value: doc.Value}))
	require.True(t, identicalOrEqualTerms(doc, ast.MustParseTerm(`{"resource": {"a": [1, {"b": true}]}}`)))
	require.False(t, identicalOrEqualTerms(doc, ast.MustParseTerm(`{"resource": {"a": [1, {"b": false}]}}`)))
	// Values backed by slices are compared by value without panicking.
	require.True(t, identicalOrEqualTerms(ast.MustParseTerm(`data.x.y`), ast.MustParseTerm(`data.x.y`)))
	require.False(t, identicalOrEqualTerms(ast.MustParseTerm(`"x"`), ast.MustParseTerm(`{"x": 1}`)))
}

// TestIdentityVirtualCacheMatchesOPA checks that memoized function calls
// taking whole documents give the results of OPA's own virtual cache.
func TestIdentityVirtualCacheMatchesOPA(t *testing.T) {
	ctx := context.Background()
	query, err := rego.New(
		rego.Query("data.p.out"),
		rego.Module("p.rego", `package p

f(doc, name) := doc.resource[name].v

out := {name: f(doc, name) | some doc in input.document; some name, _ in doc.resource}
`),
	).PrepareForEval(ctx)
	require.NoError(t, err)
	input := ast.MustParseTerm(`{"document": [{"resource": {"a": {"v": 1}, "b": {"v": 2}}}, {"resource": {"c": {"v": 3}}}]}`).Value

	want, err := query.Eval(ctx, rego.EvalParsedInput(input))
	require.NoError(t, err)
	got, err := query.Eval(ctx, rego.EvalParsedInput(input), rego.EvalVirtualCache(newIdentityVirtualCache()))
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, map[string]interface{}{"a": json.Number("1"), "b": json.Number("2"), "c": json.Number("3")},
		got[0].Expressions[0].Value)
}

func TestInspectorQueryConcurrency(t *testing.T) {
	for _, workers := range []int{1, 2, utils.AvailableCPUs() + 1} {
		inspector := &Inspector{numWorkers: workers}
		require.Equal(t, min(workers, utils.AvailableCPUs()), inspector.QueryConcurrency())
	}
}

func TestPreparedRuleMatchesInspection(t *testing.T) {
	for _, matches := range []bool{false, true} {
		t.Run(fmt.Sprint(matches), func(t *testing.T) {
			query := model.QueryMetadata{Query: "prepared-rule", Platform: "Kubernetes", Content: `package datadog
DatadogPolicy contains result if {
 input.arguments.enabled
 result := {"documentId": "doc", "searchKey": "kind"}
}`, Metadata: map[string]interface{}{"id": "prepared-rule", "platform": "Kubernetes"}}
			files := func() model.FileMetadatas {
				return model.FileMetadatas{&model.FileMetadata{
					ID: "doc", FilePath: "manifest.yaml", Kind: model.KindYAML,
					Document: model.Document{"kind": "Pod"},
				}}
			}
			builder := func(_ context.Context, _ *QueryContext, _ Tracker, value interface{},
				_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
				return &model.Vulnerability{FileID: value.(map[string]interface{})["documentId"].(string), Line: 1}, nil
			}
			makeInspector := func() *Inspector {
				ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{query}, vb: builder, useRulesCache: true})
				ins.ruleConfigs = map[string]config.IacRuleConfig{"prepared-rule": {Arguments: map[string]interface{}{"enabled": matches}}}
				return ins
			}
			ctx := context.Background()
			want, err := makeInspector().Inspect(ctx, "benchmark", files(), []string{"Kubernetes"})
			require.NoError(t, err)
			ins := makeInspector()
			calls := 0
			ins.SetPlatformHook(countingPreparationHook{calls: &calls})
			prepared, err := ins.PrepareRule(ctx, files(), []string{"Kubernetes"})
			require.NoError(t, err)
			require.GreaterOrEqual(t, prepared.Preparation, time.Duration(0))
			for range 3 {
				got, err := prepared.Evaluate(ctx)
				require.NoError(t, err)
				require.ElementsMatch(t, want, got.Findings)
				require.True(t, got.Measured)
				require.GreaterOrEqual(t, got.Evaluation, time.Duration(0))
				require.GreaterOrEqual(t, got.Decode, time.Duration(0))
			}
			require.Equal(t, 1, calls, "repeated samples must not prepare the platform again")
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			_, err = prepared.Evaluate(canceled)
			require.ErrorIs(t, err, context.Canceled)
			_, err = prepared.Evaluate(ctx)
			require.NoError(t, err, "a canceled sample must not poison later samples")
		})
	}
}

type countingPreparationHook struct{ calls *int }

func (h countingPreparationHook) PrepareEval(context.Context, *PlatformEvalRequest) (*PlatformEvalPlan, error) {
	*h.calls++
	return nil, nil
}
func (countingPreparationHook) IsExternalPath(string) bool { return false }

func TestPreparedRuleRejectsInvalidPreparation(t *testing.T) {
	query := model.QueryMetadata{Query: "broken", Platform: "Kubernetes", Content: "package datadog\nDatadogPolicy contains result if { result := missing_function() }"}
	ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{query}})
	_, err := ins.PrepareRule(context.Background(), nil, []string{"Kubernetes"})
	require.Error(t, err, "compilation must fail during preparation, before evaluation timing starts")
	for _, count := range []int{0, 2} {
		queries := make([]model.QueryMetadata, count)
		for i := range queries {
			queries[i] = query
		}
		ins := newTestInspector(t, inspectorOpts{queries: queries})
		_, err := ins.PrepareRule(context.Background(), nil, []string{"Kubernetes"})
		require.ErrorContains(t, err, "exactly one")
	}
	query.Content = "package datadog\nDatadogPolicy contains result if { result := {} }"
	for _, mode := range []string{"coverage", "inventory", "release-documents", "release-files"} {
		t.Run(mode, func(t *testing.T) {
			ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{query}})
			switch mode {
			case "coverage":
				ins.EnableCoverageReport()
			case "inventory":
				ins.inventory = inventory.NewCollector(t.TempDir())
			case "release-documents":
				ins.releaseDocumentsAfterPayload = true
			case "release-files":
				ins.releasePostEvalData = true
			}
			_, err := ins.PrepareRule(context.Background(), nil, []string{"Kubernetes"})
			require.ErrorContains(t, err, "does not support")
		})
	}
}

func TestPreparedRuleReturnsFindingErrors(t *testing.T) {
	query := model.QueryMetadata{Query: "finding-error", Platform: "Kubernetes", Content: `package datadog
DatadogPolicy contains result if { result := {"documentId": "doc", "searchKey": "kind"} }
`, Metadata: map[string]interface{}{"id": "finding-error", "platform": "Kubernetes"}}
	fail := true
	builder := func(_ context.Context, _ *QueryContext, _ Tracker, _ interface{},
		_ *detector.DetectLine, _ time.Duration) (*model.Vulnerability, error) {
		if fail {
			return nil, ErrInvalidResult
		}
		return &model.Vulnerability{FileID: "doc", Line: 1}, nil
	}
	ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{query}, vb: builder})
	files := model.FileMetadatas{&model.FileMetadata{ID: "doc", FilePath: "manifest.yaml", Kind: model.KindYAML,
		Document: model.Document{"kind": "Pod"}}}
	prepared, err := ins.PrepareRule(context.Background(), files, []string{"Kubernetes"})
	require.NoError(t, err)
	_, err = prepared.Evaluate(context.Background())
	require.ErrorIs(t, err, ErrInvalidResult)
	fail = false
	got, err := prepared.Evaluate(context.Background())
	require.NoError(t, err)
	require.Len(t, got.Findings, 1)
}

func TestPreparedRuleRetriesCanceledLineDetection(t *testing.T) {
	const sourceText = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  replicas: 2\n"
	_, documents, _, _, err := yamlparser.Parse(context.Background(), nil, []byte(sourceText), "manifest.yaml", 0)
	require.NoError(t, err)
	for _, shared := range []bool{false, true} {
		for _, childDeadline := range []bool{false, true} {
			t.Run(fmt.Sprintf("shared=%t/child-deadline=%t", shared, childDeadline), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				loads := 0
				file := &model.FileMetadata{ID: "doc", FilePath: "manifest.yaml", Kind: model.KindYAML,
					Platform: "Kubernetes", Document: documents[0], OriginalData: sourceText}
				file.SetLazyLines()
				file.SetLineInfoLoader(func(context.Context, *model.FileMetadata) (map[string]interface{}, error) {
					loads++
					if loads == 1 {
						if childDeadline {
							return nil, fmt.Errorf("child reparse: %w", context.DeadlineExceeded)
						}
						cancel()
						return nil, fmt.Errorf("line reconstruction: %w", ctx.Err())
					}
					return documents[0], nil
				})
				if shared {
					file = file.ShallowCopy()
				}
				query := model.QueryMetadata{Query: "lazy-rule", Platform: "Kubernetes", Content: `package datadog
DatadogPolicy contains result if { result := {"documentId":"doc","searchKey":"spec.replicas"} }
`, Metadata: map[string]interface{}{"id": "lazy-rule", "platform": "Kubernetes", "queryName": "Lazy rule", "severity": "HIGH"}}
				ins := newTestInspector(t, inspectorOpts{queries: []model.QueryMetadata{query}, vb: DefaultVulnerabilityBuilder})
				prepared, err := ins.PrepareRule(context.Background(), model.FileMetadatas{file}, []string{"Kubernetes"})
				require.NoError(t, err)
				_, err = prepared.Evaluate(ctx)
				if childDeadline {
					require.ErrorIs(t, err, context.DeadlineExceeded)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
				got, err := prepared.Evaluate(context.Background())
				require.NoError(t, err)
				require.Len(t, got.Findings, 1)
				require.Equal(t, 6, got.Findings[0].Line, "a canceled lazy load must not silently fall back to line 1 on retry")
				require.Equal(t, 2, loads)
			})
		}
	}
}
