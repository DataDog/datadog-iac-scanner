/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	tffindings "github.com/DataDog/datadog-iac-scanner/pkg/terraform/findings"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// docFileID is the prefix of synthetic doc ids: fileID\x00callChain.
func docFileID(id interface{}) string {
	s, _ := id.(string)
	return strings.SplitN(s, "\x00", 2)[0]
}

func TestUnqualifiedDataOverrideSource(t *testing.T) {
	source := &model.TerraformOverrideSource{Fields: map[string]string{"filename": "override"}}
	key := model.TerraformBlock{Kind: "data", Type: "local_file", Name: "example"}
	sources := map[model.TerraformBlock]*model.TerraformOverrideSource{key: source}
	blocks := model.Document{"local_file": model.Document{"example": model.Document{}}}
	file := &model.FileMetadata{TerraformOverrides: withUnqualifiedDataOverrides(sources, model.Document{"data": blocks}, nil)}
	finding, declaration := tffindings.TerraformFindingSource(file, nil, "local_file[example].filename")
	require.NotNil(t, finding)
	require.Equal(t, "override", finding.SourceFileID)
	require.Equal(t, key, declaration)
	finding, _ = tffindings.TerraformFindingSource(file, nil, "resource.local_file[example].filename")
	require.Nil(t, finding)

	file.TerraformOverrides = withUnqualifiedDataOverrides(sources, model.Document{"resource": blocks, "data": blocks}, nil)
	finding, _ = tffindings.TerraformFindingSource(file, nil, "local_file[example].filename")
	require.Nil(t, finding)
	finding, _ = tffindings.TerraformFindingSource(file, nil, "data.local_file[example].filename")
	require.NotNil(t, finding)
}

func TestUnqualifiedExpandedDataOverrideSource(t *testing.T) {
	source := &model.TerraformOverrideSource{Fields: map[string]string{"filename": "override"}}
	dataBlock := model.TerraformBlock{Kind: "data", Type: "local_file", Name: "example"}
	sources := map[model.TerraformBlock]*model.TerraformOverrideSource{dataBlock: source}
	for _, tc := range []struct {
		name      string
		instances map[model.TerraformInstanceKey]model.TerraformInstance
		resources model.Document
		wantAlias bool
	}{
		{
			name: "counted data",
			instances: map[model.TerraformInstanceKey]model.TerraformInstance{
				{Kind: "data", Type: "local_file", Name: "example[0]"}: {Label: "example", Suffix: "[0]"},
				{Kind: "data", Type: "local_file", Name: "example[1]"}: {Label: "example", Suffix: "[1]"},
			},
			wantAlias: true,
		},
		{
			name: "for_each data",
			instances: map[model.TerraformInstanceKey]model.TerraformInstance{
				{Kind: "data", Type: "local_file", Name: `example["a"]`}: {Label: "example", Suffix: `["a"]`},
				{Kind: "data", Type: "local_file", Name: `example["z"]`}: {Label: "example", Suffix: `["z"]`},
			},
			wantAlias: true,
		},
		{
			name: "expanded same-named managed resource stays ambiguous",
			instances: map[model.TerraformInstanceKey]model.TerraformInstance{
				{Kind: "data", Type: "local_file", Name: "example[0]"}:     {Label: "example", Suffix: "[0]"},
				{Kind: "resource", Type: "local_file", Name: "example[0]"}: {Label: "example", Suffix: "[0]"},
			},
			resources: model.Document{"local_file": model.Document{"example[0]": model.Document{}}},
		},
		{
			name: "for_each managed instance stays ambiguous",
			instances: map[model.TerraformInstanceKey]model.TerraformInstance{
				{Kind: "data", Type: "local_file", Name: `example["z"]`}:         {Label: "example", Suffix: `["z"]`},
				{Kind: "resource", Type: "local_file", Name: `example["other"]`}: {Label: "example", Suffix: `["other"]`},
			},
			resources: model.Document{"local_file": model.Document{`example["other"]`: model.Document{}}},
		},
		{
			name: "zero instances do not create alias",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataNames := model.Document{}
			for key := range tc.instances {
				if key.Kind == "data" {
					dataNames[key.Name] = model.Document{}
				}
			}
			document := model.Document{"data": model.Document{"local_file": dataNames}}
			if len(tc.resources) > 0 {
				document["resource"] = tc.resources
			}
			got := withUnqualifiedDataOverrides(sources, document, tc.instances)
			_, gotAlias := got[model.TerraformBlock{Type: "local_file", Name: "example"}]
			require.Equal(t, tc.wantAlias, gotAlias)
			if gotAlias {
				file := &model.FileMetadata{TerraformOverrides: got}
				finding, declaration := tffindings.TerraformFindingSource(file, nil, "local_file[example].filename")
				require.NotNil(t, finding)
				require.Equal(t, "override", finding.SourceFileID)
				require.Equal(t, dataBlock, declaration)
			}
		})
	}
}

func TestTerraformLegacyPath(t *testing.T) {
	path := model.SourcePath{{Key: "data"}, {Key: "local_file"}, {Key: "example"}, {Key: "filename"}}
	for length := range 3 {
		require.Empty(t, tffindings.TerraformLegacyPath(path[:length]))
	}
	require.Equal(t, "data.local_file[{{example}}].filename", tffindings.TerraformLegacyPath(path))
}

// writeFile creates dir/name with content and returns the absolute path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func fileMeta(id, path string) *model.FileMetadata {
	return &model.FileMetadata{ID: id, FilePath: path, Document: model.Document{}}
}

func TestBuildRemoteResolverUsesVersion(t *testing.T) {
	repoPath := t.TempDir()
	callerFile := filepath.Join(repoPath, "stack", "main.tf")
	root := filepath.Dir(callerFile)
	orch := &Orchestrator{
		remoteModules: map[string]RemoteModuleProvenance{
			RemoteModuleKey(root, "terraform-aws-modules/vpc/aws", "1.0.0"): {
				ModuleRoot: "/cache/v1", PackageRoot: "/cache",
			},
			RemoteModuleKey(root, "terraform-aws-modules/vpc/aws", "2.0.0"): {
				ModuleRoot: "/cache/v2", PackageRoot: "/cache",
			},
			RemoteModuleKey(filepath.Join(repoPath, "other"), "terraform-aws-modules/vpc/aws", "2.0.0"): {
				ModuleRoot: "/cache/other", PackageRoot: "/cache",
			},
		},
	}

	resolver := orch.buildRemoteResolver(repoPath)
	got, packageRoot, ok := resolver("terraform-aws-modules/vpc/aws", "2.0.0", callerFile, "vpc")
	if !ok {
		t.Fatal("expected resolver hit")
	}
	if got != "/cache/v2" {
		t.Fatalf("resolved dir = %q, want /cache/v2", got)
	}
	if packageRoot != "/cache" {
		t.Fatalf("package root = %q, want /cache", packageRoot)
	}
}

func TestBuildRemoteResolverPrefersCallSpecificMapping(t *testing.T) {
	repoPath := t.TempDir()
	callerFile := filepath.Join(repoPath, "main.tf")
	orch := &Orchestrator{
		remoteModules: map[string]RemoteModuleProvenance{
			RemoteModuleKey(repoPath, "same/source/aws", "1.0.0"): {
				ModuleRoot: "/cache/generic", PackageRoot: "/cache",
			},
			RemoteModuleCallKey(repoPath, "same/source/aws", "1.0.0", "call"): {
				ModuleRoot: "/cache/call", PackageRoot: "/cache",
			},
		},
	}

	resolver := orch.buildRemoteResolver(repoPath)
	got, _, ok := resolver("same/source/aws", "1.0.0", callerFile, "call")
	if !ok {
		t.Fatal("expected resolver hit")
	}
	if got != "/cache/call" {
		t.Fatalf("resolved dir = %q, want /cache/call", got)
	}
}

func TestStripModuleCallsRemovesResolvedRemoteCallSites(t *testing.T) {
	root := t.TempDir()
	rootFile := filepath.Join(root, "main.tf")
	doc := model.Document{
		"module": map[string]interface{}{
			"remote": map[string]interface{}{
				"source":  "terraform-aws-modules/vpc/aws",
				"version": "1.0.0",
			},
		},
	}
	calledDirs := map[string]bool{"/cache/vpc": true}
	successfulRoots := map[string]bool{root: true}

	stripModuleCalls(t.Context(), doc, rootFile, root, calledDirs, successfulRoots, newRootIndex([]string{root}), func(source, version, callerFile, moduleName string) (string, string, bool) {
		if source == "terraform-aws-modules/vpc/aws" && version == "1.0.0" && callerFile == rootFile && moduleName == "remote" {
			return "/cache/vpc", "/cache", true
		}
		return "", "", false
	}, nil)

	if _, ok := doc["module"]; ok {
		t.Fatalf("expected resolved remote module call to be stripped")
	}
}

func TestStripModuleCalls_SkipsFailedRoot(t *testing.T) {
	root := t.TempDir()
	stackA := filepath.Join(root, "stack-a")
	stackB := filepath.Join(root, "stack-b")
	rootFileB := writeFile(t, stackB, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
}
`)
	doc := model.Document{
		"module": map[string]interface{}{
			"bucket": map[string]interface{}{
				"source": "../modules/bucket",
			},
		},
	}
	calledDirs := map[string]bool{filepath.Join(root, "modules", "bucket"): true}
	successfulRoots := map[string]bool{stackA: true} // stack-b eval failed

	stripModuleCalls(t.Context(), doc, rootFileB, root, calledDirs, successfulRoots, newRootIndex([]string{stackA, stackB}), nil, nil)

	if _, ok := doc["module"]; !ok {
		t.Fatal("module call under a failed root must not be stripped")
	}
}

func TestInstantiatedDocs_DoesNotDuplicateStaticResourcesAcrossExpansionLayers(t *testing.T) {
	root := t.TempDir()
	modulePath := writeFile(t, filepath.Join(root, "modules", "app"), "main.tf", `
resource "aws_s3_bucket" "shared" {
  bucket = "shared"
}

resource "aws_s3_bucket" "replica" {
  count  = 2
  bucket = "replica-${count.index}"
}
`)
	fm := fileMeta("mod-id", modulePath)
	resources := []tfeval.ResolvedResource{
		{Type: "aws_s3_bucket", Name: "shared", DefinedIn: modulePath, ModuleAddress: "module.app"},
		{Type: "aws_s3_bucket", Name: "replica[0]", DefinedIn: modulePath, ModuleAddress: "module.app"},
		{Type: "aws_s3_bucket", Name: "replica[1]", DefinedIn: modulePath, ModuleAddress: "module.app"},
	}

	docs, _, _ := instantiatedDocs(
		context.Background(), resources,
		map[string]*model.FileMetadata{absPath(modulePath, root): fm},
		root,
		nil,
		make(map[docContentKey]string),
		make(map[string][]extraCallerInfo),
		make(instantiatedIndex),
		nil,
		newModuleAttributionCache(),
		nil,
		nil,
	)

	if len(docs) != 2 {
		t.Fatalf("expected one document per expansion layer, got %d", len(docs))
	}
	var shared, replicas int
	for _, doc := range docs {
		byType, ok := asStringMap(docAsMap(doc["resource"])["aws_s3_bucket"])
		if !ok {
			t.Fatalf("resource document has unexpected shape: %#v", doc)
		}
		if _, ok := byType["shared"]; ok {
			shared++
		}
		if _, ok := byType["replica"]; ok {
			replicas++
		}
	}
	if shared != 1 {
		t.Fatalf("static resource appears %d times, want exactly once", shared)
	}
	if replicas != 2 {
		t.Fatalf("expanded resource appears %d times, want one per instance", replicas)
	}
}

// A failed root's evaluations are keyed by its directory, so the next root
// cannot reuse them. Releasing the cache also drops the collections keyMemo
// pinned while hashing the locals.
func TestFailedRootReleasesEvalCache(t *testing.T) {
	repo := t.TempDir()
	child := writeFile(t, filepath.Join(repo, "modules", "child"), "main.tf", `
resource "aws_s3_bucket" "c" { bucket = "child" }
`)
	var files model.FileMetadatas
	files = append(files, fileMeta("child", child))
	var roots []string
	for _, name := range []string{"stack-a", "stack-b"} {
		dir := filepath.Join(repo, name)
		path := writeFile(t, dir, "main.tf", `
locals {
  owners  = { a = "alpha", b = "beta" }
  derived = local.owners[var.service]
}
variable "service" { default = "a" }
module "child" {
  source = "../modules/child"
}
resource "aws_s3_bucket" "a" { bucket = local.derived }
`)
		files = append(files, fileMeta(name, path))
		roots = append(roots, dir)
	}

	previous := rootEvalWorkers
	rootEvalWorkers = 1
	defer func() { rootEvalWorkers = previous }()

	// The second root is removed after parsing, so its evaluation fails and
	// the test exercises what a failed root leaves behind.
	if err := os.RemoveAll(filepath.Join(repo, "stack-b")); err != nil {
		t.Fatal(err)
	}

	byAbsPath, filesByDir, _ := indexTerraformFiles(context.Background(), files, repo)
	evaluator := tfeval.New()
	moduleCalls := newModuleCallIndex(filesByDir, func(path string) bool {
		return pathWithinRoot(path, filepath.Join(repo, "modules"))
	})
	if moduleCalls == nil {
		t.Fatal("fixture must index the child module")
	}
	seen := make(map[docContentKey]string)
	extras := make(map[string][]extraCallerInfo)
	instantiated := make(instantiatedIndex)
	rootResources := make(rootResourceProjection)
	var docs []model.Document
	var synthetic []*model.FileMetadata
	var resourceCount int
	var rootEvalOK bool
	evaluateRootModules(
		context.Background(), evaluator, roots, filesByDir, repo, nil, nil, nil,
		byAbsPath, seen, extras, instantiated, rootResources,
		map[string]bool{}, map[string]bool{}, map[string]bool{},
		&docs, &synthetic, &resourceCount, &rootEvalOK, moduleCalls, nil, nil,
	)

	if evaluator.LocalMemoSize() != 0 {
		t.Fatalf("failed roots retained %d local values", evaluator.LocalMemoSize())
	}
	if evaluator.KeyMemoSize() != 0 {
		t.Fatalf("failed roots retained %d hashed collections", evaluator.KeyMemoSize())
	}
	if evaluator.EvalCacheSize() != 0 {
		t.Fatalf("failed roots retained %d module evaluations", evaluator.EvalCacheSize())
	}
}

func TestResolveModuleDocuments_PartialRootFailureKeepsModuleBody(t *testing.T) {
	root := t.TempDir()
	stackA := filepath.Join(root, "stack-a")
	stackB := filepath.Join(root, "stack-b")
	modDir := filepath.Join(root, "modules", "bucket")

	rootFileA := writeFile(t, stackA, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "a"
}
`)
	writeFile(t, stackB, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "b"
}
`)
	writeFile(t, stackB, "broken.tf", `resource "bad" {`) // unreadable root dir fails eval
	modFile := writeFile(t, modDir, "main.tf", `
variable "name" { type = string }
resource "aws_s3_bucket" "this" { bucket = var.name }
`)

	bRootPath := filepath.Join(stackB, "main.tf")
	files := model.FileMetadatas{
		fileMeta("a-root", rootFileA),
		fileMeta("mod-id", modFile),
	}
	bRoot := fileMeta("b-root", bRootPath)
	bRoot.Document = model.Document{
		"module": map[string]interface{}{
			"bucket": map[string]interface{}{
				"source": "../modules/bucket",
				"name":   "b",
			},
		},
	}
	files = append(files, bRoot)

	// Remove stack-b from disk so root evaluation fails reliably (chmod 000 is
	// ignored for root users in CI). Module discovery for the failed root uses
	// the parsed document still held in memory.
	if err := os.RemoveAll(stackB); err != nil {
		t.Fatalf("remove stack-b: %v", err)
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatal("expected partial module resolution to succeed")
	}
	if len(res.suppressed["mod-id"]) != 0 {
		t.Fatalf("shared module must not be suppressed when another root failed eval: %#v", res.suppressed)
	}
}

func TestResolveModuleDocuments_PartialRootFailureKeepsTransitiveModuleBody(t *testing.T) {
	root := t.TempDir()
	successfulRoot := filepath.Join(root, "successful")
	failedRoot := filepath.Join(root, "failed")
	middleDir := filepath.Join(root, "modules", "middle")
	leafDir := filepath.Join(root, "modules", "leaf")

	successfulFile := writeFile(t, successfulRoot, "main.tf", `
module "leaf" {
  source = "../modules/leaf"
}
`)
	failedFile := writeFile(t, failedRoot, "main.tf", `
module "middle" {
  source = "../modules/middle"
}
`)
	middleFile := writeFile(t, middleDir, "main.tf", `
module "leaf" {
  source = "../leaf"
}
`)
	leafFile := writeFile(t, leafDir, "main.tf", `
resource "aws_s3_bucket" "this" {
  bucket = "logs"
}
`)

	files := model.FileMetadatas{
		fileMeta("successful-root", successfulFile),
		fileMeta("middle-id", middleFile),
		fileMeta("leaf-id", leafFile),
	}
	failed := fileMeta("failed-root", failedFile)
	failed.Document = model.Document{
		"module": map[string]interface{}{
			"middle": map[string]interface{}{"source": "../modules/middle"},
		},
	}
	files = append(files, failed)

	// Preserve the parsed root document but make its on-disk evaluation fail.
	if err := os.RemoveAll(failedRoot); err != nil {
		t.Fatalf("remove failed root: %v", err)
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatal("expected the other root to evaluate successfully")
	}
	if len(res.suppressed["leaf-id"]) != 0 {
		t.Fatalf("transitive module beneath failed root must not be suppressed: %#v", res.suppressed)
	}
}

// A module call whose count expands past the old per-block limit instantiates
// every instance and suppresses the source block: nothing is left to scan as
// written.
func TestResolveModuleDocuments_CountPastTheOldLimitInstantiatesEveryInstance(t *testing.T) {
	root := t.TempDir()
	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "buckets")
	const count = 52

	rootFile := writeFile(t, rootDir, "main.tf", `
module "buckets" {
  source = "../modules/buckets"
}
`)
	modFile := writeFile(t, modDir, "main.tf", fmt.Sprintf(`
resource "aws_s3_bucket" "replica" {
  count  = %d
  bucket = "bucket-${count.index}"
}
`, count))

	files := model.FileMetadatas{
		fileMeta("root-id", rootFile),
		fileMeta("mod-id", modFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatal("expected module resolution to succeed")
	}
	if len(res.docs) != count {
		t.Fatalf("expected %d instantiated docs, got %d", count, len(res.docs))
	}
	if !res.suppressed["mod-id"]["aws_s3_bucket"]["replica"] {
		t.Fatalf("fully expanded block must suppress the source block: %#v", res.suppressed["mod-id"])
	}
}

func TestResolveModuleDocuments_InstantiatesAndSuppresses(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "bucket")

	rootFile := writeFile(t, rootDir, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "prod-logs"
}
`)
	modFile := writeFile(t, modDir, "main.tf", `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{
		fileMeta("root-id", rootFile),
		fileMeta("mod-id", modFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}

	if len(res.docs) != 1 {
		t.Fatalf("expected 1 instantiated resource document, got %d: %#v", len(res.docs), res.docs)
	}
	doc := res.docs[0]
	if got := docFileID(doc["id"]); got != "mod-id" {
		t.Fatalf("instantiated doc id prefix = %v, want mod-id (resource definition file)", got)
	}

	// A synthetic file backs the document under the same id and carries the call chain.
	if len(res.syntheticFiles) != 1 {
		t.Fatalf("expected 1 synthetic file, got %d", len(res.syntheticFiles))
	}
	if res.syntheticFiles[0].ID != doc["id"] {
		t.Fatalf("synthetic file id = %v, want doc id %v", res.syntheticFiles[0].ID, doc["id"])
	}
	if res.syntheticFiles[0].ModuleCallChain == "" {
		t.Fatalf("synthetic file should carry a non-empty module call chain")
	}
	if len(res.syntheticFiles[0].Document) != 0 {
		t.Fatalf("synthetic file Document must be empty so Combine skips it")
	}

	resource, _ := doc["resource"].(map[string]interface{})
	bucketType, _ := resource["aws_s3_bucket"].(map[string]interface{})
	this, _ := bucketType["this"].(map[string]interface{})
	if this["bucket"] != "prod-logs" {
		t.Fatalf("instantiated bucket = %#v, want prod-logs", this["bucket"])
	}

	// The module body must be suppressed (so it isn't scanned standalone), but
	// the root file must still be scanned.
	if len(res.suppressed["mod-id"]) == 0 {
		t.Fatalf("module file should be suppressed")
	}
	if len(res.suppressed["root-id"]) != 0 {
		t.Fatalf("root file should not be suppressed")
	}
}

// Data blocks inside a module are instantiated per call like resources, so data
// rules see the values the call passes in and their findings land on the call.
func TestResolveModuleDocuments_InstantiatesDataBlocks(t *testing.T) {
	root := t.TempDir()
	rootFile := writeFile(t, filepath.Join(root, "stack"), "main.tf", `
module "queue" {
  source    = "../modules/queue"
  principal = "*"
}
`)
	modFile := writeFile(t, filepath.Join(root, "modules", "queue"), "main.tf", `
variable "principal" {}

data "aws_ami" "ubuntu" {
  most_recent = true
}

data "aws_iam_policy_document" "p" {
  statement {
    actions = ["sqs:*"]
    principals {
      type        = "AWS"
      identifiers = [var.principal]
    }
  }
}

resource "aws_sqs_queue_policy" "this" {
  queue_url = "q"
  policy    = data.aws_iam_policy_document.p.json
}
`)
	files := model.FileMetadatas{fileMeta("root-id", rootFile), fileMeta("mod-id", modFile)}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	require.True(t, res.ok)
	require.Len(t, res.docs, 1)
	doc := res.docs[0]

	data, _ := doc["data"].(map[string]interface{})
	policyDoc, _ := data["aws_iam_policy_document"].(map[string]interface{})
	p, _ := policyDoc["p"].(map[string]interface{})
	statement, _ := p["statement"].(map[string]interface{})
	principals, _ := statement["principals"].(map[string]interface{})
	require.Equal(t, []interface{}{"*"}, principals["identifiers"])
	ami, _ := data["aws_ami"].(map[string]interface{})
	require.Contains(t, ami, "ubuntu")

	resource, _ := doc["resource"].(map[string]interface{})
	policies, _ := resource["aws_sqs_queue_policy"].(map[string]interface{})
	this, _ := policies["this"].(map[string]interface{})
	require.Equal(t,
		`{"Statement":[{"Action":"sqs:*","Effect":"Allow","Principal":{"AWS":"*"}}],"Version":"2012-10-17"}`+"\n", this["policy"])

	require.True(t, res.suppressed["mod-id"]["data.aws_ami"]["ubuntu"])
	require.True(t, res.suppressed["mod-id"]["data.aws_iam_policy_document"]["p"])
	require.Contains(t, res.syntheticFiles[0].ModuleAttributions, moduleAttributionKey("data.aws_ami", "ubuntu"))
}

// Only the blocks that came back instantiated may be dropped from the file they
// are written in. Dropping the whole file would lose the coverage the scanner
// has today for everything else in it.
func TestRemoveInstantiatedResources(t *testing.T) {
	newDoc := func() model.Document {
		return model.Document{
			"resource": model.Document{
				"aws_s3_bucket": model.Document{
					"replaced": model.Document{"bucket": "x"},
					"kept":     model.Document{"bucket": "y"},
				},
				"aws_sqs_queue": model.Document{
					"untouched": model.Document{"name": "q"},
				},
				"_dd_lines": map[string]model.LineObject{},
			},
			"variable": model.Document{"name": model.Document{}},
		}
	}

	t.Run("removes only the instantiated block", func(t *testing.T) {
		doc := newDoc()
		removeInstantiatedResources(doc, map[string]map[string]bool{
			"aws_s3_bucket": {"replaced": true},
		})

		resources, _ := asStringMap(doc["resource"])
		buckets, _ := asStringMap(resources["aws_s3_bucket"])
		if _, gone := buckets["replaced"]; gone {
			t.Fatalf("instantiated block must not be scanned in place too: %#v", buckets)
		}
		if _, kept := buckets["kept"]; !kept {
			t.Fatalf("a block that produced no instance must keep its coverage: %#v", buckets)
		}
		if _, kept := resources["aws_sqs_queue"]; !kept {
			t.Fatalf("untouched resource types must remain: %#v", resources)
		}
		if _, kept := doc["variable"]; !kept {
			t.Fatalf("non-resource blocks must never be dropped")
		}
	})

	t.Run("drops the resource key once nothing is left under it", func(t *testing.T) {
		doc := newDoc()
		removeInstantiatedResources(doc, map[string]map[string]bool{
			"aws_s3_bucket": {"replaced": true, "kept": true},
			"aws_sqs_queue": {"untouched": true},
		})

		if _, still := doc["resource"]; still {
			t.Fatalf("only parser line metadata was left, so resource should be gone: %#v", doc)
		}
	})

	t.Run("removes instantiated data blocks", func(t *testing.T) {
		doc := model.Document{
			"data": model.Document{
				"aws_ami": model.Document{
					"replaced": model.Document{"most_recent": true},
					"kept":     model.Document{"most_recent": true},
				},
				"aws_iam_policy_document": model.Document{"p": model.Document{}},
			},
			"resource": model.Document{"aws_ami": model.Document{"replaced": model.Document{}}},
		}
		removeInstantiatedResources(doc, map[string]map[string]bool{
			"data.aws_ami":                 {"replaced": true},
			"data.aws_iam_policy_document": {"p": true},
		})

		data, _ := asStringMap(doc["data"])
		require.NotContains(t, data, "aws_iam_policy_document")
		amis, _ := asStringMap(data["aws_ami"])
		require.NotContains(t, amis, "replaced")
		require.Contains(t, amis, "kept")
		resources, _ := asStringMap(doc["resource"])
		require.Contains(t, resources, "aws_ami", "a resource of the same type is a different block")
	})

	t.Run("drops a nameless block's whole type", func(t *testing.T) {
		doc := model.Document{
			"resource": model.Document{
				"aws_lb": []interface{}{model.Document{"name": "one"}},
			},
		}
		removeInstantiatedResources(doc, map[string]map[string]bool{"aws_lb": {"": true}})

		if _, still := doc["resource"]; still {
			t.Fatalf("a nameless block has no name to match, so its type must go: %#v", doc)
		}
	})
}

func TestResolveModuleDocuments_RelativeFilePaths(t *testing.T) {
	root := t.TempDir()

	rootDir := filepath.Join(root, "stack")
	modDir := filepath.Join(root, "modules", "bucket")

	writeFile(t, rootDir, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "prod-logs"
}
`)
	writeFile(t, modDir, "main.tf", `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	// FilePath is repo-relative (not cwd-absolute), as many callers provide.
	files := model.FileMetadatas{
		fileMeta("root-id", filepath.Join("stack", "main.tf")),
		fileMeta("mod-id", filepath.Join("modules", "bucket", "main.tf")),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}

	if len(res.docs) != 1 {
		t.Fatalf("expected 1 instantiated resource document, got %d: %#v", len(res.docs), res.docs)
	}
	if doc := res.docs[0]; docFileID(doc["id"]) != "mod-id" {
		t.Fatalf("instantiated doc id prefix = %v, want mod-id", docFileID(doc["id"]))
	}
	if len(res.suppressed["mod-id"]) == 0 || len(res.suppressed["root-id"]) != 0 {
		t.Fatalf("unexpected suppression map: %#v", res.suppressed)
	}
}

// writeFanOut builds a repository where roots roots all call one module. The
// module spans two files and declares three resources, so the fixture also
// covers grouping. When vary is set each root passes a different value, so
// nothing can be shared between them.
func writeFanOut(t *testing.T, roots int, vary bool) (string, model.FileMetadatas) {
	t.Helper()
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "app")

	writeFile(t, modDir, "buckets.tf", `
variable "name" { type = string }

resource "aws_s3_bucket" "primary" {
  bucket = var.name
}

resource "aws_s3_bucket" "backup" {
  bucket = "${var.name}-backup"
}
`)
	writeFile(t, modDir, "queue.tf", `
resource "aws_sqs_queue" "events" {
  name = var.name
}
`)

	files := model.FileMetadatas{
		fileMeta("mod-buckets", filepath.Join(modDir, "buckets.tf")),
		fileMeta("mod-queue", filepath.Join(modDir, "queue.tf")),
	}
	for i := range roots {
		name := "shared"
		if vary {
			name = fmt.Sprintf("root-%d", i)
		}
		dir := filepath.Join(root, fmt.Sprintf("stack-%d", i))
		writeFile(t, dir, "main.tf", fmt.Sprintf(`
module "app" {
  source = "../modules/app"
  name   = %q
}
`, name))
		files = append(files, fileMeta(fmt.Sprintf("root-%d", i), filepath.Join(dir, "main.tf")))
	}
	return root, files
}

// The payload has to stay proportional to the configuration. Roots that call a
// module with the same inputs resolve to the same content and must share
// documents; only genuinely different content may add any.
func TestResolveModuleDocuments_DocumentsDoNotGrowWithCallSites(t *testing.T) {
	const modFiles = 2

	for _, roots := range []int{1, 4, 32} {
		repo, files := writeFanOut(t, roots, false)
		res := resolveModuleDocumentsForTest(context.Background(), files, repo, nil, nil, nil, nil, nil, nil)
		if !res.ok {
			t.Fatalf("roots=%d: resolveModuleDocuments ok = false", roots)
		}
		if len(res.docs) != modFiles {
			t.Fatalf("roots=%d: %d documents, want %d — identical calls must share documents",
				roots, len(res.docs), modFiles)
		}
		// Every call site still has to be reported, through cloned findings.
		if got := deduplicatedCallerCount(&res); got != (roots-1)*modFiles {
			t.Fatalf("roots=%d: %d deduplicated callers, want %d", roots, got, (roots-1)*modFiles)
		}
		if got := len(res.syntheticFiles); got != modFiles {
			t.Fatalf("roots=%d: %d synthetic files, want one per document", roots, got)
		}
	}

	// Different inputs genuinely produce different content, so those do scale.
	repo, files := writeFanOut(t, 8, true)
	res := resolveModuleDocumentsForTest(context.Background(), files, repo, nil, nil, nil, nil, nil, nil)
	if len(res.docs) != 8*modFiles {
		t.Fatalf("%d documents for 8 differing roots, want %d", len(res.docs), 8*modFiles)
	}
}

// A module file reaches Rego the way any other Terraform file does: one
// document holding that file's resources, and nothing else.
func TestResolveModuleDocuments_DocumentMirrorsItsFile(t *testing.T) {
	repo, files := writeFanOut(t, 1, false)
	res := resolveModuleDocumentsForTest(context.Background(), files, repo, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatal("resolveModuleDocuments ok = false")
	}

	byFile := map[string]model.Document{}
	for _, doc := range res.docs {
		byFile[docFileID(doc["id"])] = doc
	}
	if len(byFile) != 2 {
		t.Fatalf("expected one document per module file, got %#v", byFile)
	}

	buckets, _ := asStringMap(byFile["mod-buckets"]["resource"])
	byName, _ := asStringMap(buckets["aws_s3_bucket"])
	if len(buckets) != 1 || len(byName) != 2 {
		t.Fatalf("both resources of buckets.tf belong in one document: %#v", buckets)
	}
	if _, leaked := buckets["aws_sqs_queue"]; leaked {
		t.Fatalf("a document must not carry another file's resources: %#v", buckets)
	}
	for _, doc := range res.docs {
		for key := range doc {
			if key != "id" && key != "file" && key != "resource" {
				t.Fatalf("unexpected key %q: a document must look like a parsed file", key)
			}
		}
	}
}

// Document ids feed finding fingerprints, so the same repository must always
// produce the same ones. Roots are discovered by walking a map, so nothing but
// an explicit ordering keeps the same caller owning a shared document.
func TestResolveModuleDocuments_DocumentIDsAreStable(t *testing.T) {
	// All roots resolve identically, so every document but one is deduplicated
	// and something has to decide which caller owns it.
	repo, files := writeFanOut(t, 8, false)

	snapshot := func() ([]string, map[string][]string) {
		res := resolveModuleDocumentsForTest(context.Background(), files, repo, nil, nil, nil, nil, nil, nil)
		ids := make([]string, 0, len(res.docs))
		for _, doc := range res.docs {
			ids = append(ids, doc["id"].(string))
		}
		extras := map[string][]string{}
		for primary, callers := range res.extras {
			for _, c := range callers {
				extras[primary] = append(extras[primary], c.docID)
			}
			sort.Strings(extras[primary])
		}
		return ids, extras
	}

	wantIDs, wantExtras := snapshot()
	for run := range 3 {
		ids, extras := snapshot()
		if !reflect.DeepEqual(ids, wantIDs) {
			t.Fatalf("run %d: documents changed between runs:\n%v\n%v", run, ids, wantIDs)
		}
		if !reflect.DeepEqual(extras, wantExtras) {
			t.Fatalf("run %d: deduplicated callers changed between runs:\n%v\n%v", run, extras, wantExtras)
		}
	}
}

func TestResolveModuleDocuments_TwoRootsSameChildDifferentVars(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "bucket")
	if err := os.MkdirAll(filepath.Join(root, "stack-a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "stack-b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(root, "stack-a"), "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "from-a"
}
`)
	writeFile(t, filepath.Join(root, "stack-b"), "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "from-b"
}
`)
	modFile := writeFile(t, modDir, "main.tf", `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{
		fileMeta("a-root", filepath.Join(root, "stack-a", "main.tf")),
		fileMeta("b-root", filepath.Join(root, "stack-b", "main.tf")),
		fileMeta("mod-id", modFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}
	if len(res.docs) != 2 {
		t.Fatalf("want 2 instantiated bucket docs (one per root), got %d: %#v", len(res.docs), res.docs)
	}
	names := make(map[string]int)
	docIDs := make(map[string]bool)
	for _, doc := range res.docs {
		if got := docFileID(doc["id"]); got != "mod-id" {
			t.Fatalf("doc id prefix = %v, want mod-id", got)
		}
		docIDs[doc["id"].(string)] = true
		docRes, _ := doc["resource"].(map[string]interface{})
		bt, _ := docRes["aws_s3_bucket"].(map[string]interface{})
		th, _ := bt["this"].(map[string]interface{})
		b, _ := th["bucket"].(string)
		names[b]++
	}
	if names["from-a"] != 1 || names["from-b"] != 1 {
		t.Fatalf("bucket values = %#v, want one from-a and one from-b", names)
	}
	// The two callers must produce distinct document ids and distinct call chains
	// so their findings get distinct fingerprints instead of collapsing.
	if len(docIDs) != 2 {
		t.Fatalf("want 2 distinct per-caller doc ids, got %d: %#v", len(docIDs), docIDs)
	}
	chains := make(map[string]bool)
	for _, sf := range res.syntheticFiles {
		chains[sf.ModuleCallChain] = true
	}
	if len(chains) != 2 {
		t.Fatalf("want 2 distinct module call chains (one per root), got %d: %#v", len(chains), chains)
	}
	if len(res.suppressed["mod-id"]) == 0 {
		t.Fatalf("shared module file should be suppressed")
	}
}

// Two roots, identical module inputs: one OPA doc, second caller in extras.
func TestResolveModuleDocuments_CrossRootIdenticalContentDeduped(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "bucket")
	if err := os.MkdirAll(filepath.Join(root, "stack-a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "stack-b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Both roots pass the same value so content dedup merges them.
	writeFile(t, filepath.Join(root, "stack-a"), "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "shared"
}
`)
	writeFile(t, filepath.Join(root, "stack-b"), "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "shared"
}
`)
	modFile := writeFile(t, modDir, "main.tf", `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{
		fileMeta("a-root", filepath.Join(root, "stack-a", "main.tf")),
		fileMeta("b-root", filepath.Join(root, "stack-b", "main.tf")),
		fileMeta("mod-id", modFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}

	if len(res.docs) != 1 {
		t.Fatalf("want 1 deduplicated bucket doc, got %d: %#v", len(res.docs), res.docs)
	}
	primaryID, _ := res.docs[0]["id"].(string)
	if primaryID == "" {
		t.Fatalf("primary doc has no id: %#v", res.docs[0])
	}

	if len(res.extras) != 1 {
		t.Fatalf("want extras for exactly 1 primary doc, got %d: %#v", len(res.extras), res.extras)
	}
	dupes := res.extras[primaryID]
	if len(dupes) != 1 {
		t.Fatalf("want 1 deduplicated caller recorded in extras, got %d: %#v", len(dupes), dupes)
	}

	if len(res.syntheticFiles) != 1 {
		t.Fatalf("want 1 synthetic file for the primary doc, got %d", len(res.syntheticFiles))
	}

	if dupes[0].docID == primaryID {
		t.Fatalf("deduplicated caller must have a distinct doc id from the primary")
	}
	if dupes[0].callChain == res.syntheticFiles[0].ModuleCallChain {
		t.Fatalf("deduplicated caller must have a distinct call chain from the primary")
	}
	if dupes[0].callChain == "" {
		t.Fatalf("deduplicated caller must carry a non-empty call chain")
	}
}

func TestNewInstanceFileMetadata_LineInfoDocumentNotAliased(t *testing.T) {
	fm := &model.FileMetadata{
		ID: "mod-id",
		LineInfoDocument: map[string]interface{}{
			"resource": map[string]interface{}{
				"aws_s3_bucket": map[string]interface{}{"this": map[string]interface{}{}},
			},
		},
	}
	synth := newInstanceFileMetadata(fm, "synth-id", "stack|module.x", nil)
	delete(fm.LineInfoDocument, "resource")
	if _, ok := synth.LineInfoDocument["resource"]; !ok {
		t.Fatal("synthetic LineInfoDocument must keep resource after suppression on parent")
	}
}

func TestResolveModuleDocuments_DifferentSourcesSameAttrsNotDeduped(t *testing.T) {
	root := t.TempDir()
	modA := filepath.Join(root, "modules", "bucket-a")
	modB := filepath.Join(root, "modules", "bucket-b")
	if err := os.MkdirAll(filepath.Join(root, "stack-a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "stack-b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modB, 0o755); err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(root, "stack-a"), "main.tf", `
module "bucket" {
  source = "../modules/bucket-a"
  name   = "shared"
}
`)
	writeFile(t, filepath.Join(root, "stack-b"), "main.tf", `
module "bucket" {
  source = "../modules/bucket-b"
  name   = "shared"
}
`)
	modAFile := writeFile(t, modA, "main.tf", `
variable "name" { type = string }
resource "aws_s3_bucket" "this" { bucket = var.name }
`)
	modBFile := writeFile(t, modB, "main.tf", `
variable "name" { type = string }
resource "aws_s3_bucket" "this" { bucket = var.name }
`)

	files := model.FileMetadatas{
		fileMeta("a-root", filepath.Join(root, "stack-a", "main.tf")),
		fileMeta("b-root", filepath.Join(root, "stack-b", "main.tf")),
		fileMeta("mod-a", modAFile),
		fileMeta("mod-b", modBFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}
	if len(res.docs) != 2 {
		t.Fatalf("want 2 docs (different module sources), got %d: %#v", len(res.docs), res.docs)
	}
	if len(res.extras) != 0 {
		t.Fatalf("want no dedup extras for distinct module sources, got %#v", res.extras)
	}
	docIDs := make(map[string]bool)
	for _, doc := range res.docs {
		docIDs[doc["id"].(string)] = true
	}
	if len(docIDs) != 2 {
		t.Fatalf("want 2 distinct doc ids, got %d: %#v", len(docIDs), docIDs)
	}
}

func TestResolveModuleDocuments_AllRootsFailEvalNoSuppression(t *testing.T) {
	root := t.TempDir()
	stackDir := filepath.Join(root, "stack")
	writeFile(t, stackDir, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "x"
}
`)
	if err := os.RemoveAll(stackDir); err != nil {
		t.Fatal(err)
	}

	// Only the missing root stack is in the scan input so no other directory
	// is misclassified as an unevaluated "root" when CalledLocalDirs cannot run.
	files := model.FileMetadatas{
		fileMeta("root-id", filepath.Join("stack", "main.tf")),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if res.ok {
		t.Fatalf("resolveModuleDocuments ok = true, want false when all roots fail")
	}
	if len(res.docs) != 0 {
		t.Fatalf("want no instantiation when root eval fails, got %#v", res.docs)
	}
	if len(res.suppressed) != 0 {
		t.Fatalf("want no suppression when all root evals fail, got %#v", res.suppressed)
	}
}

func TestResolveModuleDocuments_OrphanModuleEvaluatedAsRoot(t *testing.T) {
	root := t.TempDir()
	// An uncalled repository module is evaluated as a standalone root.
	// Missing inputs retain the legacy expression representation.
	orphan := filepath.Join(root, "orphan")
	orphanFile := writeFile(t, orphan, "main.tf", `
variable "name" { type = string }

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{fileMeta("orphan-id", orphanFile)}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true for orphan root")
	}
	require.Empty(t, res.docs, "root resources overlay their source document instead of adding a synthetic document")
	projection := res.rootResources["orphan-id"]
	require.NotNil(t, projection)
	bucket := docAsMap(projection.resources["aws_s3_bucket"]["this"])
	require.Equal(t, "${var.name}", bucket["bucket"])
	require.True(t, res.suppressed["orphan-id"]["aws_s3_bucket"]["this"], "replace the original resource")
}

func TestResolveModuleDocuments_NestedModules(t *testing.T) {
	root := t.TempDir()

	rootFile := writeFile(t, filepath.Join(root, "stack"), "main.tf", `
module "a" {
  source = "../a"
  name   = "deep"
}
`)
	writeFile(t, filepath.Join(root, "a"), "main.tf", `
variable "name" { type = string }

module "b" {
  source = "../b"
  name   = var.name
}
`)
	leafFile := writeFile(t, filepath.Join(root, "b"), "main.tf", `
variable "name" { type = string }

resource "aws_s3_bucket" "leaf" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{
		fileMeta("root-id", rootFile),
		fileMeta("a-id", filepath.Join(root, "a", "main.tf")),
		fileMeta("leaf-id", leafFile),
	}

	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, nil, nil)
	if !res.ok {
		t.Fatalf("resolveModuleDocuments ok = false, want true")
	}

	if len(res.docs) != 1 {
		t.Fatalf("expected 1 instantiated resource, got %d: %#v", len(res.docs), res.docs)
	}
	doc := res.docs[0]
	if got := docFileID(doc["id"]); got != "leaf-id" {
		t.Fatalf("doc id prefix = %v, want leaf-id", got)
	}
	resource, _ := doc["resource"].(map[string]interface{})
	bucketType, _ := resource["aws_s3_bucket"].(map[string]interface{})
	leaf, _ := bucketType["leaf"].(map[string]interface{})
	if leaf["bucket"] != "deep" {
		t.Fatalf("leaf bucket = %#v, want deep", leaf["bucket"])
	}

	if !res.suppressed["leaf-id"]["aws_s3_bucket"]["leaf"] {
		t.Fatalf("the instantiated leaf resource should be replaced: %#v", res.suppressed)
	}
	// The intermediate module only calls another module, so it has no resource
	// block to replace and nothing about it should be dropped.
	if len(res.suppressed["a-id"]) != 0 {
		t.Fatalf("intermediate module declares no resources, nothing to replace: %#v", res.suppressed)
	}
	if len(res.suppressed["root-id"]) != 0 {
		t.Fatalf("root file should not be suppressed")
	}
}

func TestInstantiateLocalModules_NoMutationWhenResolveFails(t *testing.T) {
	root := t.TempDir()
	stackDir := filepath.Join(root, "stack")
	writeFile(t, stackDir, "main.tf", `
module "bucket" {
  source = "../modules/bucket"
  name   = "x"
}
`)
	if err := os.RemoveAll(stackDir); err != nil {
		t.Fatal(err)
	}

	rootFM := &model.FileMetadata{
		ID:       "root-id",
		FilePath: filepath.Join("stack", "main.tf"),
		Document: model.Document{
			"module": map[string]interface{}{
				"bucket": map[string]interface{}{"source": "../modules/bucket"},
			},
		},
	}
	files := model.FileMetadatas{rootFM}

	hook := NewOrchestrator()
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())
	if docs, synthetic, extras, moduleFiles := hook.instantiateLocalModules(ctx, files, root, vfs.DiskFS{}, nil, nil, nil); docs != nil || synthetic != nil || extras != nil || moduleFiles != nil {
		t.Fatalf("instantiateLocalModules = (%#v, %#v, %#v), want nil when resolve aborts", docs, synthetic, extras)
	}
	if _, has := rootFM.Document["module"]; !has {
		t.Fatalf("expected module block preserved on root when evaluation failed")
	}
	if !strings.Contains(logs.String(), `"module_resources_instantiated":0`) {
		t.Fatalf("expected zero instantiated resources in structured log, got %q", logs.String())
	}
}

func TestDeduplicatedCallerCount(t *testing.T) {
	res := moduleResolutionResult{
		docs: []model.Document{{}, {}},
		extras: map[string][]extraCallerInfo{
			"first":  {{}, {}},
			"second": {{}},
		},
	}

	if got := deduplicatedCallerCount(&res); got != 3 {
		t.Fatalf("deduplicatedCallerCount() = %d, want 3", got)
	}
}

func TestCalledModuleDirsFromDocuments_MergedEnvironmentLayout(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "mod", "helpers")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(root, "mod", "environments", "prod", "main.tf")

	dirs, ok := calledModuleDirsFromDocuments(t.Context(), vfs.DiskFS{}, model.FileMetadatas{
		{
			ID:       "env-id",
			FilePath: envFile,
			Document: model.Document{
				"module": map[string]interface{}{
					"helpers": map[string]interface{}{"source": "./helpers"},
				},
			},
		},
	}, root, nil)
	if !ok || !reflect.DeepEqual(dirs, []string{modDir}) {
		t.Fatalf("calledModuleDirsFromDocuments() = %v, %v; want [%s]", dirs, ok, modDir)
	}
}

func TestCalledModuleDirsFromDocuments_LocalModule(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "bucket")
	rootFile := filepath.Join(root, "stack", "main.tf")

	dirs, ok := calledModuleDirsFromDocuments(t.Context(), nil, model.FileMetadatas{
		{
			ID:       "root-id",
			FilePath: rootFile,
			Document: model.Document{
				"module": map[string]interface{}{
					"bucket": map[string]interface{}{
						"source": "../modules/bucket",
					},
				},
			},
		},
	}, root, nil)
	if !ok {
		t.Fatal("expected document-based discovery")
	}
	want := filepath.Clean(modDir)
	if len(dirs) != 1 || dirs[0] != want {
		t.Fatalf("dirs = %#v, want [%q]", dirs, want)
	}
}

func TestResolveModuleTargetDirDoesNotFetchSkippedLocal(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "linked", "./missing")
	remote := func(_, _, _, _ string) (string, string, bool) {
		t.Error("skipped local source reached the remote resolver")
		return root, root, true
	}
	dir, ok := resolveModuleTargetDir(t.Context(), vfs.DiskFS{}, root, root, "./linked", "", "", "", remote)
	require.False(t, ok)
	require.Empty(t, dir)
}

func TestDiscoverCalledModuleDirs_UsesParsedDocument(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "bucket")
	rootFile := filepath.Join(root, "stack", "main.tf")

	evaluator := tfeval.New()
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())

	dirs := discoverCalledModuleDirs(ctx, evaluator, model.FileMetadatas{
		{
			ID:       "root-id",
			FilePath: rootFile,
			Document: model.Document{
				"module": map[string]interface{}{
					"bucket": map[string]interface{}{
						"source": "../modules/bucket",
					},
				},
			},
		},
	}, root, nil, filepath.Join(root, "stack"))

	want := filepath.Clean(modDir)
	if len(dirs) != 1 || dirs[0] != want {
		t.Fatalf("dirs = %#v, want [%q]", dirs, want)
	}
	if strings.Contains(logs.String(), "falling back") {
		t.Fatalf("did not expect fallback log, got %q", logs.String())
	}
}

func TestDiscoverCalledModuleDirs_FallsBackWhenDocumentEmpty(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "modules", "bucket")
	writeFile(t, modDir, "main.tf", `resource "test" "x" {}`)
	rootFile := writeFile(t, filepath.Join(root, "stack"), "main.tf", `
module "bucket" {
  source = "../modules/bucket"
}
`)

	evaluator := tfeval.New()
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())

	dirs := discoverCalledModuleDirs(ctx, evaluator, model.FileMetadatas{
		fileMeta("root-id", rootFile),
	}, root, nil, filepath.Dir(rootFile))

	want := filepath.Clean(modDir)
	if len(dirs) != 1 || dirs[0] != want {
		t.Fatalf("dirs = %#v, want [%q]", dirs, want)
	}
	if !strings.Contains(logs.String(), "falling back to directory parse") {
		t.Fatalf("expected fallback debug log, got %q", logs.String())
	}
}

func TestShouldInstantiateLocalModules(t *testing.T) {
	tests := []struct {
		name      string
		platforms []string
		files     model.FileMetadatas
		want      bool
	}{
		{
			name:      "Terraform configuration",
			platforms: []string{"Terraform"},
			files:     model.FileMetadatas{{FilePath: "main.tf"}},
			want:      true,
		},
		{
			name:      "mixed platforms",
			platforms: []string{"Dockerfile", "Terraform"},
			files:     model.FileMetadatas{{FilePath: "main.tf"}},
			want:      true,
		},
		{
			name:      "case insensitive",
			platforms: []string{"terraform"},
			files:     model.FileMetadatas{{FilePath: "main.tf"}},
			want:      true,
		},
		{
			name:      "Terraform plan JSON",
			platforms: []string{"Terraform"},
			files:     model.FileMetadatas{{FilePath: "plan.json"}},
			want:      false,
		},
		{
			name:      "other platform",
			platforms: []string{"Kubernetes"},
			files:     model.FileMetadatas{{FilePath: "main.tf"}},
			want:      false,
		},
		{name: "empty", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldInstantiateLocalModules(tt.platforms, tt.files); got != tt.want {
				t.Fatalf(
					"shouldInstantiateLocalModules(%v, %v) = %t, want %t",
					tt.platforms,
					tt.files,
					got,
					tt.want,
				)
			}
		})
	}
}

// A build system merges environments/<name> into its module before running
// Terraform, so a relative source in an environment file is relative to the
// module. The called module must be instantiated from there, and its body not
// also scanned as a standalone root.
func TestResolveModuleDocuments_MergedEnvironmentLayout(t *testing.T) {
	root := t.TempDir()
	envFile := writeFile(t, filepath.Join(root, "svc", "environments", "prod"), "main.tf", `
module "bucket" {
  source = "./modules/bucket"
  name   = "prod-logs"
}
`)
	modFile := writeFile(t, filepath.Join(root, "svc", "modules", "bucket"), "main.tf", `
variable "name" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.name
}
`)

	files := model.FileMetadatas{fileMeta("env-id", envFile), fileMeta("mod-id", modFile)}
	res := resolveModuleDocumentsForTest(context.Background(), files, root, nil, nil, nil, nil, vfs.DiskFS{}, nil)
	if !res.ok || len(res.docs) != 1 {
		t.Fatalf("expected the module instantiated once, got ok=%v docs=%#v", res.ok, res.docs)
	}
	resource, _ := res.docs[0]["resource"].(map[string]interface{})
	bucketType, _ := resource["aws_s3_bucket"].(map[string]interface{})
	this, _ := bucketType["this"].(map[string]interface{})
	if this["bucket"] != "prod-logs" {
		t.Fatalf("instantiated bucket = %#v, want the caller's prod-logs", this["bucket"])
	}
	if len(res.suppressed["mod-id"]) == 0 {
		t.Fatal("the called module must not also be scanned as a root")
	}
}

func TestTerraformRootDirs_RepositoryEntryPointsOnly(t *testing.T) {
	repo, outside := t.TempDir(), t.TempDir()
	root := filepath.Join(repo, "stack")
	local := filepath.Join(repo, "local")
	uncalledLocal := filepath.Join(repo, "uncalled")
	cache := filepath.Join(repo, ".cache", "modules")
	dirs := map[string]bool{repo: true, root: true, local: true, uncalledLocal: true, cache: true, outside: true}
	called := map[string]bool{local: true}
	got := terraformRootDirs(dirs, called, externalModuleFiles(repo, func(path string) bool { return pathWithinRoot(path, cache) }))
	require.ElementsMatch(t, []string{repo, root, uncalledLocal}, got)
	require.IsIncreasing(t, got)
}

func TestTerraformFindingPathNormalizesLegacyLabels(t *testing.T) {
	for _, prefix := range []string{"", "resource.", "data."} {
		for _, format := range []string{
			"aws_s3_bucket[%s]", "aws_s3_bucket.%s", "aws_s3_bucket[{{%s}}]", "aws_s3_bucket.{{%s}}",
			`aws_s3_bucket["%s"]`, "aws_s3_bucket['%s']",
		} {
			for _, property := range []string{"acl", "tags[0].name", "lifecycle.ignore_changes[0]"} {
				key := prefix + fmt.Sprintf(format, "this") + "." + property
				t.Run(key, func(t *testing.T) {
					block, field := tffindings.OverrideFindingPath(nil, key)
					require.Equal(t, model.TerraformBlock{
						Kind: strings.TrimSuffix(prefix, "."), Type: "aws_s3_bucket", Name: "this",
					}, block)
					expected := strings.Split(property, "[")[0]
					require.Equal(t, expected, field)
					canonical := block
					if canonical.Kind == "" {
						canonical.Kind = "resource"
					}
					occurrence := &model.ResourceOccurrence{StructuralPath: model.SourcePath{
						{Key: canonical.Kind}, {Key: canonical.Type}, {Key: canonical.Name},
					}}
					require.Equal(t, []*model.ResourceOccurrence{occurrence}, engine.TerraformOccurrences([]*model.ResourceOccurrence{occurrence}, nil, key))
					file := &model.FileMetadata{TerraformOverrides: map[model.TerraformBlock]*model.TerraformOverrideSource{
						canonical: {Fields: map[string]string{field: "override"}},
					}}
					finding, declaration := tffindings.TerraformFindingSource(file, nil, key)
					require.NotNil(t, finding)
					require.Equal(t, "override", finding.SourceFileID)
					require.Equal(t, canonical, declaration)
				})
			}
		}
	}
	path := model.SourcePath{{Key: "resource"}, {Key: "aws_s3_bucket"}, {Key: "{{literal}}"}, {Key: "acl"}}
	block, field := tffindings.OverrideFindingPath(path, "")
	require.Equal(t, "{{literal}}", block.Name, "structured source keys are literal and never use legacy wrapping")
	require.Equal(t, "acl", field)
}

func TestResolveModuleDocuments_AmbiguousRootKeepsOriginalInput(t *testing.T) {
	for _, kind := range []string{"resource", "data"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			first := writeFile(t, root, "first.tf", fmt.Sprintf(`%s "aws_s3_bucket" "b" { acl = "public-read" }`, kind))
			second := writeFile(t, root, "second.tf", fmt.Sprintf(`%s "aws_s3_bucket" "b" { acl = "private" }`, kind))
			files := append(parseTerraform(t, first), parseTerraform(t, second)...)
			hook := NewOrchestrator()
			docs, synthetic, _, _ := hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, nil, nil)
			require.Empty(t, docs)
			require.Empty(t, synthetic)
			for _, file := range files {
				require.NotEmpty(t, file.Document[kind], "ambiguous declarations must retain their legacy representation")
			}
		})
	}
}

func TestResolveModuleDocuments_DuplicateRootFallbackResolvesSharedVarsAndSuppressesZeroCount(t *testing.T) {
	root := t.TempDir()
	varsFile := writeFile(t, root, "variables.tf", `
variable "enc" {
  type    = bool
  default = false
}
locals {
  size = 10
}
`)
	mainFile := writeFile(t, root, "main.tf", `
resource "aws_ebs_volume" "v" {
  encrypted = var.enc
  size      = local.size
}
resource "aws_s3_bucket" "disabled" {
  count = 0
  acl   = "public-read"
}
`)
	dup1 := writeFile(t, root, "dup1.tf", `resource "aws_sqs_queue" "dup" { name = "a" }`)
	dup2 := writeFile(t, root, "dup2.tf", `resource "aws_sqs_queue" "dup" { name = "b" }`)

	var files model.FileMetadatas
	for _, p := range []string{varsFile, mainFile, dup1, dup2} {
		files = append(files, parseTerraform(t, p)...)
	}

	hook := NewOrchestrator()
	_, _, _, _ = hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, nil, nil)

	var mainDoc model.Document
	for _, f := range files {
		if filepath.Base(f.FilePath) == "main.tf" {
			mainDoc = f.Document
		}
	}
	require.NotNil(t, mainDoc)
	resMap, _ := mainDoc["resource"].(map[string]interface{})
	ebsMap, _ := resMap["aws_ebs_volume"].(map[string]interface{})
	vMap, _ := ebsMap["v"].(map[string]interface{})
	require.Equal(t, false, vMap["encrypted"], "sibling variables.tf default must resolve in duplicate-root fallback")
	require.Equal(t, "10", fmt.Sprint(vMap["size"]), "sibling locals block must resolve in duplicate-root fallback")
	s3Map, _ := resMap["aws_s3_bucket"].(map[string]interface{})
	require.NotContains(t, s3Map, "disabled", "zero-count resource must be suppressed in duplicate-root fallback")
}

func TestResolveModuleDocuments_ProviderOverrideKeepsOverrideDocument(t *testing.T) {
	root := t.TempDir()
	mainFile := writeFile(t, root, "main.tf", `
variable "insecure" {
  default = false
}
provider "kubernetes" {
  insecure = var.insecure
}
resource "aws_s3_bucket" "b" {
  bucket = "x"
}
`)
	overrideFile := writeFile(t, root, "override.tf", `
provider "kubernetes" {
  insecure = true
}
`)
	files := append(parseTerraform(t, mainFile), parseTerraform(t, overrideFile)...)
	hook := NewOrchestrator()
	_, _, _, _ = hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, nil, nil)

	for _, f := range files {
		prov := docAsMap(f.Document["provider"])
		k8s := docAsMap(prov["kubernetes"])
		require.NotNil(t, k8s, "provider block must remain present in %s", filepath.Base(f.FilePath))
		raw, err := json.Marshal(k8s["insecure"])
		require.NoError(t, err)
		switch filepath.Base(f.FilePath) {
		case "main.tf":
			require.Equal(t, "false", string(raw), "base provider file must resolve var.insecure without absorbing override")
		case "override.tf":
			require.Equal(t, "true", string(raw), "override provider file must stay unsuppressed for attribution")
		}
	}
}

func TestResolveModuleDocuments_ExternalModuleZeroCountAndEmptyForEachSuppressed(t *testing.T) {
	root := t.TempDir()
	extDir := filepath.Join(t.TempDir(), "remote_mod")
	require.NoError(t, os.MkdirAll(extDir, 0o755))

	rootFile := writeFile(t, root, "main.tf", `
module "svc" {
  source  = "registry.terraform.io/hashicorp/example/aws"
  version = "1.0.0"
}
`)
	modFile := writeFile(t, extDir, "main.tf", `
variable "enable_alt" {
  default = false
}
variable "enable_logs" {
  default = false
}
resource "aws_s3_bucket" "active" {
  bucket = "active-bucket"
}
resource "aws_s3_bucket" "disabled_count" {
  count  = var.enable_alt ? 1 : 0
  bucket = "never-created-count"
}
resource "aws_cloudwatch_log_group" "disabled_foreach" {
  for_each = var.enable_logs ? toset(["a"]) : toset([])
  name     = each.key
}
`)

	files := append(parseTerraform(t, rootFile), parseTerraform(t, modFile)...)
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_s3_bucket[_]
}
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_cloudwatch_log_group[_]
}`,
	}})

	hook := NewOrchestrator()
	hook.SetRemoteModules(map[string]RemoteModuleProvenance{
		RemoteModuleKey(root, "registry.terraform.io/hashicorp/example/aws", "1.0.0"): {
			Source:          "registry.terraform.io/hashicorp/example/aws",
			ResolvedVersion: "1.0.0",
			CanonicalSource: "registry.terraform.io/hashicorp/example/aws",
			SourceType:      "registry",
			ModuleRoot:      extDir,
			PackageRoot:     extDir,
		},
	})
	hook.SetExternalModulePaths([]string{extDir})
	docs, _, _, _ := hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	require.Len(t, docs, 1, "only the deployed active bucket should be instantiated")
	for _, f := range files {
		if filepath.Dir(f.FilePath) != extDir {
			continue
		}
		resMap := docAsMap(f.Document["resource"])
		require.NotContains(t, docAsMap(resMap["aws_s3_bucket"]), "active")
		require.NotContains(t, docAsMap(resMap["aws_s3_bucket"]), "disabled_count",
			"zero-count external module resource must be suppressed from raw module doc")
		require.NotContains(t, docAsMap(resMap["aws_cloudwatch_log_group"]), "disabled_foreach",
			"empty-for_each external module resource must be suppressed from raw module doc")
	}
}

func TestResolveModuleDocuments_EmptyRootResourceRefFlowsToChildModule(t *testing.T) {
	root := t.TempDir()
	modDir := filepath.Join(root, "mod")
	require.NoError(t, os.MkdirAll(modDir, 0o755))

	rootFile := writeFile(t, root, "main.tf", `
resource "aws_s3_bucket" "empty" {
  count  = 0
  bucket = "never"
}
module "svc" {
  source  = "./mod"
  logging = try(length(aws_s3_bucket.empty) == 0, false)
}
`)
	modFile := writeFile(t, modDir, "main.tf", `
variable "logging" {
  default = false
}
resource "aws_s3_bucket" "data" {
  bucket = "data-bucket"
}
resource "aws_s3_bucket" "logs" {
  count  = var.logging ? 1 : 0
  bucket = "logs-bucket"
}
`)

	files := append(parseTerraform(t, rootFile), parseTerraform(t, modFile)...)
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_s3_bucket[_]
}`,
	}})

	hook := NewOrchestrator()
	docs, _, _, _ := hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	require.Len(t, docs, 1, "mod/main.tf should produce one instantiated document")
	resMap := docAsMap(docs[0]["resource"])
	buckets := docAsMap(resMap["aws_s3_bucket"])
	require.Contains(t, buckets, "data")
	require.Contains(t, buckets, "logs", "length(aws_s3_bucket.empty) == 0 must evaluate to true and instantiate logs alongside data")
}

func TestResolveModuleDocuments_NoTargetFastPathDoesNotDisableChildRemoteCall(t *testing.T) {
	root := t.TempDir()
	wrapperDir := filepath.Join(root, "wrapper")
	require.NoError(t, os.MkdirAll(wrapperDir, 0o755))

	rootFile := writeFile(t, root, "main.tf", `
module "w" {
  source  = "./wrapper"
  enabled = true
}
`)
	wrapperFile := writeFile(t, wrapperDir, "main.tf", `
variable "enabled" {
  default = false
}
module "remote_svc" {
  count  = var.enabled ? 1 : 0
  source = "terraform-aws-modules/s3-bucket/aws"
  acl    = "public-read"
}
`)

	files := append(parseTerraform(t, rootFile), parseTerraform(t, wrapperFile)...)
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_kms_key[_]
}`,
	}})

	hook := NewOrchestrator()
	_, _, _, _ = hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	for _, f := range files {
		if filepath.Base(filepath.Dir(f.FilePath)) != "wrapper" {
			continue
		}
		mods := docAsMap(f.Document["module"])
		require.Contains(t, mods, "remote_svc",
			"called child module must not be evaluated standalone with default enabled=false and have its live remote call deleted")
	}
}

func TestResolveModuleDocuments_PreinjectSkipsModuleDependentZeroCount(t *testing.T) {
	root := t.TempDir()
	seedDir := filepath.Join(root, "seed")
	leafDir := filepath.Join(root, "leaf")
	require.NoError(t, os.MkdirAll(seedDir, 0o755))
	require.NoError(t, os.MkdirAll(leafDir, 0o755))

	seedFile := writeFile(t, seedDir, "main.tf", `
output "n" {
  value = 1
}
`)
	leafFile := writeFile(t, leafDir, "main.tf", `
variable "enabled" {
  default = false
}
resource "aws_s3_bucket" "conditional" {
  count  = var.enabled ? 1 : 0
  bucket = "should-not-be-invented"
}
`)
	rootFile := writeFile(t, root, "main.tf", `
module "seed" {
  source = "./seed"
}
resource "terraform_data" "gate" {
  count = try(module.seed.n, 0)
  input = true
}
module "leaf" {
  source  = "./leaf"
  enabled = try(length(terraform_data.gate) == 0, false)
}
`)

	var files model.FileMetadatas
	for _, p := range []string{rootFile, seedFile, leafFile} {
		files = append(files, parseTerraform(t, p)...)
	}
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_s3_bucket[_]
}`,
	}})

	hook := NewOrchestrator()
	docs, _, _, _ := hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	require.Empty(t, docs, "provisional prepass count=0 depending on module.seed.n must not publish EmptyTupleVal and invent leaf bucket")
}

func TestResolveModuleDocuments_NoTargetFastPathProjectsProvidersAndOverrides(t *testing.T) {
	root := t.TempDir()
	mainFile := writeFile(t, root, "main.tf", `
variable "insecure" {
  default = true
}
variable "enabled" {
  default = true
}
provider "kubernetes" {
  insecure = var.insecure
}
module "remote_svc" {
  count  = var.enabled ? 1 : 0
  source = "terraform-aws-modules/s3-bucket/aws"
  acl    = "public-read"
}
`)
	overrideFile := writeFile(t, root, "override.tf", `
variable "enabled" {
  default = false
}
`)

	files := append(parseTerraform(t, mainFile), parseTerraform(t, overrideFile)...)
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_kms_key[_]
}`,
	}})

	hook := NewOrchestrator()
	_, _, _, _ = hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	for _, f := range files {
		if filepath.Base(f.FilePath) != "main.tf" {
			continue
		}
		prov := docAsMap(f.Document["provider"])
		k8s := docAsMap(prov["kubernetes"])
		require.Equal(t, true, k8s["insecure"], "provider-only root must resolve var.insecure even when targets match no resources")
		mods := docAsMap(f.Document["module"])
		require.NotContains(t, mods, "remote_svc", "override.tf disabling var.enabled must disable remote_svc on no-target fast path")
	}
}

func TestResolveModuleDocuments_DisabledLocalModuleConsistentAcrossCreateAndCountZero(t *testing.T) {
	cases := []struct {
		name    string
		rootHCL string
	}{
		{
			name:    "disabled via create=false",
			rootHCL: "module \"m\" {\n  source = \"./mod\"\n  create = false\n}\n",
		},
		{
			name:    "disabled via count=0",
			rootHCL: "module \"m\" {\n  source = \"./mod\"\n  count  = 0\n}\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			modDir := filepath.Join(root, "mod")
			require.NoError(t, os.MkdirAll(modDir, 0o755))

			rootFile := writeFile(t, root, "main.tf", tc.rootHCL)
			modFile := writeFile(t, modDir, "main.tf", `
variable "create" {
  default = true
}
resource "aws_s3_bucket" "b" {
  count = var.create ? 1 : 0
  acl   = "public-read"
}
`)
			files := append(parseTerraform(t, rootFile), parseTerraform(t, modFile)...)
			targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
				Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_s3_bucket[_]
}`,
			}})

			hook := NewOrchestrator()
			docs, _, _, _ := hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

			require.Empty(t, docs, "disabled local module must instantiate zero documents")
			for _, f := range files {
				if filepath.Base(filepath.Dir(f.FilePath)) != "mod" {
					continue
				}
				resMap := docAsMap(f.Document["resource"])
				require.NotEmpty(t, docAsMap(resMap["aws_s3_bucket"]),
					"disabled local repo module must remain scanned consistently for both create=false and count=0")
			}
		})
	}
}

func TestResolveModuleDocuments_NoTargetFastPathResolvesDataInRemoteModuleCall(t *testing.T) {
	root := t.TempDir()
	mainFile := writeFile(t, root, "main.tf", `
data "aws_iam_policy_document" "p" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:GetObject"]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*", "*"]
    }
  }
}
module "pol" {
  source = "git::https://example.invalid/policy.git"
  policy = data.aws_iam_policy_document.p.json
}
`)
	files := parseTerraform(t, mainFile)
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{
		Content: `package datadog
DatadogPolicy contains r if {
	some doc in input.document
	r := doc.resource.aws_kms_key[_]
}`,
	}})

	hook := NewOrchestrator()
	_, _, _, _ = hook.instantiateLocalModules(t.Context(), files, root, vfs.DiskFS{}, nil, targets, nil)

	mods := docAsMap(files[0].Document["module"])
	pol := docAsMap(mods["pol"])
	policyStr, _ := pol["policy"].(string)
	require.Contains(t, policyStr, `"Action":"s3:GetObject"`, "duplicate actions must collapse to scalar string")
	require.Contains(t, policyStr, `"Principal":"*"`, "duplicate wildcard principal identifiers must collapse to scalar wildcard")
}

// An override file replaces the source of a call its folder declares.
func TestCalledModuleDirsFromDocuments_OverrideFile(t *testing.T) {
	root := t.TempDir()
	stack := filepath.Join(root, "stack")
	call := func(source string) model.Document {
		return model.Document{"module": map[string]interface{}{"m": map[string]interface{}{"source": source}}}
	}
	dirs, ok := calledModuleDirsFromDocuments(t.Context(), nil, model.FileMetadatas{
		{FilePath: filepath.Join(stack, "main.tf"), Document: call("../modules/a")},
		{FilePath: filepath.Join(stack, "override.tf"), Document: call("../modules/b")},
		{FilePath: filepath.Join(stack, "extra_override.tf"), Document: model.Document{"locals": map[string]interface{}{"x": 1}}},
	}, root, nil)
	require.True(t, ok)
	require.Equal(t, []string{filepath.Join(root, "modules", "b")}, dirs)
}

// A call only an override file declares is kept, as the evaluator does.
func TestCalledModuleDirsFromDocuments_OverrideOnlyCall(t *testing.T) {
	root := t.TempDir()
	stack := filepath.Join(root, "infra")
	dirs, ok := calledModuleDirsFromDocuments(t.Context(), nil, model.FileMetadatas{
		{FilePath: filepath.Join(stack, "main.tf"), Document: model.Document{"resource": map[string]interface{}{}}},
		{FilePath: filepath.Join(stack, "override.tf"), Document: model.Document{
			"module": map[string]interface{}{"m": map[string]interface{}{"source": "../modules/a"}},
		}},
	}, root, nil)
	require.True(t, ok)
	require.Equal(t, []string{filepath.Join(root, "modules", "a")}, dirs)
}

// A file with no document adds no call when its source parses without a module block.
func TestCalledModuleDirsFromDocuments_EmptyDocument(t *testing.T) {
	root := t.TempDir()
	stack := filepath.Join(root, "stack")
	main := &model.FileMetadata{FilePath: filepath.Join(stack, "main.tf"), Document: model.Document{
		"module": map[string]interface{}{"m": map[string]interface{}{"source": "../modules/a"}},
	}}
	for name, tc := range map[string]struct {
		file *model.FileMetadata
		ok   bool
	}{
		"comment only":   {file: &model.FileMetadata{FilePath: filepath.Join(stack, "providers.tf"), OriginalData: "# set by the caller\n"}, ok: true},
		"empty JSON":     {file: &model.FileMetadata{FilePath: filepath.Join(stack, "x.tf.json"), OriginalData: "{}"}, ok: true},
		"unparsable":     {file: &model.FileMetadata{FilePath: filepath.Join(stack, "bad.tf"), OriginalData: "module \"x\" {"}},
		"module, no doc": {file: &model.FileMetadata{FilePath: filepath.Join(stack, "m.tf"), OriginalData: "module \"x\" {\n  source = \"../b\"\n}\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			dirs, ok := calledModuleDirsFromDocuments(t.Context(), nil, model.FileMetadatas{main, tc.file}, root, nil)
			require.Equal(t, tc.ok, ok)
			if ok {
				require.Equal(t, []string{filepath.Join(root, "modules", "a")}, dirs)
			}
		})
	}
}
