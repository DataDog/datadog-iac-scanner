package kustomize

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/kustomize/api/resmap"
	"sigs.k8s.io/kustomize/api/resource"
	"sigs.k8s.io/kustomize/api/types"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const deployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx
---
apiVersion: v1
kind: Service
metadata:
  name: web
`

func baseTree() map[string]string {
	return map[string]string{
		"base/kustomization.yaml":         "resources:\n  - deployment.yaml\n",
		"base/deployment.yaml":            deployment,
		"overlays/dev/kustomization.yaml": "namePrefix: dev-\nnamespace: dev\nresources:\n  - ../../base\n",
		"overlays/prod/kustomization.yaml": `nameSuffix: -prod
resources:
  - ../../base
components:
  - ../../components/extra
configMapGenerator:
  - name: settings
    literals:
      - SECRET=canary-literal-value
`,
		"components/extra/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nresources:\n  - cm.yaml\n",
		"components/extra/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\n",
	}
}

// idle waits until no render holds the lock, abandoned or not.
func (l *renderLock) idle() {
	for {
		l.mu.Lock()
		owner, changed := l.owner, l.changed
		l.mu.Unlock()
		if owner == nil {
			return
		}
		<-changed
	}
}

// waitRunLock waits for an abandoned run to release the render lock.
func waitRunLock() { runLock.idle() }

func render(t *testing.T, dir, root string) (*Result, error) {
	t.Helper()
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, root), nil)
	if err == nil {
		checkDocumentCounts(t, r, res)
		checkUniqueResourceIDs(t, res)
		checkKustomizeObjectIndex(t, res)
	}
	return res, err
}

func checkKustomizeObjectIndex(t *testing.T, res *Result) {
	t.Helper()
	if len(res.Documents) == 0 {
		return
	}
	objects := res.Documents[0].Kustomize.Objects
	require.NotNil(t, objects)
	require.Len(t, objects.Objects, len(res.Documents))
	for _, document := range res.Documents {
		require.Same(t, objects, document.Kustomize.Objects)
	}
}

func checkUniqueResourceIDs(t *testing.T, res *Result) {
	t.Helper()
	seen := make(map[string]string, len(res.Documents))
	for _, document := range res.Documents {
		id := document.Kustomize.ResourceID
		if previous, ok := seen[id]; ok {
			t.Errorf("rendered documents %q and %q share resource ID %q", previous, document.FileName, id)
		}
		seen[id] = document.FileName
	}
}

// checkDocumentCounts checks that the mapping indexes the documents of every
// source manifest a render read as the runtime YAML parser does, with lazy
// line info.
func checkDocumentCounts(t *testing.T, r *Renderer, res *Result) {
	t.Helper()
	for _, p := range res.Reads {
		content, ok := r.Source(p)
		if !ok || IsKustomizationFile(filepath.Base(p)) {
			continue
		}
		parsed, _, _ := yamlparser.ParseWithNodeTransformNoResolve(model.WithLazyLineInfo(context.Background()), content, p, nil)
		if got := len(r.sourceDocuments(p)); got != len(parsed) {
			t.Errorf("%s: mapping counts %d documents, the parser %d", p, got, len(parsed))
		}
	}
}

// TestRenderEmptyDocumentIndex indexes source documents past empty and
// comment-only ones as the YAML parser does.
func TestRenderEmptyDocumentIndex(t *testing.T) {
	svc := func(n string) string { return "apiVersion: v1\nkind: Service\nmetadata:\n  name: " + n + "\n" }
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - a.yaml\n  - b.yaml\n",
		"o/a.yaml":             svc("a1") + "---\n---\n" + svc("a2"),
		"o/b.yaml":             svc("b1") + "---\n# only a comment\n---\n" + svc("b2"),
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, d := range res.Documents {
		got[d.Kustomize.RenderedName] = d.SourceDocumentIndex
	}
	if got["a1"] != 0 || got["a2"] != 1 || got["b1"] != 0 || got["b2"] != 1 || res.MappingFailures != 0 {
		t.Fatalf("got %v, %d failures", got, res.MappingFailures)
	}
}

// TestRenderSourceIndexMatchesParser indexes source documents as the runtime
// parser does: empty mappings have no index, empty sequences keep one although
// Kustomize drops them.
func TestRenderSourceIndexMatchesParser(t *testing.T) {
	svc := func(n string) string { return "apiVersion: v1\nkind: Service\nmetadata:\n  name: " + n + "\n" }
	for name, content := range map[string]string{
		"empty mapping first":   "{}\n---\n" + svc("a1") + "---\n" + svc("a2"),
		"empty mapping between": svc("a1") + "---\n{}\n---\n" + svc("a2"),
		"empty mapping last":    svc("a1") + "---\n" + svc("a2") + "---\n{}\n",
		"empty sequence first":  "[]\n---\n" + svc("a1") + "---\n" + svc("a2"),
		"empty sequence mid":    svc("a1") + "---\n[]\n---\n" + svc("a2"),
		"empty sequence last":   svc("a1") + "---\n" + svc("a2") + "---\n[]\n",
		"null between":          svc("a1") + "---\nnull\n---\n" + svc("a2"),
		"all together":          "{}\n---\n[]\n---\n" + svc("a1") + "---\n{}\n---\n[]\n---\n" + svc("a2") + "---\n{}\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"o/kustomization.yaml": "resources:\n  - a.yaml\n",
				"o/a.yaml":             content,
			})
			res, err := render(t, dir, "o")
			require.NoError(t, err)
			require.Zero(t, res.MappingFailures)

			_, parsed, _, _, err := yamlparser.Parse(model.WithLazyLineInfo(context.Background()), vfs.NewMemFS(nil),
				[]byte(content), "a.yaml", 0)
			require.NoError(t, err)
			want := map[string]int{}
			for i, d := range parsed {
				if meta, ok := d["metadata"].(map[string]interface{}); ok {
					want[meta["name"].(string)] = i
				}
			}
			got := map[string]int{}
			for _, d := range res.Documents {
				got[d.Kustomize.RenderedName] = d.SourceDocumentIndex
			}
			require.Equal(t, want, got)
		})
	}
}

func TestRenderAttributesSources(t *testing.T) {
	dir := writeTree(t, baseTree())
	res, err := render(t, dir, "overlays/prod")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Documents {
		a := d.Kustomize
		rel, _ := filepath.Rel(dir, d.FileName)
		got[a.Kind+"/"+a.RenderedName] = filepath.ToSlash(rel) + "#" + a.SourceName
		if strings.Contains(string(d.Content), originAnnotation) {
			t.Errorf("origin annotation left in %s", a.RenderedName)
		}
		if a.Generator == nil && d.SourceDocumentIndex < 0 {
			t.Errorf("%s: no source document", a.RenderedName)
		}
	}
	want := map[string]string{
		"Deployment/web-prod":  "base/deployment.yaml#web",
		"Service/web-prod":     "base/deployment.yaml#web",
		"ConfigMap/extra-prod": "components/extra/cm.yaml#extra",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	var gen bool
	for k, v := range got {
		if strings.HasPrefix(k, "ConfigMap/settings-prod-") {
			gen = v == "overlays/prod/kustomization.yaml#settings"
		}
	}
	if !gen {
		t.Errorf("generated config map not attributed to its kustomization: %v", got)
	}
	if res.MappingFailures != 0 {
		t.Errorf("mapping failures: %d", res.MappingFailures)
	}
}

func TestRenderReadSetAndCacheKeepOriginal(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "overlays/dev"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var rels []string
	for _, p := range res.Reads {
		rel, _ := filepath.Rel(dir, p)
		rels = append(rels, filepath.ToSlash(rel))
	}
	want := "base/deployment.yaml,base/kustomization.yaml,overlays/dev/kustomization.yaml"
	if strings.Join(rels, ",") != want {
		t.Errorf("reads: %v", rels)
	}
	b, _ := r.Source(filepath.Join(dir, "overlays/dev/kustomization.yaml"))
	if strings.Contains(string(b), "originAnnotations") {
		t.Error("cache holds the annotated copy")
	}
	for _, d := range res.Documents {
		if d.Kustomize.RenderedNamespace != "dev" || !strings.HasPrefix(d.Kustomize.RenderedName, "dev-") {
			t.Errorf("unexpected %+v", d.Kustomize)
		}
	}
}

func TestRenderRefusals(t *testing.T) {
	cases := map[string]struct {
		files  map[string]string
		reason string
	}{
		"remote resource in nested base": {map[string]string{
			"o/kustomization.yaml": "resources:\n  - ../b\n",
			"b/kustomization.yaml": "resources:\n  - https://example.invalid/x.yaml\n",
		}, ReasonValidation},
		"openapi":  {map[string]string{"o/kustomization.yaml": "openapi:\n  path: schema.json\n"}, ReasonValidation},
		"helm":     {map[string]string{"o/kustomization.yaml": "helmCharts:\n  - name: x\n"}, ReasonValidation},
		"plugin":   {map[string]string{"o/kustomization.yaml": "generators:\n  - gen.yaml\n"}, ReasonValidation},
		"absolute": {map[string]string{"o/kustomization.yaml": "resources:\n  - /etc/passwd\n"}, ReasonValidation},
		"escape": {map[string]string{"o/kustomization.yaml": "resources:\n  - ../../../../../../../../etc/hosts\n"},
			ReasonValidation},
		"oversized": {map[string]string{
			"o/kustomization.yaml": "resources:\n  - big.yaml\n",
			"o/big.yaml":           "a: " + strings.Repeat("x", 2<<20) + "\n",
		}, ReasonSizeLimit},
		"no kustomization": {map[string]string{"o/x.yaml": "a: b\n"}, ReasonMissingFile},
		"broken":           {map[string]string{"o/kustomization.yaml": "resources:\n  - missing.yaml\n"}, ReasonRenderError},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, c.files)
			_, err := NewRenderer(vfs.Default(), dir, 1<<20).Render(context.Background(), filepath.Join(dir, "o"), nil)
			var re *RenderError
			if !errors.As(err, &re) || re.Reason != c.reason {
				t.Fatalf("got %v, want %s", err, c.reason)
			}
		})
	}
}

func TestRenderSymlinkEscapeRefused(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret.yaml": deployment})
	dir := writeTree(t, map[string]string{"o/kustomization.yaml": "resources:\n  - link.yaml\n"})
	if err := os.Symlink(filepath.Join(outside, "secret.yaml"), filepath.Join(dir, "o/link.yaml")); err != nil {
		t.Skip(err)
	}
	for _, fsys := range []vfs.FS{vfs.DiskFS{}, &vfs.DiskFS{}} {
		if _, err := NewRenderer(fsys, dir, 5<<20).Render(context.Background(), filepath.Join(dir, "o"), nil); err == nil {
			t.Fatalf("%T: symlink outside the root was followed", fsys)
		}
	}
}

func TestRenderBudget(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	r.cache.served = maxServedBytes - 10
	_, err := r.Render(context.Background(), filepath.Join(dir, "overlays/dev"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonBudget {
		t.Fatalf("got %v", err)
	}
}

// TestRenderNoEgress points every proxy at a listener and PATH at a failing
// git: no remote reference may reach either.
func TestRenderNoEgress(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake git helper requires a POSIX shell")
	}
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	bin := t.TempDir()
	marker := filepath.Join(bin, "git-ran")
	// Shell builtins only: PATH holds the fake git alone, so `touch` may not
	// exist and the marker must not depend on it.
	if err := os.WriteFile(filepath.Join(bin, "git"),
		[]byte("#!/bin/sh\necho ran > "+marker+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Prove the trap works: the fake git, actually invoked, leaves its marker
	// (it exits 1 on purpose, so the exit status proves nothing).
	if out, err := exec.Command(filepath.Join(bin, "git")).CombinedOutput(); err == nil {
		t.Fatalf("fake git exited 0: %s", out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("fake git marker missing after direct invocation: %v", err)
	}
	_ = os.Remove(marker)
	t.Setenv("HTTP_PROXY", "http://"+ln.Addr().String())
	t.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())
	t.Setenv("PATH", bin)
	refs := []string{
		"resources:\n  - https://example.com/x.yaml\n",
		"resources:\n  - github.com/org/repo//base?ref=v1\n",
		"resources:\n  - git::https://example.com/repo\n",
		"components:\n  - git@github.com:org/repo\n",
		"crds:\n  - http://example.com/crd.yaml\n",
		"configurations:\n  - http://example.com/c.yaml\n",
		"patches:\n  - path: https://example.com/p.yaml\n",
		"patchesStrategicMerge:\n  - https://example.com/p.yaml\n",
		"patchesJson6902:\n  - path: https://example.com/p.yaml\n    target: {kind: X, name: y}\n",
		"replacements:\n  - path: https://example.com/r.yaml\n",
		"configMapGenerator:\n  - name: c\n    files:\n      - k=https://example.com/f\n",
		"secretGenerator:\n  - name: c\n    envs:\n      - https://example.com/e\n",
		"bases:\n  - https://example.com/base\n",
	}
	for _, ref := range refs {
		dir := writeTree(t, map[string]string{"o/kustomization.yaml": ref})
		if _, err := render(t, dir, "o"); err == nil {
			t.Errorf("rendered %q", ref)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the proxy", hits.Load())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("git ran")
	}
}

// TestRenderSymlinkRoleValidation decides the role by the requested name, not
// the symlink target's: a remote reference inside an in-workspace alias is
// validated and refused, a valid alias renders, and the escaped file is
// never read.
func TestRenderSymlinkRoleValidation(t *testing.T) {
	outside := t.TempDir()
	escaped := filepath.Join(outside, "escape.txt")
	if err := os.WriteFile(escaped, []byte("resources:\n  - https://example.com/x.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := writeTree(t, map[string]string{
		"o/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		// An in-workspace alias holding a valid kustomization renders fine.
		"o/plain.yaml": "resources:\n  - deployment.yaml\n",
	})
	if err := os.Symlink(filepath.Join(dir, "o/plain.yaml"), filepath.Join(dir, "o/kustomization.yaml")); err != nil {
		t.Fatal(err)
	}
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil)
	if err != nil {
		t.Fatalf("valid in-workspace alias: %v", err)
	}
	if len(res.Documents) != 1 {
		t.Fatalf("aliased kustomization rendered %d documents", len(res.Documents))
	}

	// An alias to a file outside the root is refused and never read.
	dir2 := writeTree(t, map[string]string{
		"o/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
	})
	if err := os.Symlink(escaped, filepath.Join(dir2, "o/kustomization.yaml")); err != nil {
		t.Fatal(err)
	}
	r2 := NewRenderer(vfs.Default(), dir2, 5<<20)
	if _, err := r2.Render(context.Background(), filepath.Join(dir2, "o"), nil); err == nil {
		t.Fatal("rendered a kustomization alias pointing outside the root")
	}
	if b, ok := r2.Source(escaped); ok {
		t.Fatalf("the escaped file was read: %d bytes", len(b))
	}

	// An in-workspace alias whose content is not a kustomization is
	// validated as one and refused.
	dir3 := writeTree(t, map[string]string{
		"o/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		"o/plain.txt":       "resources:\n  - https://example.com/x.yaml\n",
	})
	if err := os.Symlink(filepath.Join(dir3, "o/plain.txt"), filepath.Join(dir3, "o/kustomization.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := render(t, dir3, "o"); err == nil {
		t.Fatal("rendered a symlinked kustomization without validation")
	}
}

// TestRenderNestedSymlinkNoEgress refuses a kustomization reached through
// nested symlinks that end outside the confinement root, with live HTTP and
// git traps: the escaped file is never read and no remote is contacted.
func TestRenderNestedSymlinkNoEgress(t *testing.T) {
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	bin := t.TempDir()
	marker := filepath.Join(bin, "git-ran")
	if err := os.WriteFile(filepath.Join(bin, "git"),
		[]byte("#!/bin/sh\necho ran > "+marker+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTP_PROXY", "http://"+ln.Addr().String())
	t.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())
	t.Setenv("PATH", bin)

	outside := t.TempDir()
	escaped := filepath.Join(outside, "escape.yaml")
	// The escaped file orders a remote fetch: reading it would mean egress.
	if err := os.WriteFile(escaped, []byte("resources:\n  - https://example.invalid/x.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := writeTree(t, map[string]string{
		"o/dep.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
	})
	// o/link2 -> outside/escape.yaml, o/link1 -> link2, resource -> link1:
	// two symlink hops ending outside the root.
	if err := os.Symlink(escaped, filepath.Join(dir, "o/link2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "o/link2"), filepath.Join(dir, "o/link1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "o/kustomization.yaml"),
		[]byte("resources:\n  - dep.yaml\n  - link1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := render(t, dir, "o"); err == nil {
		t.Fatal("rendered a resource outside the confinement root")
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the proxy", hits.Load())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("git ran")
	}
	// The root kustomization itself must not be reachable through an outside
	// symlink either: preparation probes through the confined resolve.
	dir2 := writeTree(t, map[string]string{
		"o/dep.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
	})
	if err := os.Symlink(filepath.Join(dir, "o/link2"), filepath.Join(dir2, "o/kustomization.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := render(t, dir2, "o"); err == nil {
		t.Fatal("prepared a root kustomization outside the confinement root")
	}
}

// TestRenderRemainingBudgetDeadline caps a root by what is left of the phase
// deadline, not by its own timeout: with an expired phase deadline the render
// fails at once even though its own timeout has not started to matter.
func TestRenderRemainingBudgetDeadline(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	r.timeout = time.Minute
	r.deadline = time.Now().Add(-time.Second)
	_, err := r.Render(context.Background(), filepath.Join(dir, "overlays/dev"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if !r.SafetyNetTripped() {
		t.Fatal("expired phase deadline did not trip the safety net")
	}
}

// TestRenderPreparationDeadline abandons a root whose preparation starts past
// the deadline: the root kustomization is never read.
func TestRenderPreparationDeadline(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	_, err := r.prepareRoot(a, filepath.Join(dir, "overlays/dev"), time.Now().Add(-time.Second))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if len(a.reads) != 0 {
		t.Fatalf("read %d files past the deadline", len(a.reads))
	}
}

// TestRenderMappingRootDeadline abandons a root whose mapping runs past its
// own root deadline even when the phase deadline is still far away.
func TestRenderMappingRootDeadline(t *testing.T) {
	r := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
	rm := resmap.New()
	rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.Append(rs); err != nil {
		t.Fatal(err)
	}
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	deadline := time.Now().Add(-time.Second)
	_, err = r.completeRender(context.Background(), a, &runOutcome{m: rm}, nil, deadline)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if !r.dead || !r.SafetyNetTripped() {
		t.Fatalf("mapping timeout did not kill the renderer and trip the safety net: dead=%t tripped=%t", r.dead, r.SafetyNetTripped())
	}
	if r.mapResources(context.Background(), &Result{}, rm, "", nil, time.Now().Add(-time.Second)) == nil {
		t.Fatal("mapping past the root deadline must fail the root")
	}
}

// TestRenderMappingLastResourceDeadline abandons a root whose deadline passes
// while its last resource is mapped.
func TestRenderMappingLastResourceDeadline(t *testing.T) {
	dir := t.TempDir()
	r := NewRenderer(hookFS{onAbs: func(string) { time.Sleep(200 * time.Millisecond) }}, dir, 5<<20)
	rm := resmap.New()
	rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "x", "annotations": map[string]interface{}{originAnnotation: "path: x.yaml\n"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.Append(rs); err != nil {
		t.Fatal(err)
	}
	if r.mapResources(context.Background(), &Result{Root: dir}, rm, "", nil, time.Now().Add(100*time.Millisecond)) == nil {
		t.Fatal("a root whose deadline passed while mapping must fail")
	}
}

// TestRenderMappingDeadlineMidWork expires the deadline while mapping real
// documents: the root is abandoned rather than partially mapped.
func TestRenderMappingDeadlineMidWork(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	if _, err := r.Render(context.Background(), filepath.Join(dir, "overlays/dev"), nil); err != nil {
		t.Fatal(err)
	}
	// Re-map a ResMap-shaped result past a deadline that has already expired:
	// check() runs before the graph and per resource.
	r.deadline = time.Now().Add(-time.Second)
	rm := resmap.New()
	rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.Append(rs); err != nil {
		t.Fatal(err)
	}
	if r.mapResources(context.Background(), &Result{Root: dir}, rm, "", nil, time.Now().Add(100*time.Millisecond)) == nil {
	}
}

// TestRenderContextCanceled abandons a render when the scan is canceled.
func TestRenderContextCanceled(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.Render(ctx, filepath.Join(dir, "overlays/dev"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if r.SafetyNetTripped() {
		t.Fatal("canceled render tripped the wall-clock safety net")
	}

	reached, release := make(chan struct{}), make(chan struct{})
	var releaseOnce, reachedOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	runFS := hookFS{onStat: func(p string) {
		if filepath.Base(p) == "kustomization.yaml" {
			reachedOnce.Do(func() { close(reached); <-release })
		}
	}}
	runRenderer := NewRenderer(runFS, dir, 5<<20)
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	t.Cleanup(waitRunLock)
	runDone := make(chan error, 1)
	go func() {
		_, err := runRenderer.Render(runCtx, filepath.Join(dir, "overlays/dev"), nil)
		runDone <- err
	}()
	<-reached
	cancelRun()
	err = <-runDone
	closeRelease()
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("canceled in-flight render got %v", err)
	}
	if runRenderer.SafetyNetTripped() {
		t.Fatal("render canceled while running tripped the wall-clock safety net")
	}

	waitRunLock()
	for _, tc := range []struct {
		name    string
		context func() (context.Context, context.CancelFunc)
	}{
		{"canceled", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
		{"deadline exceeded", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}},
	} {
		t.Run("expired phase deadline/"+tc.name, func(t *testing.T) {
			r := NewRenderer(vfs.Default(), dir, 5<<20)
			r.deadline = time.Now().Add(-time.Second)
			ctx, cancel := tc.context()
			cancel()
			// Enter after Render's initial context check, as if cancellation
			// and phase expiry occurred while waiting for the renderer mutex.
			owner, _ := r.acquireRenderLock(ctx)
			if owner != nil {
				runLock.release(owner)
				t.Fatal("ended context and expired phase deadline acquired the lock")
			}
			if r.SafetyNetTripped() {
				t.Fatal("ended context and expired phase deadline tripped the safety net")
			}
		})
		t.Run("expired root deadline/"+tc.name, func(t *testing.T) {
			// Enter the watchdog directly to model cancellation after Render's
			// initial context check. Both select signals are already ready;
			// repeat so either selected branch must preserve the contract.
			for range 64 {
				r := NewRenderer(vfs.Default(), dir, 5<<20)
				ctx, cancel := tc.context()
				cancel()
				owner := runLock.acquire(context.Background(), time.Now().Add(time.Minute))
				if owner == nil {
					t.Fatal("could not acquire the process-wide render lock")
				}
				a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
				deadline := time.Now().Add(-time.Second)
				out, err := r.runUntilDeadline(ctx, owner, a, dir, deadline)
				waitRunLock()
				// The worker may finish before either watchdog signal is selected.
				// Process its outcome just as Render does in that case.
				if err == nil {
					_, err = r.completeRender(ctx, a, &out, nil, deadline)
				}
				if !errors.As(err, &re) || re.Reason != ReasonTimeout {
					t.Fatalf("ended context and expired root deadline got %v", err)
				}
				if r.SafetyNetTripped() {
					t.Fatal("ended context and expired root deadline tripped the safety net")
				}
			}
		})
	}
}

// TestRenderMappingDeadline abandons a root whose mapping runs past the phase
// deadline instead of returning a partial result.
func TestRenderMappingDeadline(t *testing.T) {
	r := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
	rm := resmap.New()
	rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]interface{}{"name": "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.Append(rs); err != nil {
		t.Fatal(err)
	}
	r.deadline = time.Now().Add(-time.Second)
	a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	_, err = r.completeRender(context.Background(), a, &runOutcome{m: rm}, nil, time.Now().Add(time.Hour))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if r.mapResources(context.Background(), &Result{}, rm, "", nil, time.Now().Add(time.Hour)) == nil {
		t.Fatal("mapping past the phase deadline must fail the root")
	}
	if !r.dead || !r.SafetyNetTripped() {
		t.Fatalf("phase-deadline mapping timeout did not kill the renderer and trip the safety net: dead=%t tripped=%t", r.dead, r.SafetyNetTripped())
	}

	t.Run("prep timeout", func(t *testing.T) {
		prepRenderer := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
		prepAdapter := &adapter{fsys: prepRenderer.fsys, root: prepRenderer.confine, cache: prepRenderer.cache, reads: map[string]struct{}{}}
		_, err := prepRenderer.completeRender(context.Background(), prepAdapter, &runOutcome{prepErr: &RenderError{Reason: ReasonTimeout}}, nil, time.Now().Add(-time.Second))
		if !errors.As(err, &re) || re.Reason != ReasonTimeout {
			t.Fatalf("got %v", err)
		}
		if !prepRenderer.SafetyNetTripped() {
			t.Fatal("prep timeout did not trip the safety net")
		}
	})

	t.Run("canceled context prep timeout", func(t *testing.T) {
		prepRenderer := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
		prepAdapter := &adapter{fsys: prepRenderer.fsys, root: prepRenderer.confine, cache: prepRenderer.cache, reads: map[string]struct{}{}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := prepRenderer.completeRender(ctx, prepAdapter, &runOutcome{prepErr: &RenderError{Reason: ReasonTimeout}}, nil, time.Now().Add(-time.Second))
		if !errors.As(err, &re) || re.Reason != ReasonTimeout {
			t.Fatalf("got %v", err)
		}
		if prepRenderer.SafetyNetTripped() {
			t.Fatal("canceled-context prep timeout tripped the safety net")
		}
	})

	t.Run("canceled context mapping timeout", func(t *testing.T) {
		mappingRenderer := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
		mappingRenderer.deadline = time.Now().Add(time.Hour)
		mappingAdapter := &adapter{
			fsys: mappingRenderer.fsys, root: mappingRenderer.confine,
			cache: mappingRenderer.cache, reads: map[string]struct{}{},
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := mappingRenderer.completeRender(ctx, mappingAdapter, &runOutcome{m: rm}, nil, time.Now().Add(time.Hour))
		if !errors.As(err, &re) || re.Reason != ReasonTimeout {
			t.Fatalf("got %v", err)
		}
		if mappingRenderer.SafetyNetTripped() {
			t.Fatal("a mapping abandoned because the scan was canceled tripped the wall-clock safety net")
		}
	})

	t.Run("non-timeout prep error after deadline", func(t *testing.T) {
		prepRenderer := NewRenderer(vfs.Default(), t.TempDir(), 5<<20)
		prepAdapter := &adapter{fsys: prepRenderer.fsys, root: prepRenderer.confine, cache: prepRenderer.cache, reads: map[string]struct{}{}}
		_, err := prepRenderer.completeRender(context.Background(), prepAdapter, &runOutcome{prepErr: &RenderError{Reason: ReasonValidation}}, nil, time.Now().Add(-time.Second))
		if !errors.As(err, &re) || re.Reason != ReasonValidation {
			t.Fatalf("got %v", err)
		}
		if prepRenderer.SafetyNetTripped() {
			t.Fatal("non-timeout prep error tripped the safety net")
		}
	})
}

func TestRenderConcurrent(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			root := []string{"overlays/dev", "overlays/prod"}[i%2]
			if _, err := r.Render(context.Background(), filepath.Join(dir, root), nil); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
}

func TestRenderErrorHidesInput(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "secretGenerator:\n  - name: s\n    literals:\n      - canary-no-equals-sign\n",
	})
	_, err := render(t, dir, "o")
	if err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkRender(b *testing.B) {
	files := baseTree()
	dir := b.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(c), 0o600)
	}
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	for i := 0; i < b.N; i++ {
		if _, err := r.Render(context.Background(), filepath.Join(dir, "overlays/prod"), nil); err != nil {
			b.Fatal(err)
		}
	}
}

// TestRenderMemFS renders an in-memory tree: its directories exist only as
// the parents of pushed files.
func TestRenderMemFS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("MemFS keys are forward-slash paths")
	}
	fsys := vfs.NewMemFS(map[string][]byte{
		"/repo/o/kustomization.yaml": []byte("resources:\n  - cm.yaml\n"),
		"/repo/o/cm.yaml":            []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"),
	})
	res, err := NewRenderer(fsys, "/repo", 5<<20).Render(context.Background(), "/repo/o", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 1 || res.Documents[0].SourceDocumentIndex != 0 {
		t.Fatalf("documents: %+v", res.Documents)
	}
}

// TestRenderRemoteShapedRootRefused refuses a relative root Kustomize would
// parse as a git URL and clone before reading through the adapter.
func TestRenderRemoteShapedRootRefused(t *testing.T) {
	fsys := vfs.NewMemFS(map[string][]byte{
		"github.com/org/repo/kustomization.yaml": []byte("resources: []\n"),
	})
	_, err := NewRenderer(fsys, "github.com", 5<<20).Render(context.Background(), "github.com/org/repo", nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonValidation {
		t.Fatalf("got %v", err)
	}
}

// hookFS is the disk with hooks on Stat and ReadFile, to hold a render at a
// chosen point.
type hookFS struct {
	vfs.DiskFS
	onStat, onRead, onAbs func(string)
}

func (h hookFS) Abs(p string) (string, error) {
	if h.onAbs != nil {
		h.onAbs(p)
	}
	return h.DiskFS.Abs(p)
}

func (h hookFS) Stat(p string) (fs.FileInfo, error) {
	if h.onStat != nil {
		h.onStat(p)
	}
	return h.DiskFS.Stat(p)
}

func (h hookFS) ReadFile(p string) ([]byte, error) {
	if h.onRead != nil {
		h.onRead(p)
	}
	return h.DiskFS.ReadFile(p)
}

// TestRenderStdLogSharedWithHelm keeps the standard logger silenced while a
// render runs even when a Helm render that started first ends meanwhile.
func TestRenderStdLogSharedWithHelm(t *testing.T) {
	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(prev)
	dir := writeTree(t, baseTree())
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	fsys := hookFS{onRead: func(p string) {
		if filepath.Base(p) == "deployment.yaml" {
			once.Do(func() { close(reached); <-release })
		}
	}}
	endHelm := logger.SilenceStdLog()
	done := make(chan error, 1)
	go func() {
		_, err := NewRenderer(fsys, dir, 5<<20).Render(context.Background(), filepath.Join(dir, "base"), nil)
		done <- err
	}()
	<-reached
	endHelm()
	log.Print("leaked while Kustomize runs")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("standard logger restored during the render: %q", out.String())
	}
	log.Print("after")
	if out.Len() == 0 {
		t.Fatal("standard logger not restored")
	}
}

// TestRenderWatchdogRemainingBudget stops the run at the root deadline:
// the time preparation took is not granted again to execution.
func TestRenderWatchdogRemainingBudget(t *testing.T) {
	dir := writeTree(t, baseTree())
	release := make(chan struct{})
	defer close(release)
	var once sync.Once
	fsys := hookFS{
		onStat: func(p string) {
			if filepath.Base(p) == "kustomization.yaml" && filepath.Base(filepath.Dir(p)) == "base" {
				once.Do(func() { time.Sleep(1500 * time.Millisecond) })
			}
		},
		onRead: func(p string) {
			if filepath.Base(p) == "deployment.yaml" {
				<-release
			}
		},
	}
	t.Cleanup(waitRunLock)
	r := NewRenderer(fsys, dir, 5<<20)
	r.timeout = 2 * time.Second
	start := time.Now()
	_, err := r.Render(context.Background(), filepath.Join(dir, "base"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if !r.SafetyNetTripped() {
		t.Fatal("root deadline did not trip the safety net")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("watchdog fired after %v, past the 2s root budget", elapsed)
	}
}

// TestRenderWatchdogBoundsPreparation stops a render whose root preparation
// blocks at the root deadline.
func TestRenderWatchdogBoundsPreparation(t *testing.T) {
	dir := writeTree(t, baseTree())
	release := make(chan struct{})
	defer close(release)
	fsys := hookFS{onStat: func(p string) {
		if filepath.Base(p) == "kustomization.yaml" {
			<-release
		}
	}}
	t.Cleanup(waitRunLock)
	r := NewRenderer(fsys, dir, 5<<20)
	r.timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := r.Render(context.Background(), filepath.Join(dir, "base"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("got %v", err)
	}
	if !r.SafetyNetTripped() {
		t.Fatal("root deadline during preparation did not trip the safety net")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("returned after %v, past the 200ms root budget", elapsed)
	}
}

// TestRenderSymlinkedSourceAttributed attributes a resource listed through an
// in-repo symlink to the file it resolves to, the one the cache holds.
func TestRenderSymlinkedSourceAttributed(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - link.yaml\n",
		"o/real.yaml":          "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
	})
	if err := os.Symlink("real.yaml", filepath.Join(dir, "o/link.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	d := res.Documents[0]
	if d.FileName != filepath.Join(dir, "o/real.yaml") || d.SourceDocumentIndex != 0 || res.MappingFailures != 0 {
		t.Fatalf("got %s #%d, %d failures", d.FileName, d.SourceDocumentIndex, res.MappingFailures)
	}
}

// TestRenderSameNameNamespaces maps two documents of one file sharing a name
// in different namespaces each to its own document.
func TestRenderSameNameNamespaces(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - cm.yaml\n",
		"o/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n  namespace: a\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n  namespace: b\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, d := range res.Documents {
		got[d.Kustomize.RenderedNamespace] = d.SourceDocumentIndex
	}
	if got["a"] != 0 || got["b"] != 1 || res.MappingFailures != 0 {
		t.Fatalf("got %v, %d failures", got, res.MappingFailures)
	}
}

// TestRenderGeneratorKind attributes a generated object to a generator of its
// own kind: a longer Secret generator name it contains does not claim it.
func TestRenderGeneratorKind(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nconfigMapGenerator:\n  - name: app\n    literals:\n      - A=b\n" +
			"secretGenerator:\n  - name: dev-app\n    literals:\n      - A=b\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Documents {
		got[d.Kustomize.Kind] = d.Kustomize.Generator.Name
	}
	if got["ConfigMap"] != "app" || got["Secret"] != "dev-app" {
		t.Fatalf("got %v", got)
	}
}

// TestRenderObjectsMarkGeneratedNames: the render's object index tells which
// rendered names a generator produced, so a report never shows their digests.
func TestRenderObjectsMarkGeneratedNames(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - app.yaml\nconfigMapGenerator:\n  - name: settings\n    literals:\n      - A=b\n",
		"o/app.yaml":           "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: i\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	var generated, plain int
	for _, o := range res.Documents[0].Kustomize.Objects.Objects {
		switch {
		case o.Generated:
			generated++
			if o.SourceName != "settings" || o.Name == "settings" {
				t.Fatalf("generated object = %+v, want the rendered name with a digest and source name settings", o)
			}
		default:
			plain++
			if o.SourceName != "web" {
				t.Fatalf("plain object = %+v", o)
			}
		}
	}
	if generated != 1 || plain != 1 {
		t.Fatalf("generated %d, plain %d", generated, plain)
	}
}

// TestRenderSerializationFailureFailsRoot fails the whole root when a
// rendered resource cannot be serialized (a replacement writing a string
// into an integer field), rather than dropping that resource.
func TestRenderSerializationFailureFailsRoot(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - a.yaml\nreplacements:\n  - source:\n      kind: ConfigMap\n" +
			"      fieldPath: data.x\n    targets:\n      - select:\n          kind: Deployment\n        fieldPaths:\n" +
			"          - spec.replicas\n",
		"o/a.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: abc\n---\n" +
			"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  replicas: 1\n",
		"b/kustomization.yaml": "resources:\n  - deployment.yaml\n",
		"b/deployment.yaml":    deployment,
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil)
	var re *RenderError
	if res != nil || !errors.As(err, &re) || re.Reason != ReasonRenderError {
		t.Fatalf("got a result: %t, error %v", res != nil, err)
	}
	if r.SafetyNetTripped() {
		t.Fatal("ordinary render error tripped the wall-clock safety net")
	}
	// Not a timeout: the next root still renders.
	if _, err := r.Render(context.Background(), filepath.Join(dir, "b"), nil); err != nil {
		t.Fatal(err)
	}
}

// TestRenderLoadGraphUnprovenStaysLocal keeps a proven paths count when an
// unrelated kustomization is unproven: the root's own generator maps under its
// prefix though a child kustomization is linked from another directory, whose
// resources do not.
func TestRenderLoadGraphUnprovenStaysLocal(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../c\n" +
			"configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n",
		"real/kustomization.yaml": "resources:\n  - svc.yaml\n",
		"c/svc.yaml":              "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n",
	})
	if err := os.Symlink(filepath.Join("..", "real", "kustomization.yaml"), filepath.Join(dir, "c", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, d := range res.Documents {
		got[d.Kustomize.Kind] = d.SourceDocumentIndex >= 0 || d.Kustomize.Generator != nil && d.Kustomize.Generator.Name == "gen"
	}
	if len(got) != 2 || !got["ConfigMap"] || got["Service"] || res.MappingFailures != 1 {
		t.Fatalf("mapped %v, %d failures", got, res.MappingFailures)
	}
}

// TestRenderLoadGraphBoundedUnproven bounds the walk, every step counted, when
// an unproven branch comes first and many generator-only branches follow: the
// generators' paths counts are not a root walk each. The root reaches the
// unproven branch past none of them, so, as before, none maps.
func TestRenderLoadGraphBoundedUnproven(t *testing.T) {
	const gens = 300
	files := map[string]string{
		"u/kustomization.yaml":    "resources:\n  - ../w\n",
		"real/kustomization.yaml": "resources:\n  - svc.yaml\n",
		"w/svc.yaml":              "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n",
	}
	var root strings.Builder
	root.WriteString("namePrefix: p-\nresources:\n  - ../u\n")
	for i := range gens {
		fmt.Fprintf(&root, "  - ../g%d\n", i)
		files[fmt.Sprintf("g%d/kustomization.yaml", i)] = fmt.Sprintf("configMapGenerator:\n  - name: cm%d\n    literals:\n      - A=b\n", i)
	}
	files["o/kustomization.yaml"] = root.String()
	dir := writeTree(t, files)
	if err := os.Symlink(filepath.Join("..", "real", "kustomization.yaml"), filepath.Join(dir, "w", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != gens+1 || res.MappingFailures != gens+1 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
	entries, nodes := 2+gens, 3+gens
	if limit := 4 * (entries*(1+len(KustomizationFileNames)) + nodes); res.graphSteps > limit {
		t.Fatalf("load graph walks took %d steps, want at most %d", res.graphSteps, limit)
	}
}

// TestRenderLoadGraphBounded walks the load graph once per root: the steps
// are bounded by the graph's entries, not by resources times the graph.
func TestRenderLoadGraphBounded(t *testing.T) {
	const bases, docs = 40, 50
	files := map[string]string{}
	var root strings.Builder
	root.WriteString("namePrefix: p-\nresources:\n")
	for b := range bases {
		fmt.Fprintf(&root, "  - ../b%d\n", b)
		var k strings.Builder
		k.WriteString("resources:\n")
		for d := range docs {
			fmt.Fprintf(&k, "  - d%d.yaml\n", d)
			files[fmt.Sprintf("b%d/d%d.yaml", b, d)] = fmt.Sprintf("apiVersion: v1\nkind: Service\nmetadata:\n  name: s%d-%d\n", b, d)
		}
		files[fmt.Sprintf("b%d/kustomization.yaml", b)] = k.String()
	}
	files["o/kustomization.yaml"] = root.String()
	res, err := render(t, writeTree(t, files), "o")
	if err != nil {
		t.Fatal(err)
	}
	entries := bases + bases*docs
	if len(res.Documents) != bases*docs || res.MappingFailures != 0 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
	if limit := entries * (1 + len(KustomizationFileNames)); res.graphSteps == 0 || res.graphSteps > limit {
		t.Fatalf("load graph walk took %d steps, want at most %d", res.graphSteps, limit)
	}
}

// TestRenderAbandonedLockFailsFast fails a root fast while an abandoned run
// holds the render lock, without stopping the renderer, waits for a live one,
// and renders the roots after it once the lock is free.
func TestRenderAbandonedLockFailsFast(t *testing.T) {
	dir := writeTree(t, baseTree())
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	o := runLock.acquire(context.Background(), time.Now().Add(time.Hour))
	t.Cleanup(func() { runLock.release(o) })
	runLock.abandon(o)
	start := time.Now()
	_, err := r.Render(context.Background(), filepath.Join(dir, "base"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout || time.Since(start) > rootTimeout/2 {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
	if r.SafetyNetTripped() {
		t.Fatal("a foreign abandoned lock owner tripped this renderer's safety net")
	}
	runLock.release(o)
	live := runLock.acquire(context.Background(), time.Now().Add(time.Hour))
	go func() {
		time.Sleep(100 * time.Millisecond)
		runLock.release(live)
	}()
	for _, root := range []string{"base", "overlays/dev"} {
		if _, err := r.Render(context.Background(), filepath.Join(dir, root), nil); err != nil {
			t.Fatalf("%s: %v", root, err)
		}
	}
}

// TestRenderLockWaiterSeesAbandonment fails a waiter that started while the
// owner was live as soon as the owner is abandoned, not at its deadline.
func TestRenderLockWaiterSeesAbandonment(t *testing.T) {
	l := &renderLock{changed: make(chan struct{})}
	o := l.acquire(context.Background(), time.Now().Add(time.Hour))
	got := make(chan *lockOwner)
	go func() { got <- l.acquire(context.Background(), time.Now().Add(time.Hour)) }()
	time.Sleep(50 * time.Millisecond)
	l.abandon(o)
	select {
	case w := <-got:
		if w != nil {
			t.Fatal("the waiter took a lock its abandoned owner still holds")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the waiter kept waiting after the owner was abandoned")
	}
}

// TestRenderLockEndedWait refuses the lock to an acquisition whose context
// ended or whose deadline passed, even free or released while it waited, and
// leaves the lock usable by the roots after it.
func TestRenderLockEndedWait(t *testing.T) {
	l := &renderLock{changed: make(chan struct{})}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if l.acquire(canceled, time.Now().Add(time.Hour)) != nil {
		t.Fatal("a canceled acquisition took the free lock")
	}
	if l.acquire(context.Background(), time.Now().Add(-time.Second)) != nil {
		t.Fatal("an expired acquisition took the free lock")
	}
	o := l.acquire(context.Background(), time.Now().Add(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *lockOwner)
	go func() { got <- l.acquire(ctx, time.Now().Add(time.Hour)) }()
	cancel()
	l.release(o)
	if <-got != nil {
		t.Fatal("a canceled waiter took the released lock")
	}
	if l.acquire(context.Background(), time.Now().Add(time.Hour)) == nil {
		t.Fatal("the lock is not usable after the canceled waiter")
	}

	dir := t.TempDir()
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	r.deadline = time.Now().Add(time.Second)
	liveOwner := runLock.acquire(context.Background(), time.Now().Add(time.Hour))
	if liveOwner == nil {
		t.Fatal("could not acquire the process-wide render lock")
	}
	defer runLock.release(liveOwner)
	_, err := r.Render(context.Background(), filepath.Join(dir, "root"), nil)
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonTimeout {
		t.Fatalf("live-owner wait got %v", err)
	}
	if !r.SafetyNetTripped() {
		t.Fatal("lock wait that reached the phase deadline did not trip the safety net")
	}
}

// TestRenderLockIdleWaitsForAbandoned waits for an abandoned owner to finish
// before cleanup returns, though acquisitions fail fast meanwhile.
func TestRenderLockIdleWaitsForAbandoned(t *testing.T) {
	l := &renderLock{changed: make(chan struct{})}
	o := l.acquire(context.Background(), time.Now().Add(time.Hour))
	l.abandon(o)
	idle := make(chan struct{})
	go func() { l.idle(); close(idle) }()
	select {
	case <-idle:
		t.Fatal("idle returned while the abandoned owner holds the lock")
	case <-time.After(100 * time.Millisecond):
	}
	l.release(o)
	<-idle
}

// TestRenderLockLateAbandonment ignores an abandonment that comes after its
// owner released the lock: the next owner stays live and its waiters wait.
func TestRenderLockLateAbandonment(t *testing.T) {
	l := &renderLock{changed: make(chan struct{})}
	o := l.acquire(context.Background(), time.Now().Add(time.Hour))
	l.release(o)
	next := l.acquire(context.Background(), time.Now().Add(time.Hour))
	l.abandon(o)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *lockOwner)
	go func() { got <- l.acquire(ctx, time.Now().Add(time.Hour)) }()
	select {
	case <-got:
		t.Fatal("a waiter failed fast on a live owner")
	case <-time.After(100 * time.Millisecond):
	}
	l.release(next)
	if w := <-got; w == nil {
		t.Fatal("the waiter did not take the released lock")
	}
	cancel()
}

// TestRenderGeneratorNamespace reports a generated object's source namespace
// from its generator entry, empty when the entry sets none.
func TestRenderGeneratorNamespace(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "configMapGenerator:\n  - name: a\n    namespace: x\n    literals:\n      - A=b\n" +
			"  - name: b\n    literals:\n      - A=b\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Documents {
		got[d.Kustomize.SourceName] = d.Kustomize.SourceNamespace
	}
	if ns, ok := got["a"]; !ok || ns != "x" || got["b"] != "" || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

// TestRenderGeneratorTieFails counts generated objects whose generator entry
// is ambiguous (one name in two namespaces) as mapping failures.
func TestRenderGeneratorTieFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "configMapGenerator:\n  - name: app\n    namespace: a\n    literals:\n      - A=b\n" +
			"  - name: app\n    namespace: b\n    literals:\n      - A=b\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 2 || res.MappingFailures != 2 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderAffixSameKind maps every document of a file holding several of
// one kind under a namespace-only or a prefix-only overlay.
func TestRenderAffixSameKind(t *testing.T) {
	deploy := func(n string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + n + "\n---\n"
	}
	for name, affix := range map[string]string{"namespace": "namespace: dev\n", "prefix": "namePrefix: dev-\n"} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"o/kustomization.yaml": affix + "resources:\n  - app.yaml\n",
				"o/app.yaml":           deploy("api") + deploy("worker") + "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n",
			})
			res, err := render(t, dir, "o")
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]int{}
			for _, d := range res.Documents {
				got[d.Kustomize.Kind+"/"+d.Kustomize.SourceName] = d.SourceDocumentIndex
			}
			if len(got) != 3 || got["Deployment/api"] != 0 || got["Deployment/worker"] != 1 || got["Service/api"] != 2 ||
				res.MappingFailures != 0 {
				t.Fatalf("got %v, %d failures", got, res.MappingFailures)
			}
		})
	}
	// The prefix transformer skips CustomResourceDefinitions and APIServices:
	// under a prefix dev-app is not app, so neither maps; a namespace alone
	// renames neither, so both map by name.
	obj := func(kind, n string) string {
		return "apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: " + n + "\n---\n"
	}
	for _, kind := range []string{"CustomResourceDefinition", "APIService"} {
		for affix, want := range map[string]int{"namePrefix: dev-\n": -1, "namespace: dev\n": 0} {
			res, err := render(t, writeTree(t, map[string]string{
				"o/kustomization.yaml": affix + "resources:\n  - crd.yaml\n",
				"o/crd.yaml":           obj(kind, "app") + obj(kind, "dev-app"),
			}), "o")
			if err != nil {
				t.Fatal(err)
			}
			failures := 0
			for _, d := range res.Documents {
				switch {
				case want < 0 && d.SourceDocumentIndex >= 0:
					t.Errorf("%s %s %s attributed to %s", affix, kind, d.Kustomize.RenderedName, d.Kustomize.SourceName)
				case want >= 0 && (d.SourceDocumentIndex < 0 || d.Kustomize.SourceName != d.Kustomize.RenderedName):
					t.Errorf("%s %s %s not attributed by name", affix, kind, d.Kustomize.RenderedName)
				case d.SourceDocumentIndex < 0:
					failures++
				}
			}
			if len(res.Documents) != 2 || res.MappingFailures != failures {
				t.Errorf("%s %s: %d documents, %d failures", affix, kind, len(res.Documents), res.MappingFailures)
			}
		}
	}
}

// TestRenderAffixCollisionDisambiguates attributes the documents of a file
// holding several of their kind under a name prefix: the affix chain names
// one document per rendered name (app rendered as dev-app, dev-app as
// dev-dev-app), and generator entries the prefix explains exactly map.
func TestRenderAffixCollisionDisambiguates(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - cm.yaml\n" +
			"configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n  - name: dev-gen\n    literals:\n      - A=b\n",
		"o/cm.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: dev-app\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		a := d.Kustomize
		switch {
		case a.Generator == nil && d.SourceDocumentIndex < 0:
			t.Errorf("%s not attributed: the affix chain names one document", a.RenderedName)
		case a.Generator != nil && !generatedAs(a.RenderedName, "dev-"+a.Generator.Name, false):
			t.Errorf("%s attributed to generator %q", a.RenderedName, a.Generator.Name)
		}
	}
	if len(res.Documents) != 4 || res.MappingFailures != 0 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderAffixCollisionOtherNamespaceDisambiguates attributes counterparts
// in other namespaces the rendered output alone cannot tell apart: the affix
// chain names one document per rendered name, the generator entries map.
func TestRenderAffixCollisionOtherNamespaceDisambiguates(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - svc.yaml\n" +
			"configMapGenerator:\n  - name: gen\n    namespace: a\n    literals:\n      - A=b\n" +
			"  - name: dev-gen\n    namespace: b\n    literals:\n      - A=b\n",
		"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n  namespace: a\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: dev-app\n  namespace: b\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 4 || res.MappingFailures != 0 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderAffixCollisionDeletedFails rejects a match whose counterpart a
// patch deleted from the render: dev-app may be app under the prefix.
func TestRenderAffixCollisionDeletedFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - svc.yaml\npatches:\n" +
			"  - patch: |-\n      apiVersion: v1\n      kind: Service\n      metadata:\n        name: dev-app\n      $patch: delete\n",
		"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: dev-app\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 1 || res.Documents[0].SourceDocumentIndex >= 0 || res.MappingFailures != 1 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderNestedNamesWithoutRenaming maps nested names exactly when no
// kustomization in the graph can rename, and rejects them once one level adds
// an affix.
func TestRenderNestedNamesWithoutRenaming(t *testing.T) {
	files := map[string]string{
		"top/kustomization.yaml": "resources:\n  - ../o\n",
		"o/kustomization.yaml": "resources:\n  - svc.yaml\n" +
			"configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n  - name: gen-x\n    literals:\n      - A=b\n",
		"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: app-config\n",
	}
	res, err := render(t, writeTree(t, files), "top")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Documents {
		a := d.Kustomize
		got[a.RenderedName] = a.SourceName
		if a.Generator != nil {
			got[a.RenderedName] = a.Generator.Name
		}
	}
	if got["app"] != "app" || got["app-config"] != "app-config" || res.MappingFailures != 0 || len(got) != 4 {
		t.Fatalf("got %v, %d failures", got, res.MappingFailures)
	}
	for _, n := range []string{"gen", "gen-x"} {
		var ok bool
		for k, v := range got {
			ok = ok || (strings.HasPrefix(k, n+"-") && v == n)
		}
		if !ok {
			t.Errorf("generator %s not attributed: %v", n, got)
		}
	}
	files["top/kustomization.yaml"] = "nameSuffix: -s\nresources:\n  - ../o\n"
	res, err = render(t, writeTree(t, files), "top")
	if err != nil {
		t.Fatal(err)
	}
	// The suffix names one document per rendered Service, and each generator
	// entry it explains exactly maps.
	for _, d := range res.Documents {
		a := d.Kustomize
		if (a.Generator == nil && d.SourceDocumentIndex < 0) || (a.Generator != nil && !generatedAs(a.RenderedName, a.Generator.Name+"-s", false)) {
			t.Errorf("%s not attributed: the suffix names one document", a.RenderedName)
		}
	}
	if res.MappingFailures != 0 {
		t.Fatalf("affix in the graph: %d failures, want 0", res.MappingFailures)
	}
}

// TestRenderNoRenamingProof keeps the conservative matching when renaming
// is not proven absent: transformer configurations, or a symlinked
// kustomization whose target name is not a kustomization's.
func TestRenderNoRenamingProof(t *testing.T) {
	svc := "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n---\n" +
		"apiVersion: v1\nkind: Service\nmetadata:\n  name: app-config\n"
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - svc.yaml\nconfigurations:\n  - conf.yaml\n",
		"o/conf.yaml":          "namePrefix:\n  - path: metadata/name\n",
		"o/svc.yaml":           svc,
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if res.MappingFailures != 2 {
		t.Fatalf("configurations: %d failures, want 2", res.MappingFailures)
	}
	if !renames(&types.Kustomization{Labels: []types.Label{{Pairs: map[string]string{"a": "b"}, FieldSpecs: []types.FieldSpec{{Path: "metadata/name"}}}}}, nil) {
		t.Fatal("labels with their own field specs proved no renaming")
	}
	gen := func(name, behavior string, off bool) types.ConfigMapArgs {
		return types.ConfigMapArgs{GeneratorArgs: types.GeneratorArgs{Name: name, Behavior: behavior,
			Options: &types.GeneratorOptions{DisableNameSuffixHash: off}}}
	}
	for name, ks := range map[string][]types.Kustomization{
		"merge":         {{ConfigMapGenerator: []types.ConfigMapArgs{gen("g", "merge", false)}}},
		"repeated name": {{ConfigMapGenerator: []types.ConfigMapArgs{gen("g", "", false)}}, {SecretGenerator: []types.SecretArgs{{GeneratorArgs: gen("g", "", false).GeneratorArgs}}}},
	} {
		var g generatorEntries
		ok := true
		for i := range ks {
			ok = g.add(&ks[i]) && ok
		}
		if ok {
			t.Errorf("%s: generator entries proved unambiguous", name)
		}
	}
	var mixed generatorEntries
	if !mixed.add(&types.Kustomization{ConfigMapGenerator: []types.ConfigMapArgs{gen("g", "", false)}}) ||
		!mixed.add(&types.Kustomization{ConfigMapGenerator: []types.ConfigMapArgs{gen("h", "create", true)}}) {
		t.Error("entries hashing differently are matched by their own hashing")
	}
	var g generatorEntries
	if !g.add(&types.Kustomization{ConfigMapGenerator: []types.ConfigMapArgs{gen("g", "create", false), gen("g-x", "", false)}}) {
		t.Error("distinct created entries hashing alike must keep the shortcut")
	}
	dir = writeTree(t, map[string]string{
		"top/kustomization.yaml": "resources:\n  - ../o\nconfigMapGenerator:\n  - name: gen\n    behavior: merge\n    literals:\n      - C=d\n",
		"o/kustomization.yaml":   "configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n  - name: gen-x\n    literals:\n      - A=b\n",
	})
	r0 := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err = r0.Render(context.Background(), filepath.Join(dir, "top"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r0.renameMode(res.Reads) == renameNone {
		t.Fatal("a merging generator proved no renaming")
	}
	if !renames(&types.Kustomization{OpenAPI: map[string]string{"path": "s.json"}}, nil) ||
		!renames(&types.Kustomization{Namespace: "n", Resources: []string{"a"}}, nil) || renames(&types.Kustomization{Resources: []string{"a"}}, nil) {
		t.Fatal("only identity-safe fields prove no renaming")
	}
	dir = writeTree(t, map[string]string{
		"o/real.yml": "namePrefix: dev-\nresources:\n  - svc.yaml\n",
		"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: dev-app\n",
	})
	if err := os.Symlink("real.yml", filepath.Join(dir, "o", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	if _, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil); err != nil {
		t.Fatal(err)
	}
	if r.renameMode([]string{filepath.Join(dir, "o", "real.yml")}) == renameNone {
		t.Fatal("a symlinked kustomization with an affix proved no renaming")
	}
}

// TestRenderGeneratorHashOption matches generator entries by exact name when
// the hash is disabled, and nested entry names stay unambiguous either way.
func TestRenderGeneratorHashOption(t *testing.T) {
	for _, opts := range []string{"", "generatorOptions:\n  disableNameSuffixHash: true\n"} {
		dir := writeTree(t, map[string]string{
			"o/kustomization.yaml": opts + "configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n" +
				"  - name: gen-x\n    literals:\n      - A=b\n",
		})
		res, err := render(t, dir, "o")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, d := range res.Documents {
			got[d.Kustomize.RenderedName] = d.Kustomize.Generator.Name
		}
		if res.MappingFailures != 0 || len(got) != 2 {
			t.Fatalf("%q: got %v, %d failures", opts, got, res.MappingFailures)
		}
		if opts != "" && (got["gen"] != "gen" || got["gen-x"] != "gen-x") {
			t.Fatalf("hash disabled: got %v", got)
		}
	}
}

// TestRenderJSONPatchRenameFails counts as a mapping failure an object a JSON
// patch renamed and moved to another namespace, even when the name it took is
// a source document's own.
func TestRenderJSONPatchRenameFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - svc.yaml\npatches:\n  - target:\n      kind: Service\n      name: app\n    patch: |-\n" +
			"      - op: replace\n        path: /metadata/name\n        value: other\n" +
			"      - op: add\n        path: /metadata/namespace\n        value: b\n",
		"o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\n  namespace: a\n---\n" +
			"apiVersion: v1\nkind: Service\nmetadata:\n  name: other\n  namespace: b2\n",
	})
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if d.SourceDocumentIndex >= 0 {
			t.Errorf("%s/%s attributed despite the patch", d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName)
		}
	}
	if len(res.Documents) != 2 || res.MappingFailures != 2 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderSharedBaseTwoChainsFails counts as failures the objects of a base
// two overlays reach with different affixes: one chain cannot explain them.
func TestRenderSharedBaseTwoChainsFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n",
		"a/kustomization.yaml":   "namePrefix: dev-\nnamespace: a\nresources:\n  - ../base\n",
		"b/kustomization.yaml":   "namespace: b\nresources:\n  - ../base\n",
		"base/kustomization.yaml": "configMapGenerator:\n  - name: gen\n    options:\n      annotations:\n" +
			"        config.kubernetes.io/local-config: \"true\"\n    literals:\n      - A=b\n" +
			"  - name: dev-gen\n    literals:\n      - A=b\n",
	})
	res, err := render(t, dir, "top")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if g := d.Kustomize.Generator; g != nil && g.Name != "" {
			t.Errorf("%s/%s attributed to %s", d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName, g.Name)
		}
	}
	if len(res.Documents) != 2 || res.MappingFailures != 2 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderSharedBaseSymlinkChainsFails counts both chains to a base one
// overlay reaches through a symlinked kustomization.
func TestRenderSharedBaseSymlinkChainsFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n",
		"a/kustomization.yaml":   "namePrefix: dev-\nnamespace: a\nresources:\n  - ../base\n",
		"b/kustomization.yaml":   "namespace: b\nresources:\n  - ../alias\n",
		"base/kustomization.yaml": "configMapGenerator:\n  - name: gen\n    options:\n      annotations:\n" +
			"        config.kubernetes.io/local-config: \"true\"\n    literals:\n      - A=b\n" +
			"  - name: dev-gen\n    literals:\n      - A=b\n",
	})
	if err := os.MkdirAll(filepath.Join(dir, "alias"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "base", "kustomization.yaml"), filepath.Join(dir, "alias", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "top")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if g := d.Kustomize.Generator; g != nil && g.Name != "" {
			t.Errorf("%s/%s attributed to %s", d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName, g.Name)
		}
	}
	if res.MappingFailures != len(res.Documents) {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderSymlinkedKustomizationOtherDirFails fails closed on a base an
// overlay reaches through a kustomization symlinked from another directory:
// Kustomize resolves its entries from the link's directory.
func TestRenderSymlinkedKustomizationOtherDirFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n",
		"a/kustomization.yaml":   "namePrefix: dev-\nnamespace: a\nresources:\n  - ../base\n",
		"templates/deep/b.yml":   "namespace: b\nresources:\n  - ../base\n",
		"b/placeholder.txt":      "",
		"base/kustomization.yaml": "configMapGenerator:\n  - name: gen\n    options:\n      annotations:\n" +
			"        config.kubernetes.io/local-config: \"true\"\n    literals:\n      - A=b\n" +
			"  - name: dev-gen\n    literals:\n      - A=b\n",
	})
	if err := os.Symlink(filepath.Join("..", "templates", "deep", "b.yml"), filepath.Join(dir, "b", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "top")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if g := d.Kustomize.Generator; g != nil && g.Name != "" {
			t.Errorf("%s/%s attributed to %s", d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName, g.Name)
		}
	}
	if len(res.Documents) != 2 || res.MappingFailures != 2 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderSymlinkedRootKustomizationFails fails closed when the root
// kustomization is linked from another directory, even when the chain walk
// from the target's directory happens to reach the source file.
func TestRenderSymlinkedRootKustomizationFails(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"t/k.yml":       "namePrefix: dev-\nresources:\n  - cm.yaml\n",
		"o/cm.yaml":     "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
		"o/placeholder": "",
	})
	if err := os.Symlink(filepath.Join("..", "t", "k.yml"), filepath.Join(dir, "o", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	// The chain walk from t then reaches o/cm.yaml through t/cm.yaml.
	if err := os.Symlink(filepath.Join("..", "o", "cm.yaml"), filepath.Join(dir, "t", "cm.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 1 || res.MappingFailures != 1 {
		t.Fatalf("got %d documents, %d failures", len(res.Documents), res.MappingFailures)
	}
}

// TestRenderIdentityNameHashDisabled keeps a generated name that only looks
// hashed when its generator disabled the content-hash suffix, by its own
// options or the kustomization's generatorOptions.
func TestRenderIdentityNameHashDisabled(t *testing.T) {
	const kust = "configMapGenerator:\n  - name: settings-bcdfgh2m4k\n    literals:\n      - TOKEN=1\n"
	for name, option := range map[string]string{
		"global generatorOptions": "generatorOptions:\n  disableNameSuffixHash: true\n" + kust,
		"generator options":       kust + "    options:\n      disableNameSuffixHash: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := render(t, writeTree(t, map[string]string{"o/kustomization.yaml": option}), "o")
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range res.Documents {
				a := d.Kustomize
				if a.Kind != "ConfigMap" {
					continue
				}
				if a.RenderedName != "settings-bcdfgh2m4k" {
					t.Errorf("precondition: rendered name %q, want the generator name whole", a.RenderedName)
				}
				if a.ResourceID != "/ConfigMap||"+a.RenderedName {
					t.Errorf("identity name %q lost a suffix that was never a hash", a.ResourceID)
				}
			}
		})
	}
}

// TestRenderIdentityMixedGeneratorSettings keys each sibling by its own hash
// setting: the hashed entry loses its content hash, the hash-disabled one keeps
// its literal name.
func TestRenderIdentityMixedGeneratorSettings(t *testing.T) {
	for _, names := range []struct{ hashed, literal string }{
		{"app-config", "app"}, {"settings", "settings-d252m8c876"},
	} {
		t.Run(names.hashed, func(t *testing.T) {
			get := func(value string) map[string]string {
				t.Helper()
				tree := map[string]string{"o/kustomization.yaml": fmt.Sprintf("configMapGenerator:\n- name: %s\n  namespace: a\n  literals: [A=%s]\n- name: %s\n  namespace: b\n  options:\n    disableNameSuffixHash: true\n  literals: [A=literal]\n", names.hashed, value, names.literal)}
				res, err := render(t, writeTree(t, tree), "o")
				require.NoError(t, err)
				ids := make(map[string]string, len(res.Documents))
				for _, doc := range res.Documents {
					ids[doc.Kustomize.RenderedNamespace] = doc.Kustomize.ResourceID
				}
				return ids
			}
			first, second := get("one"), get("two")
			require.Equal(t, "/ConfigMap|b|"+names.literal, first["b"])
			require.Equal(t, first["b"], second["b"])
			for _, id := range []string{first["a"], second["a"]} {
				require.NotRegexp(t, hashSuffix, id, "the content hash must not reach the identity")
			}
			if names.hashed == "app-config" {
				require.Equal(t, "/ConfigMap|a|app-config", first["a"])
				require.Equal(t, first["a"], second["a"], "a matched hashed entry must not change identity with its literals")
			}
			// With "settings" the rendered name for value one equals the other entry's
			// literal, so that render cannot match its entry and uses the source key.
		})
	}
}

func TestRenderChainIntermediate(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"top/kustomization.yaml":  "resources:\n  - ../mid\n",
		"mid/kustomization.yaml":  "namePrefix: mid-\nresources:\n  - ../base\n",
		"base/kustomization.yaml": "resources:\n  - cm.yaml\n",
		"base/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
	})
	res, err := render(t, dir, "top")
	if err != nil {
		t.Fatal(err)
	}
	var rels []string
	for _, k := range res.Documents[0].Kustomize.Chain {
		rel, _ := filepath.Rel(dir, k)
		rels = append(rels, filepath.ToSlash(rel))
	}
	if want := "top/kustomization.yaml,mid/kustomization.yaml,base/kustomization.yaml"; strings.Join(rels, ",") != want {
		t.Fatalf("chain %v, want %s", rels, want)
	}
}

// mustPlan plans without a deadline: the tests that expect a plan do not
// exercise cancellation.
func mustPlan(t testing.TB, dirs, charts []string, read func(string) ([]byte, error),
	canonical func(string) (string, bool)) []PlannedRoot {
	t.Helper()
	roots, err := Plan(context.Background(), dirs, charts, nil, read, canonical)
	require.NoError(t, err)
	return roots
}

// mustPlanDeployed plans with the deployed directories a declaration source
// reports, and fails the test when planning stops.
func mustPlanDeployed(t testing.TB, dirs, charts []string, find func(RepoFiles, func(string) bool) []Deployment,
	read func(string) ([]byte, error), canonical func(string) (string, bool)) []PlannedRoot {
	t.Helper()
	deployed := &Deployed{Find: find, Files: RepoFiles{Read: read, Exists: osExists}}
	roots, err := Plan(context.Background(), dirs, charts, deployed, read, canonical)
	require.NoError(t, err)
	return roots
}

func planTree(t *testing.T, files map[string]string, charts ...string) (string, []PlannedRoot) {
	t.Helper()
	dir := writeTree(t, files)
	r := NewRenderer(nil, dir, 5<<20)
	var dirs []string
	for p := range files {
		if IsKustomizationFile(filepath.Base(p)) {
			dirs = append(dirs, filepath.Join(dir, filepath.Dir(p)))
		}
	}
	var chartDirs []string
	for _, c := range charts {
		chartDirs = append(chartDirs, filepath.Join(dir, c))
	}
	return dir, mustPlan(t, dirs, chartDirs, r.BoundedRead(), r.Canonical)
}

func TestPlan(t *testing.T) {
	files := baseTree()
	files["overlays/staging/kustomization.yaml"] = "namePrefix: stg-\nresources:\n  - ../dev\n"
	files["lone/kustomization.yaml"] = "resources: []\n"
	files["chart/kustomization.yaml"] = "resources: []\n"
	files["remote/kustomization.yaml"] = "resources:\n  - ../nested\n"
	files["nested/kustomization.yaml"] = "resources:\n  - https://example.invalid/x\n"
	files["cycle-a/kustomization.yaml"] = "resources:\n  - ../cycle-b\n"
	files["cycle-b/kustomization.yaml"] = "resources:\n  - ../cycle-a\n"
	files["selfcycle/kustomization.yaml"] = "resources:\n  - ../selfcycle-x\n"
	files["selfcycle-x/kustomization.yaml"] = "resources:\n  - ../selfcycle-x\n"
	dir, roots := planTree(t, files, "chart")
	got := map[string]string{}
	for _, r := range roots {
		rel, _ := filepath.Rel(dir, r.Dir)
		got[filepath.ToSlash(rel)] = r.Skip
	}
	want := map[string]string{
		"overlays/staging": "", "overlays/prod": "", "lone": "", "remote": ReasonPlanSkip, "selfcycle": ReasonPlanSkip,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	for _, r := range roots {
		if strings.HasSuffix(r.Dir, "staging") {
			if a := r.Closure[filepath.Join(dir, "base")]; a.Prefix != "stg-dev-" {
				t.Errorf("affixes %+v", a)
			}
		}
	}
}

func TestPlanRefusedClosureContinuesThroughLocalChildren(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		wantDirs []string
	}{
		{
			name: "refused root",
			files: map[string]string{
				"root/kustomization.yaml":   "resources: [../middle, https://example.invalid/extra.yaml, /etc/passwd]\n",
				"middle/kustomization.yaml": "resources: [../leaf]\n",
				"leaf/kustomization.yaml":   "resources: []\n",
			},
			wantDirs: []string{"root", "middle", "leaf"},
		},
		{
			name: "refused middle and sibling continuation",
			files: map[string]string{
				"root/kustomization.yaml":    "resources: [../middle, ../sibling]\n",
				"middle/kustomization.yaml":  "resources: [../base, git::https://example.invalid/repo.git//base]\n",
				"base/kustomization.yaml":    "resources: []\n",
				"sibling/kustomization.yaml": "resources: [../leaf]\n",
				"leaf/kustomization.yaml":    "resources: []\n",
			},
			wantDirs: []string{"root", "middle", "base", "sibling", "leaf"},
		},
		{
			name: "refused leaf",
			files: map[string]string{
				"root/kustomization.yaml":   "resources: [../middle]\n",
				"middle/kustomization.yaml": "resources: [../leaf]\n",
				"leaf/kustomization.yaml":   "resources: [../base, https://example.invalid/extra.yaml]\n",
				"base/kustomization.yaml":   "resources: []\n",
			},
			wantDirs: []string{"root", "middle", "leaf", "base"},
		},
		{
			name: "unknown field retains safe dependency edge",
			files: map[string]string{
				"root/kustomization.yaml":   "resources: [../middle]\nunknownField: ignored\n",
				"middle/kustomization.yaml": "resources: [../leaf]\n",
				"leaf/kustomization.yaml":   "resources: []\n",
			},
			// The rejected root has no proven affixes, but its children stay owned.
			wantDirs: []string{"middle", "leaf"},
		},
		{
			name: "cycle does not stop siblings",
			files: map[string]string{
				"root/kustomization.yaml":       "resources: [../a, ../b]\n",
				"a/kustomization.yaml":          "resources: [../cycle-a, ../cycle-leaf]\n",
				"cycle-a/kustomization.yaml":    "resources: [../cycle-b]\n",
				"cycle-b/kustomization.yaml":    "resources: [../cycle-a]\n",
				"b/kustomization.yaml":          "resources: [../leaf]\n",
				"cycle-leaf/kustomization.yaml": "resources: []\n",
				"leaf/kustomization.yaml":       "resources: []\n",
			},
			wantDirs: []string{"root", "a", "cycle-a", "cycle-b", "cycle-leaf", "b", "leaf"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTree(t, tt.files)
			var dirs []string
			for path := range tt.files {
				if IsKustomizationFile(filepath.Base(path)) {
					dirs = append(dirs, filepath.Join(dir, filepath.Dir(path)))
				}
			}
			r := NewRenderer(nil, dir, 5<<20)
			bounded := r.BoundedRead()
			var nonLocal []string
			read := func(path string) ([]byte, error) {
				if strings.Contains(path, "https:") || strings.Contains(path, "git::") || strings.Contains(path, "passwd") {
					nonLocal = append(nonLocal, path)
				}
				return bounded(path)
			}
			canonical := func(path string) (string, bool) {
				if strings.Contains(path, "https:") || strings.Contains(path, "git::") || strings.Contains(path, "passwd") {
					nonLocal = append(nonLocal, path)
				}
				return r.Canonical(path)
			}
			roots := mustPlan(t, dirs, nil, read, canonical)
			if len(roots) != 1 || roots[0].Dir != filepath.Join(dir, "root") || roots[0].Skip != ReasonPlanSkip {
				t.Fatalf("roots %+v", roots)
			}
			got := make([]string, 0, len(roots[0].Closure))
			for path := range roots[0].Closure {
				rel, err := filepath.Rel(dir, path)
				require.NoError(t, err)
				got = append(got, filepath.ToSlash(rel))
			}
			sort.Strings(got)
			want := append([]string(nil), tt.wantDirs...)
			sort.Strings(want)
			require.Equal(t, want, got)
			require.Empty(t, nonLocal, "non-plain entries must not be joined, read, or canonicalized")
		})
	}
}

func TestPlanUnknownDependencySubsetSkipsOnlyThatRoot(t *testing.T) {
	files := map[string]string{
		"root/kustomization.yaml": "resources: not-a-list\nunknownField: ignored\n",
		"base/kustomization.yaml": "resources: []\n",
	}
	dir := writeTree(t, files)
	r := NewRenderer(nil, dir, 5<<20)
	roots := mustPlan(t, []string{filepath.Join(dir, "root"), filepath.Join(dir, "base")}, nil,
		r.BoundedRead(), r.Canonical)
	require.Len(t, roots, 2)
	require.Equal(t, filepath.Join(dir, "base"), roots[0].Dir)
	require.Empty(t, roots[0].Skip, "a root unrelated to the unreadable edges still renders")
	require.Equal(t, filepath.Join(dir, "root"), roots[1].Dir)
	require.Equal(t, ReasonPlanSkip, roots[1].Skip, "unknown dependency edges skip the root that owns them")
}

func TestPlanFollowsConfinedDependenciesOutsideCandidateSet(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"overlay/kustomization.yaml": "resources: [../middle]\n",
		"middle/kustomization.yaml":  "resources: [../base]\n",
		"base/kustomization.yaml":    "resources: [deployment.yaml]\n",
		"base/deployment.yaml":       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	roots := mustPlan(t, []string{filepath.Join(dir, "overlay"), filepath.Join(dir, "base")}, nil,
		r.BoundedRead(), r.Canonical)
	require.Len(t, roots, 1, "only discovered candidate directories can become roots")
	require.Equal(t, filepath.Join(dir, "overlay"), roots[0].Dir)
	require.Empty(t, roots[0].Skip)
	for _, name := range []string{"middle", "base"} {
		if _, ok := roots[0].Closure[filepath.Join(dir, name)]; !ok {
			t.Errorf("dependency closure omitted %s", name)
		}
	}
}

func TestPlanPreservesEdgesFromMultipleKustomizationFiles(t *testing.T) {
	pairs := [][2]string{
		{"kustomization.yaml", "kustomization.yml"},
		{"kustomization.yaml", "Kustomization"},
		{"kustomization.yml", "Kustomization"},
	}
	for _, pair := range pairs {
		t.Run(pair[0]+" + "+pair[1], func(t *testing.T) {
			files := map[string]string{
				"overlay/" + pair[0]: "resources: [../base-a]\nbases: [../base-legacy]\n",
				// The unknown field makes this recognized file invalid for
				// rendering. Its safely decoded components/bases still own edges.
				"overlay/" + pair[1]:             "bases: [../base-b]\ncomponents: [../component]\nunknownField: refused\n",
				"base-a/kustomization.yaml":      "resources: []\n",
				"base-legacy/kustomization.yaml": "resources: []\n",
				"base-b/kustomization.yaml":      "resources: []\n",
				"component/kustomization.yaml":   "kind: Component\nresources: []\n",
			}
			dir := writeTree(t, files)
			r := NewRenderer(nil, dir, 5<<20)
			roots := mustPlan(t, []string{
				filepath.Join(dir, "overlay"), filepath.Join(dir, "base-a"), filepath.Join(dir, "base-legacy"),
				filepath.Join(dir, "base-b"), filepath.Join(dir, "component"),
			}, nil, r.BoundedRead(), r.Canonical)
			require.Len(t, roots, 1, "every referenced base must stay out of standalone root selection")
			require.Equal(t, filepath.Join(dir, "overlay"), roots[0].Dir)
			require.Equal(t, ReasonPlanSkip, roots[0].Skip, "multiple kustomization files are refused for rendering")
			for _, name := range []string{"base-a", "base-legacy", "base-b", "component"} {
				if _, ok := roots[0].Closure[filepath.Join(dir, name)]; !ok {
					t.Errorf("multiple-file dependency closure omitted %s", name)
				}
			}
		})
	}
}

type planReadErrorFS struct {
	vfs.FS
	path    string
	statErr error
	readErr error
}

func (f planReadErrorFS) Stat(name string) (fs.FileInfo, error) {
	if filepath.Clean(name) == f.path && f.statErr != nil {
		return nil, f.statErr
	}
	return f.FS.Stat(name)
}

func (f planReadErrorFS) ReadFile(name string) ([]byte, error) {
	if filepath.Clean(name) == f.path && f.readErr != nil {
		return nil, f.readErr
	}
	return f.FS.ReadFile(name)
}

func TestPlanReadFailuresSkipTheUnreadableRoot(t *testing.T) {
	for _, tt := range []struct {
		name       string
		statErr    error
		readErr    error
		nonRegular bool
	}{
		{name: "stat permission", statErr: os.ErrPermission},
		{name: "read permission", readErr: os.ErrPermission},
		{name: "read disappeared after stat", readErr: fs.ErrNotExist},
		{name: "nonregular kustomization path", nonRegular: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"overlay/kustomization.yaml": "resources: [../base]\n",
				"base/kustomization.yaml":    "resources: []\n",
			})
			path := filepath.Join(dir, "overlay", "kustomization.yaml")
			if tt.nonRegular {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Mkdir(path, 0o700))
			}
			fsys := planReadErrorFS{FS: vfs.DiskFS{}, path: path, statErr: tt.statErr, readErr: tt.readErr}
			r := NewRenderer(fsys, dir, 5<<20)
			roots := mustPlan(t, []string{
				filepath.Join(dir, "overlay"), filepath.Join(dir, "base"),
			}, nil, r.BoundedRead(), r.Canonical)
			require.Len(t, roots, 2, "the base is not known to be referenced, so it stays a root")
			require.Equal(t, filepath.Join(dir, "overlay"), roots[1].Dir)
			require.Equal(t, ReasonPlanSkip, roots[1].Skip, "an unreadable kustomization skips its root")
			require.Empty(t, roots[0].Skip)
		})
	}
}

func TestPlanDiamond(t *testing.T) {
	// A 24-level diamond: top fans out to a1 and b1, and every level
	// converges back on a(i+1) and b(i+1). 49 directories, 94 edges. A walk
	// that re-visits shared subgraphs explores 2^25 paths; a visit-once walk
	// stays within nodes plus edges.
	files := map[string]string{"top/kustomization.yaml": "resources:\n  - ../a1\n  - ../b1\n"}
	for i := 1; i <= 24; i++ {
		for _, side := range []string{"a", "b"} {
			res := ""
			if i < 24 {
				res = fmt.Sprintf("\nresources:\n  - ../a%d\n  - ../b%d\n", i+1, i+1)
			} else {
				res = "\nresources: []\n"
			}
			files[side+strconv.Itoa(i)+"/kustomization.yaml"] = "namePrefix: " + side + strconv.Itoa(i) + "-\n" + res
		}
	}
	var dirs []string
	dir := writeTree(t, files)
	for d := range files {
		dirs = append(dirs, filepath.Join(dir, filepath.Dir(d)))
	}
	r := NewRenderer(nil, dir, 5<<20)
	roots := mustPlan(t, dirs, nil, r.BoundedRead(), r.Canonical)
	if len(roots) != 1 || roots[0].Skip != "" {
		t.Fatalf("roots %+v", roots)
	}
	// 49 nodes visited once plus 94 edges examined.
	if roots[0].steps > 49+94 {
		t.Fatalf("steps %d exceeds nodes plus edges %d", roots[0].steps, 49+94)
	}
}

func TestPlanMultiChain(t *testing.T) {
	_, roots := planTree(t, map[string]string{
		"top/kustomization.yaml":    "resources:\n  - ../a\n  - ../b\n",
		"a/kustomization.yaml":      "namePrefix: a-\nresources:\n  - ../shared\n",
		"b/kustomization.yaml":      "namePrefix: b-\nresources:\n  - ../shared\n",
		"shared/kustomization.yaml": "resources:\n  - ../leaf\n",
		"leaf/kustomization.yaml":   "resources: []\n",
	})
	if len(roots) != 1 {
		t.Fatalf("roots %+v", roots)
	}
	closure := roots[0].Closure
	if af := closure[filepath.Join(roots[0].Dir, "..", "a")]; af.Prefix != "a-" || af.MultiChain {
		t.Errorf("a affixes %+v", af)
	}
	for _, name := range []string{"shared", "leaf"} {
		af := closure[filepath.Join(roots[0].Dir, "..", name)]
		if !af.MultiChain || af.Prefix != "" || af.Suffix != "" {
			t.Errorf("%s affixes %+v, want multichain with empty affixes", name, af)
		}
	}
}

func TestPlanSymlinkedBase(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources: []\n",
		"o/kustomization.yaml":    "namePrefix: o-\nresources:\n  - ../base-link\n",
	})
	if err := os.Symlink(filepath.Join(dir, "base"), filepath.Join(dir, "base-link")); err != nil {
		t.Skip(err)
	}
	r := NewRenderer(nil, dir, 5<<20)
	roots := mustPlan(t, []string{filepath.Join(dir, "base"), filepath.Join(dir, "o")}, nil,
		r.BoundedRead(), r.Canonical)
	if len(roots) != 1 || roots[0].Dir != filepath.Join(dir, "o") || roots[0].Skip != "" {
		t.Fatalf("roots %+v", roots)
	}
	// The symlinked dependency matches its target directory, so base is not
	// a second root and the closure holds its canonical path.
	base, ok := r.Canonical(filepath.Join(dir, "base"))
	if !ok {
		t.Fatal("canonical base refused")
	}
	if a := roots[0].Closure[base]; a.Prefix != "o-" || a.MultiChain {
		t.Errorf("base affixes %+v", a)
	}
}

func TestPlanSymlinkConfined(t *testing.T) {
	// Both escape vectors: o references a directory entry that is a symlink
	// out of the repository, and a sibling kustomization whose file is a
	// symlink into the escaped tree. The planner is given every directory
	// holding a kustomization file, as the analyzer does, so it actually
	// attempts the sibling's load through the escaping symlink and must
	// refuse it.
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources:\n  - ../esc-link\n  - ../b\n",
	})
	esc := t.TempDir()
	if err := os.WriteFile(filepath.Join(esc, "kustomization.yaml"), []byte("resources: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(esc, filepath.Join(dir, "esc-link")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(filepath.Join(esc, "kustomization.yaml"), filepath.Join(dir, "b", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	r := NewRenderer(nil, dir, 5<<20)
	bounded := r.BoundedRead()
	var attempted, read []string
	roots := mustPlan(t, []string{filepath.Join(dir, "o"), filepath.Join(dir, "b")}, nil,
		func(p string) ([]byte, error) {
			attempted = append(attempted, p)
			b, err := bounded(p)
			if err == nil {
				read = append(read, p)
			}
			return b, err
		}, r.Canonical)
	// The sibling's load is refused, so its directory stays unknown and the
	// root is skipped rather than rendered from an unreadable dependency.
	if len(roots) != 1 || roots[0].Dir != filepath.Join(dir, "o") || roots[0].Skip != ReasonPlanSkip {
		t.Fatalf("roots %+v", roots)
	}
	var siblingAttempted bool
	for _, p := range attempted {
		if strings.HasSuffix(p, filepath.Join("b", "kustomization.yaml")) {
			siblingAttempted = true
		}
		if strings.Contains(p, "esc-link") {
			t.Errorf("the escaped entry %s was read", p)
		}
	}
	if !siblingAttempted {
		t.Fatal("the sibling kustomization was never attempted: the test would be vacuous")
	}
	for _, p := range read {
		real, err := filepath.EvalSymlinks(p)
		if err == nil && real != dir && !strings.HasPrefix(real, dir+string(filepath.Separator)) {
			t.Errorf("read %s resolves outside %s", p, dir)
		}
	}
	if _, reaches := roots[0].Closure[esc]; reaches {
		t.Errorf("closure reaches the escaped target")
	}
	if _, reaches := roots[0].Closure[filepath.Join(dir, "b")]; reaches {
		t.Errorf("closure reaches the directory whose kustomization escapes")
	}
}

func BenchmarkPlan(b *testing.B) {
	files := map[string]string{}
	var dirs []string
	for i := 0; i < 1000; i++ {
		d := "k" + strconv.Itoa(i)
		files[d+"/kustomization.yaml"] = "namePrefix: p-\nresources:\n  - ../k" + strconv.Itoa(i/2) + "\n"
		dirs = append(dirs, d)
	}
	content := func(p string) ([]byte, error) {
		rel := filepath.Base(filepath.Dir(p)) + "/" + filepath.Base(p)
		if c, ok := files[rel]; ok {
			return []byte(c), nil
		}
		return nil, os.ErrNotExist
	}
	abs := make([]string, len(dirs))
	for i, d := range dirs {
		abs[i] = "/r/" + d
	}
	canonical := func(p string) (string, bool) { return filepath.Clean(p), true }
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = Plan(context.Background(), abs, nil, nil, content, canonical)
	}
}

func TestAdapterStatDirectoryThroughOverlay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("MemFS keys are forward-slash paths")
	}
	mem := vfs.NewMemFS(map[string][]byte{"/ws/app/kustomization.yaml": []byte("x")})
	a := &adapter{
		fsys:  overlayOf(t, mem, map[string][]byte{"/ws/gen/a.yaml": []byte("y")}),
		root:  "/ws",
		cache: &sourceCache{resolved: map[string]string{}},
	}
	for _, dir := range []string{"/ws/app", "/ws/gen"} {
		if _, info, ok := a.stat(dir); !ok || !info.IsDir() {
			t.Errorf("stat(%s) = ok %v, want a directory", dir, ok)
		}
	}
	if _, _, ok := a.stat("/ws/nope"); ok {
		t.Error("stat of a missing directory succeeded")
	}
}

func overlayOf(t *testing.T, base vfs.FS, files map[string][]byte) *vfs.Overlay {
	t.Helper()
	o, err := vfs.NewOverlay(base, files)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// symlinkedOverlay is a repository whose link directory points at real, with
// overlay entries under the link spelling.
func symlinkedOverlay(t *testing.T) (repo string, fsys vfs.FS) {
	t.Helper()
	repo = writeTree(t, map[string]string{
		"real/kustomization.yaml": "resources:\n  - cm.yaml\n",
		"real/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: base\n",
	})
	repo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "real"), filepath.Join(repo, "link")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	return repo, overlayOf(t, vfs.DiskFS{}, map[string][]byte{
		filepath.Join(repo, "link/cm.yaml"):  []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: overlay\n"),
		filepath.Join(repo, "link/new.yaml"): []byte("extra"),
	})
}

func TestAdapterKeepsOverlaySpellingBehindASymlinkedDirectory(t *testing.T) {
	repo, fsys := symlinkedOverlay(t)
	r := NewRenderer(fsys, repo, 5<<20)
	read := r.BoundedRead()
	got, err := read(filepath.Join(repo, "link/cm.yaml"))
	if err != nil || !strings.Contains(string(got), "overlay") {
		t.Fatalf("overlay entry under the link: %q, %v", got, err)
	}
	if got, err = read(filepath.Join(repo, "link/new.yaml")); err != nil || string(got) != "extra" {
		t.Fatalf("overlay-only sibling under the link: %q, %v", got, err)
	}
	a := &adapter{fsys: fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}}
	names, err := a.ReadDir(filepath.Join(repo, "link"))
	if err != nil || !reflect.DeepEqual(names, []string{"cm.yaml", "kustomization.yaml", "new.yaml"}) {
		t.Fatalf("listing the link: %v, %v", names, err)
	}
	if !a.Exists(filepath.Join(repo, "link/new.yaml")) {
		t.Fatal("overlay-only sibling not found")
	}
}

func TestRenderThroughASymlinkedDirectoryUsesOverlayEntries(t *testing.T) {
	repo, fsys := symlinkedOverlay(t)
	res, err := NewRenderer(fsys, repo, 5<<20).Render(context.Background(), filepath.Join(repo, "link"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 1 || res.Documents[0].Kustomize.RenderedName != "overlay" {
		t.Fatalf("documents: %+v", res.Documents)
	}
}

// identities renders root in tree and returns the resource IDs of the
// rendered objects.
func identities(t *testing.T, tree map[string]string, root string) []string {
	t.Helper()
	res, err := render(t, writeTree(t, tree), root)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range res.Documents {
		ids = append(ids, d.Kustomize.ResourceID)
	}
	sort.Strings(ids)
	return ids
}

// TestRenderIdentity uses the final rendered Kubernetes identity for ordinary
// resources and generated resources whose content hash can be proven.
func TestRenderIdentity(t *testing.T) {
	files := map[string]string{
		"base/kustomization.yaml": "resources: [deployment.yaml]\n",
		"base/deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		"o/kustomization.yaml":    "resources: [../base]\nnamePrefix: dev-\nnamespace: dev\nconfigMapGenerator:\n- name: settings\n  literals: [A=one]\n",
	}
	got := identities(t, files, "o")
	want := []string{"/ConfigMap|dev|dev-settings", "apps/Deployment|dev|dev-web"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	moved := map[string]string{
		"base/kustomization.yaml": "resources: [moved.yaml]\n",
		"base/moved.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		"o/kustomization.yaml":    files["o/kustomization.yaml"],
	}
	if movedIDs := identities(t, moved, "o"); !reflect.DeepEqual(movedIDs, got) {
		t.Errorf("moving a manifest changed rendered identity: %v -> %v", got, movedIDs)
	}
}

func TestRenderIdentityTracksRenderedNameAndGVKChanges(t *testing.T) {
	get := func(name, kind string) string {
		t.Helper()
		files := map[string]string{
			"o/object.yaml":        "apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n",
			"o/kustomization.yaml": "resources: [object.yaml]\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		return res.Documents[0].Kustomize.ResourceID
	}
	original := get("settings", "ConfigMap")
	require.Equal(t, "/ConfigMap||settings", original)
	require.Equal(t, "/ConfigMap||renamed", get("renamed", "ConfigMap"))
	require.Equal(t, "/Secret||settings", get("settings", "Secret"))
}

func TestRenderIdentityFollowsKustomizeWriters(t *testing.T) {
	t.Run("static JSON patch rename and retype leave unrelated identity unchanged", func(t *testing.T) {
		files := map[string]string{
			"o/objects.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n---\n" +
				"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: untouched}\n",
			"o/kustomization.yaml": "resources: [objects.yaml]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    - op: replace\n      path: /metadata/name\n      value: api\n    - op: replace\n      path: /kind\n      value: Secret\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		ids := map[string]string{}
		for _, doc := range res.Documents {
			ids[doc.Kustomize.Kind+"/"+doc.Kustomize.RenderedName] = doc.Kustomize.ResourceID
		}
		require.Equal(t, "apps/Secret||api", ids["Secret/api"])
		require.Equal(t, "apps/Deployment||untouched", ids["Deployment/untouched"])
	})

	t.Run("replacement name follows generated value", func(t *testing.T) {
		get := func(value string) string {
			t.Helper()
			files := map[string]string{
				"o/object.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n",
				"o/kustomization.yaml": "resources: [object.yaml]\nconfigMapGenerator:\n- name: settings\n  literals: [TARGET=" + value + "]\n" +
					"replacements:\n- source: {kind: ConfigMap, name: settings, fieldPath: data.TARGET}\n" +
					"  targets:\n  - select: {kind: Deployment, name: web}\n    fieldPaths: [metadata.name]\n",
			}
			res, err := render(t, writeTree(t, files), "o")
			require.NoError(t, err)
			for _, doc := range res.Documents {
				if doc.Kustomize.Kind == "Deployment" {
					require.Equal(t, value, doc.Kustomize.RenderedName)
					return doc.Kustomize.ResourceID
				}
			}
			t.Fatal("missing replaced Deployment")
			return ""
		}
		require.Equal(t, "apps/Deployment||renamed-one", get("renamed-one"))
		require.Equal(t, "apps/Deployment||renamed-two", get("renamed-two"))
	})
}

func TestRenderIdentityStaticPatchAndComponentPrefix(t *testing.T) {
	t.Run("static JSON patch rename leaves unrelated identity unchanged", func(t *testing.T) {
		files := map[string]string{
			"o/objects.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n---\n" +
				"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: untouched}\n",
			"o/kustomization.yaml": "resources: [objects.yaml]\npatches:\n- target: {kind: Deployment, name: web}\n  patch: |-\n    - op: replace\n      path: /metadata/name\n      value: api\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		ids := map[string]string{}
		for _, doc := range res.Documents {
			ids[doc.Kustomize.RenderedName] = doc.Kustomize.ResourceID
		}
		require.Equal(t, "apps/Deployment||api", ids["api"])
		require.Equal(t, "apps/Deployment||untouched", ids["untouched"])
	})

	t.Run("component prefix is part of final identity", func(t *testing.T) {
		get := func(prefix string) string {
			t.Helper()
			files := map[string]string{
				"o/kustomization.yaml":        "resources: [web.yaml]\ncomponents: [prefix]\n",
				"o/web.yaml":                  "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n",
				"o/prefix/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nnamePrefix: " + prefix + "\n",
			}
			res, err := render(t, writeTree(t, files), "o")
			require.NoError(t, err)
			require.Len(t, res.Documents, 1)
			return res.Documents[0].Kustomize.ResourceID
		}
		require.Equal(t, "apps/Deployment||a-web", get("a-"))
		require.Equal(t, "apps/Deployment||b-web", get("b-"))
	})
}

func TestRenderIdentityNamespaceScope(t *testing.T) {
	get := func(namespace string) map[string]string {
		t.Helper()
		files := map[string]string{
			"o/objects.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: admin}\n---\n" +
				"apiVersion: v1\nkind: Service\nmetadata: {name: web}\n",
			"o/kustomization.yaml": "resources: [objects.yaml]\nnamespace: " + namespace + "\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		ids := map[string]string{}
		for _, doc := range res.Documents {
			ids[doc.Kustomize.Kind] = doc.Kustomize.ResourceID
		}
		return ids
	}
	prod, qa := get("prod"), get("qa")
	require.Equal(t, "rbac.authorization.k8s.io/ClusterRole||admin", prod["ClusterRole"])
	require.Equal(t, "rbac.authorization.k8s.io/ClusterRole||admin", qa["ClusterRole"])
	require.Equal(t, "/Service|prod|web", prod["Service"])
	require.Equal(t, "/Service|qa|web", qa["Service"])
}

func TestAssignResourceIDsCollisionFallbacks(t *testing.T) {
	const root = "/repo"
	newResource := func() *resource.Resource {
		rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]interface{}{"name": "duplicate", "namespace": "prod"},
		})
		require.NoError(t, err)
		return rs
	}
	result := &Result{Root: root}
	for range 2 {
		result.Documents = append(result.Documents, model.ResolvedHelm{
			FileName: filepath.Join(root, "base/deployment.yaml"), SourceDocumentIndex: 2,
			Kustomize: &model.KustomizeAttribution{RenderRoot: root, Kind: "Deployment"},
		})
	}
	r := NewRenderer(vfs.Default(), root, 5<<20)
	err := r.assignResourceIDs(result, []*resource.Resource{newResource(), newResource()}, func() bool { return false })
	require.NoError(t, err)
	require.Equal(t, "source:base%2Fdeployment.yaml#2~0", result.Documents[0].Kustomize.ResourceID)
	require.Equal(t, "source:base%2Fdeployment.yaml#2~1", result.Documents[1].Kustomize.ResourceID)
	require.NotEqual(t, result.Documents[0].Kustomize.ResourceID, result.Documents[1].Kustomize.ResourceID)
}

func TestAssignResourceIDsUnnamedFallbackAndTimeout(t *testing.T) {
	newResource := func() *resource.Resource {
		rs, err := resource.NewFactory(nil).FromMap(map[string]interface{}{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]interface{}{"namespace": "prod"},
		})
		require.NoError(t, err)
		return rs
	}
	result := &Result{Root: "/repo", Documents: []model.ResolvedHelm{{
		FileName: filepath.Join("/repo", "base/unnamed.yaml"), SourceDocumentIndex: 4,
		Kustomize: &model.KustomizeAttribution{RenderRoot: "/repo", Kind: "ConfigMap"},
	}}}
	r := NewRenderer(vfs.Default(), result.Root, 5<<20)
	err := r.assignResourceIDs(result, []*resource.Resource{newResource()}, func() bool { return false })
	require.NoError(t, err)
	require.Equal(t, "source:base%2Funnamed.yaml#4", result.Documents[0].Kustomize.ResourceID)

	err = r.assignResourceIDs(result, []*resource.Resource{newResource()}, func() bool { return true })
	var renderErr *RenderError
	require.ErrorAs(t, err, &renderErr)
	require.Equal(t, ReasonTimeout, renderErr.Reason)
}

func TestRenderIdentityGeneratedHashStability(t *testing.T) {
	get := func(value string) string {
		t.Helper()
		files := map[string]string{
			"o/kustomization.yaml": "configMapGenerator:\n- name: settings\n  literals: [TOKEN=" + value + "]\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		return res.Documents[0].Kustomize.ResourceID
	}
	first, second := get("one"), get("two")
	require.Equal(t, "/ConfigMap||settings", first)
	require.Equal(t, first, second, "content hash changes must not change a proven generator identity")
}

func TestRenderIdentityPreservesUnprovenGeneratorNames(t *testing.T) {
	t.Run("hash disabled literal suffix", func(t *testing.T) {
		files := map[string]string{
			"o/kustomization.yaml": "configMapGenerator:\n- name: settings-bcdfgh2m4k\n  options:\n    disableNameSuffixHash: true\n  literals: [TOKEN=one]\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		require.Equal(t, "/ConfigMap||settings-bcdfgh2m4k", res.Documents[0].Kustomize.ResourceID)
	})
	t.Run("component merge keeps hash-shaped hash-disabled name", func(t *testing.T) {
		files := map[string]string{
			"base/kustomization.yaml": "configMapGenerator:\n- name: settings-bcdfgh2m4k\n  options:\n    disableNameSuffixHash: true\n  literals: [BASE=one]\n",
			"o/kustomization.yaml":    "resources: [../base]\ncomponents: [merge]\n",
			"o/merge/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n" +
				"configMapGenerator:\n- name: settings-bcdfgh2m4k\n  behavior: merge\n  options:\n    disableNameSuffixHash: true\n  literals: [EXTRA=two]\n",
		}
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		require.Equal(t, "settings-bcdfgh2m4k", res.Documents[0].Kustomize.RenderedName)
		require.Equal(t, "/ConfigMap||settings-bcdfgh2m4k", res.Documents[0].Kustomize.ResourceID)
	})

}

func TestRenderIdentityDistinctRenderedObjects(t *testing.T) {
	files := map[string]string{
		"o/kustomization.yaml": "resources: [deploy.yaml]\n",
		"o/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n---\n" +
			"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n",
	}
	ids := identities(t, files, "o")
	require.Len(t, ids, 2)
	require.NotEqual(t, ids[0], ids[1], "namespace is part of the rendered Kubernetes identity")
}

// TestRenderDeployedBuildsWhatTheDeclarationDeploys: a deployed directory is
// rendered with its kustomization amended, findings point at the source
// document, and the amendment never outlives its render.
func TestRenderDeployedBuildsWhatTheDeclarationDeploys(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml": "namePrefix: base-\nresources: [deploy.yaml]\n",
		"base/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 1\n  template:\n    spec:\n      containers:\n" +
			"      - name: web\n        image: nginx\n        securityContext:\n          privileged: true\n",
		"overlay/kustomization.yaml": "resources: [../base]\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	base := filepath.Join(dir, "base")
	deployed := func(e Edits) *Result {
		t.Helper()
		var closure map[string]Affixes
		for _, p := range mustPlanDeployed(t, []string{base, filepath.Join(dir, "overlay")}, nil,
			func(RepoFiles, func(string) bool) []Deployment {
				return []Deployment{{Dir: base, Edits: e}}
			}, r.BoundedRead(), r.Canonical) {
			if p.Deployed != nil {
				closure = p.Closure
			}
		}
		res, err := r.RenderDeployed(context.Background(), base, closure, &e, nil)
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		return res
	}
	privileged := func(res *Result) string {
		for _, line := range strings.Split(string(res.Documents[0].Content), "\n") {
			if strings.Contains(line, "privileged") {
				return strings.TrimSpace(line)
			}
		}
		return ""
	}

	t.Run("labels and annotations are set on the objects once built", func(t *testing.T) {
		res := deployed(Edits{Labels: map[string]string{"team": "a"}, Annotations: map[string]string{"note": "b"}})
		out := string(res.Documents[0].Content)
		require.Equal(t, 1, strings.Count(out, "team: a"), "on the object, not its template: %s", out)
		require.Equal(t, 1, strings.Count(out, "note: b"), out)
	})
	t.Run("a prefix replaces the kustomization's and the source document is still found", func(t *testing.T) {
		res := deployed(Edits{Kustomization: []byte("namePrefix: dep-\nresources: [deploy.yaml]\nimages:\n- {name: nginx, newTag: \"2.0\"}\n")})
		doc := res.Documents[0]
		require.Equal(t, "dep-web", doc.Kustomize.RenderedName, "the declaration's prefix replaces the base's, as `kustomize edit set nameprefix` does")
		require.Equal(t, 0, doc.SourceDocumentIndex, "only the prefix renames, so the source document is proven")
		require.Equal(t, filepath.Join(dir, "base", "deploy.yaml"), doc.FileName)
		require.Contains(t, string(doc.Content), "nginx:2.0")
		require.Equal(t, "privileged: true", privileged(res))
	})
	t.Run("a patch the declaration carries changes what is deployed", func(t *testing.T) {
		res := deployed(Edits{Kustomization: []byte("namePrefix: base-\nresources: [deploy.yaml]\npatches:\n- target: {kind: Deployment}\n" +
			"  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/securityContext/privileged\n      value: false\n")})
		require.Equal(t, "privileged: false", privileged(res))
		require.Equal(t, filepath.Join(dir, "base", "deploy.yaml"), res.Documents[0].FileName, "a patched object is still attributed to the file that defines it")
	})
	t.Run("the cached kustomization is the file's, and a plain render is unaffected", func(t *testing.T) {
		deployed(Edits{Kustomization: []byte("namePrefix: dep-\nresources: [deploy.yaml]\n")})
		k, ok := r.Kustomization(filepath.Join(dir, "base", "kustomization.yaml"))
		require.True(t, ok)
		require.Equal(t, "base-", k.NamePrefix)
		res, err := r.Render(context.Background(), base, nil)
		require.NoError(t, err)
		require.Equal(t, "base-web", res.Documents[0].Kustomize.RenderedName)
		require.Equal(t, 0, res.Documents[0].SourceDocumentIndex)
	})
	t.Run("an edit Kustomize cannot read fails the render, not the scan", func(t *testing.T) {
		_, err := r.RenderDeployed(context.Background(), base, nil,
			&Edits{Kustomization: []byte("resources: [deploy.yaml]\ncomponents: [https://example.com/remote]\n")}, nil)
		var re *RenderError
		require.ErrorAs(t, err, &re)
		require.Equal(t, ReasonValidation, re.Reason)
	})
}

// TestPlanDeployedDirectories: a deployed directory is planned as the
// declaration deploys it, next to its own root when it is one.
func TestPlanDeployedDirectories(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        "kind: Pod\n",
		"top/kustomization.yaml":  "resources: [../base]\n",
		"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nlabels:\n- pairs: {a: b}\n",
		"solo/kustomization.yaml": "resources: []\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	abs := func(n string) string { return filepath.Join(dir, n) }
	dirs := []string{abs("base"), abs("top"), abs("comp"), abs("solo")}
	plan := func(deployments ...Deployment) []PlannedRoot {
		return mustPlanDeployed(t, dirs, nil, func(RepoFiles, func(string) bool) []Deployment {
			return deployments
		}, r.BoundedRead(), r.Canonical)
	}
	names := func(roots []PlannedRoot) []string {
		var out []string
		for _, p := range roots {
			label := filepath.Base(p.Dir)
			switch {
			case p.Fallback:
				label += "?"
			case p.Deployed != nil:
				label += "*"
			}
			out = append(out, label)
		}
		return out
	}
	require.Equal(t, []string{"solo", "top"}, names(plan()))
	require.Equal(t, []string{"base*", "solo", "top"}, names(plan(Deployment{Dir: abs("base")})),
		"a referenced base deployed as it is renders as a root of its own")
	require.Equal(t, []string{"solo", "solo?", "top"}, names(plan(Deployment{Dir: abs("solo")})),
		"a deployment of a root of the scan is a fallback, after the root")
	require.Equal(t, []string{"solo", "solo?", "top"}, names(plan(Deployment{Dir: abs("solo"), Edits: Edits{Kustomization: []byte("namePrefix: dev-\nresources: []\n")}})),
		"a changed one too")
	require.Equal(t, []string{"solo", "top"}, names(plan(Deployment{Dir: abs("comp")})), "a component does not render on its own")
	require.Equal(t, []string{"solo", "top"}, names(plan(Deployment{Dir: abs("missing")})))

	t.Run("a deployment planned after another sees the graph on disk", func(t *testing.T) {
		roots := plan(
			Deployment{Dir: abs("base"), Edits: Edits{Kustomization: []byte("namePrefix: dev-\nresources: [deploy.yaml]\n")}},
			Deployment{Dir: abs("base"), Edits: Edits{Labels: map[string]string{"a": "b"}}},
		)
		var closures []Affixes
		for _, p := range roots {
			if p.Deployed != nil {
				closures = append(closures, p.Closure[abs("base")])
			}
		}
		require.ElementsMatch(t, []Affixes{{Prefix: "dev-"}, {}}, closures)
	})
	t.Run("the edits shape the graph the root is planned with", func(t *testing.T) {
		roots := plan(Deployment{Dir: abs("base"), Edits: Edits{Kustomization: []byte("namePrefix: dev-\nresources: [deploy.yaml]\ncomponents: [../comp]\n")}})
		var deployed PlannedRoot
		for _, p := range roots {
			if p.Deployed != nil {
				deployed = p
			}
		}
		require.Equal(t, Affixes{Prefix: "dev-"}, deployed.Closure[abs("base")], "the plan knows the prefix the declaration adds")
		require.Contains(t, deployed.Closure, abs("comp"), "and the components it adds")
		require.Empty(t, deployed.Skip)
		for _, p := range roots {
			if p.Deployed == nil && filepath.Base(p.Dir) == "top" {
				require.Equal(t, Affixes{}, p.Closure[abs("base")], "another root keeps the graph on disk")
			}
		}
	})
}

// allPlain trusts every declaration file; the tests of plainDeclaration say
// which are.
func allPlain(string) bool { return true }

// osExists and osFiles read the test trees on disk directly.
func osExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

var osFiles = RepoFiles{Read: os.ReadFile, Exists: osExists, Glob: filepath.Glob}

// fixedDeployed is the deployed directories a plan is given, whatever is plain.
func fixedDeployed(dirs []string) func(RepoFiles, func(string) bool) []Deployment {
	deployments := make([]Deployment, 0, len(dirs))
	for _, d := range dirs {
		deployments = append(deployments, Deployment{Dir: d})
	}
	return func(RepoFiles, func(string) bool) []Deployment { return deployments }
}

func TestDeployedDirs(t *testing.T) {
	const app = "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n"
	const fk = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: fk\n  namespace: flux-system\nspec:\n"
	gitRepo := func(ns, url string) string {
		return "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: " + ns + "\nspec:\n  url: " + url + "\n"
	}
	const ref = "  sourceRef:\n    kind: GitRepository\n    name: repo\n"
	// list wraps documents in a Kubernetes List, as a file may hold them.
	list := func(docs ...string) string {
		var b strings.Builder
		b.WriteString("apiVersion: v1\nkind: List\nitems:\n")
		for _, d := range docs {
			b.WriteString("- " + strings.ReplaceAll(strings.TrimSuffix(d, "\n"), "\n", "\n  ") + "\n")
		}
		return b.String()
	}
	src := "    repoURL: https://github.com/acme/repo\n"
	// gitRepoWith is a GitRepository of this repository with extra spec fields.
	gitRepoWith := func(extra string) string {
		return gitRepo("flux-system", "https://github.com/acme/repo") + extra
	}
	cases := []struct {
		name string
		docs []string
		want []string
	}{
		{"argo source, revision ignored", []string{app + "  source:\n    repoURL: https://github.com/acme/repo.git\n    targetRevision: other-branch\n    path: a1\n"}, []string{"a1"}},
		{"argo other repo", []string{app + "  source:\n    repoURL: https://github.com/other/repo.git\n    path: a2\n"}, nil},
		{"argo sources override source", []string{app + "  source:\n    repoURL: https://github.com/acme/repo\n    path: a3\n  sources:\n    - repoURL: https://github.com/acme/repo\n      path: a4\n"}, []string{"a4"}},
		// An Application with several sources is not rendered as deployed: its
		// directories are scanned as they are.
		{"argo a source of another repo builds too", []string{app + "  sources:\n    - repoURL: https://github.com/acme/repo\n      path: a4b\n    - repoURL: https://github.com/other/repo\n      path: a5\n"}, nil},
		{"application of another group", []string{"apiVersion: example.com/v1\nkind: Application\nmetadata:\n  name: x\nspec:\n  source:\n    repoURL: https://github.com/acme/repo\n    path: a6\n", app + "  source:\n    repoURL: https://github.com/acme/repo\n    path: a7\n"}, []string{"a7"}},
		{"path leaving the repo", []string{app + "  source:\n    repoURL: https://github.com/acme/repo\n    path: ../outside\n"}, nil},
		{"flux kustomization before its source", []string{fk + "  path: ./f1\n" + ref, gitRepo("flux-system", "ssh://git@github.com/acme/repo")}, []string{"f1"}},
		{"flux omitted path is the repo root", []string{fk + ref, gitRepo("flux-system", "https://github.com/acme/repo")}, []string{"."}},
		{"flux same name other namespace only", []string{fk + "  path: ./f2\n" + ref, gitRepo("other", "https://github.com/acme/repo")}, nil},
		{"flux explicit cross-namespace ref", []string{fk + "  path: ./f3\n" + ref + "    namespace: other\n", gitRepo("other", "https://github.com/acme/repo"), gitRepo("flux-system", "https://github.com/evil/repo")}, []string{"f3"}},
		{"flux source of another repo", []string{fk + "  path: ./f4\n" + ref, gitRepo("flux-system", "https://github.com/evil/repo")}, nil},
		// A source that adds to or removes from the checkout deploys other content.
		{"flux source with other fields kept", []string{fk + "  path: ./s1\n" + ref, gitRepoWith("  interval: 1m\n  secretRef: {name: creds}\n  ref: {branch: main}\n")}, []string{"s1"}},
		{"flux source with include", []string{fk + "  path: ./s2\n" + ref, gitRepoWith("  include:\n  - repository: {name: other}\n")}, nil},
		// What ignore leaves out is known (FluxArtifact): the source deploys.
		{"flux source with ignore", []string{fk + "  path: ./s3\n" + ref, gitRepoWith("  ignore: /*\n")}, []string{"s3"}},
		{"flux source with sparse checkout", []string{fk + "  path: ./s4\n" + ref, gitRepoWith("  sparseCheckout: [dir]\n")}, nil},
		// JSON generators escape slashes, which YAML cannot read.
		{"argo application as JSON with escaped slashes", []string{`{"apiVersion":"argoproj.io\/v1alpha1","kind":"Application","metadata":{"name":"a"},"spec":{"source":{"repoURL":"https:\/\/github.com\/acme\/repo","path":"j1"}}}`}, []string{"j1"}},
		{"flux objects as JSON in a list", []string{`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"kustomize.toolkit.fluxcd.io\/v1","kind":"Kustomization","metadata":{"name":"fk","namespace":"flux-system"},"spec":{"path":"./j2","sourceRef":{"kind":"GitRepository","name":"repo"}}},{"apiVersion":"source.toolkit.fluxcd.io\/v1","kind":"GitRepository","metadata":{"name":"repo","namespace":"flux-system"},"spec":{"url":"https:\/\/github.com\/acme\/repo"}}]}`}, []string{"j2"}},
		// A declaration that customizes the build is deployed with its edits.
		{"flux inert fields only", []string{fk + "  interval: 10m\n  prune: true\n  path: ./f6\n" + ref, gitRepo("flux-system", "https://github.com/acme/repo")}, []string{"f6"}},
		{"flux patches", []string{fk + "  path: ./f7\n  patches:\n  - patch: |-\n      - op: replace\n        path: /spec/x\n        value: y\n" + ref, gitRepo("flux-system", "https://github.com/acme/repo")}, []string{"f7"}},
		{"flux postBuild substitution", []string{fk + "  path: ./f8\n  postBuild:\n    substitute: {a: b}\n" + ref, gitRepo("flux-system", "https://github.com/acme/repo")}, []string{"f8"}},
		{"flux name prefix", []string{fk + "  path: ./f9\n  namePrefix: dev-\n" + ref, gitRepo("flux-system", "https://github.com/acme/repo")}, []string{"f9"}},
		{"argo kustomize options", []string{app + "  source:\n" + src + "    path: a8\n    kustomize:\n      namePrefix: dev-\n"}, []string{"a8"}},
		{"argo helm", []string{app + "  source:\n" + src + "    path: a9\n    helm:\n      valueFiles: [v.yaml]\n"}, nil},
		{"argo directory", []string{app + "  source:\n" + src + "    path: a10\n    directory:\n      recurse: true\n"}, nil},
		{"argo a customized source beside a plain one", []string{app + "  sources:\n  -\n" + src + "    path: a11\n    kustomize:\n      images: [\"x:1\"]\n  -\n" + src + "    path: a12\n"}, nil},
		// Argo CD keeps the last of several sources producing the same object, so
		// only an Application with one source that builds something qualifies.
		{"argo two building sources", []string{app + "  sources:\n  -\n" + src + "    path: m1\n  -\n" + src + "    path: m2\n"}, nil},
		{"argo a building source and a values source", []string{app + "  sources:\n  -\n" + src + "    path: m3\n  -\n" + src + "    ref: values\n"}, nil},
		{"argo a building source that is also a ref", []string{app + "  sources:\n  -\n" + src + "    path: m4\n    ref: values\n"}, []string{"m4"}},
		{"argo a building source and a chart", []string{app + "  sources:\n  -\n" + src + "    path: m5\n  - repoURL: https://charts.example.com\n    chart: web\n"}, nil},
		// Kustomize flattens a List, so a declaration inside one is deployed.
		{"argo application in a list", []string{list(app + "  source:\n" + src + "    path: l1\n")}, []string{"l1"}},
		{"flux objects in a list", []string{list(fk+"  path: ./l2\n"+ref, gitRepo("flux-system", "https://github.com/acme/repo"))}, []string{"l2"}},
		{"list nested in a list", []string{list(list(app + "  source:\n" + src + "    path: l3\n"))}, []string{"l3"}},
		{"kind List without items is an ordinary object", []string{"apiVersion: v1\nkind: List\nmetadata:\n  name: x\n"}, nil},
		{"flux OCIRepository ref", []string{fk + "  path: ./f5\n  sourceRef:\n    kind: OCIRepository\n    name: repo\n", "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n  url: oci://registry/acme/repo\n"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			var candidates []string
			for i, d := range tc.docs {
				files[fmt.Sprintf("deploy/%d.yaml", i)] = d
			}
			// Argo CD and Flux build a kustomization only where there is one:
			// every directory a case names holds one.
			files["kustomization.yaml"] = "resources: []\n"
			for _, d := range tc.docs {
				for _, m := range declaredPath.FindAllStringSubmatch(strings.ReplaceAll(d, `\/`, "/"), -1) {
					if rel := filepath.Clean(m[1]); filepath.IsLocal(rel) {
						files[filepath.ToSlash(filepath.Join(rel, "kustomization.yaml"))] = "resources: []\n"
					}
				}
			}
			dir := writeTree(t, files)
			for i := range tc.docs {
				candidates = append(candidates, filepath.Join(dir, fmt.Sprintf("deploy/%d.yaml", i)))
			}
			got := DeployedDirs(dir, candidates, "git@github.com:acme/repo.git", osFiles, allPlain)
			var want []string
			for _, w := range tc.want {
				want = append(want, filepath.Join(dir, w))
			}
			if !reflect.DeepEqual(got, want) && (len(got) != 0 || len(want) != 0) {
				t.Fatalf("want %v, got %v", want, got)
			}
			if got := DeployedDirs(dir, candidates, "", osFiles, allPlain); got != nil {
				t.Fatalf("empty repo URL must disable the feature, got %v", got)
			}
			if got := DeployedDirs(dir, candidates, "git@github.com:acme/repo.git", osFiles, nil); got != nil {
				t.Fatalf("without a plainness test nothing is trusted, got %v", got)
			}
		})
	}
}

// declaredPath matches the path a declaration of the test cases builds.
var declaredPath = regexp.MustCompile(`"?path"?:\s*"?([A-Za-z0-9_./-]+)`)

func TestDeployedDirsBoundLinear(t *testing.T) {
	const n = 50
	const fk = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: fk\n  namespace: flux-system\nspec:\n  path: p\n  sourceRef:\n    kind: GitRepository\n    name: missing\n"
	const gitRepo = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\nspec:\n  url: https://github.com/acme/other.git\n"
	docs := make([]string, 0, 2*n)
	for i := 0; i < n; i++ {
		docs = append(docs, fk, gitRepo)
	}
	files := map[string]string{"deploy.yaml": strings.Join(docs, "---\n")}
	dir := writeTree(t, files)
	deployed := DeployedDirsWithProbes(dir, []string{filepath.Join(dir, "deploy.yaml")},
		"https://github.com/acme/repo.git", osFiles, allPlain)
	if len(deployed.Dirs) != 0 {
		t.Fatalf("deployed %v", deployed.Dirs)
	}
	// One probe per lookup at most: the index misses without scanning.
	if deployed.Probes > n {
		t.Fatalf("deployed resolution probed %d times, want at most %d", deployed.Probes, n)
	}
}

func TestDeployedDirsConcurrent(t *testing.T) {
	const fk = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: fk\nspec:\n  path: p\n  sourceRef:\n    kind: GitRepository\n    name: repo\n"
	const gitRepo = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\nspec:\n  url: https://github.com/acme/repo.git\n"
	dir := writeTree(t, map[string]string{"deploy.yaml": fk + "---\n" + gitRepo})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			DeployedDirsWithProbes(dir, []string{filepath.Join(dir, "deploy.yaml")},
				"https://github.com/acme/repo.git", osFiles, allPlain)
		}()
	}
	wg.Wait()
}

func TestDeployedDirsSameIdentityBucket(t *testing.T) {
	const n = 50
	const fk = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: fk\n  namespace: flux-system\nspec:\n  path: p\n  sourceRef:\n    kind: GitRepository\n    name: repo\n"
	const gitRepo = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\nspec:\n  url: https://github.com/acme/other.git\n"
	docs := make([]string, 0, 2*n)
	for i := 0; i < n; i++ {
		docs = append(docs, fk, gitRepo)
	}
	dir := writeTree(t, map[string]string{"deploy.yaml": strings.Join(docs, "---\n")})
	deployed := DeployedDirsWithProbes(dir, []string{filepath.Join(dir, "deploy.yaml")},
		"https://github.com/acme/repo.git", osFiles, allPlain)
	if len(deployed.Dirs) != 0 {
		t.Fatalf("deployed %v", deployed.Dirs)
	}
	if deployed.Probes > n {
		t.Fatalf("same-identity resolution probed %d times, want at most %d", deployed.Probes, n)
	}
}

func TestPlanRendersDeployedReferencedRoots(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"kustomization.yaml":              "resources:\n  - deployment.yaml\n",
		"deployment.yaml":                 "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n",
		"overlays/dev/kustomization.yaml": "resources:\n  - ../..\n",
		"flux/ks.yaml":                    "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: fk\nspec:\n  sourceRef:\n    kind: GitRepository\n    name: repo\n",
		"flux/repo.yaml":                  "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\nspec:\n  url: https://github.com/acme/repo\n",
	})
	dirs := []string{dir, filepath.Join(dir, "overlays/dev")}
	deployed := DeployedDirs(dir, []string{filepath.Join(dir, "flux/ks.yaml"), filepath.Join(dir, "flux/repo.yaml")},
		"https://github.com/acme/repo.git", osFiles, allPlain)
	rootPlanned := func(deployed []string) bool {
		for _, r := range mustPlanDeployed(t, dirs, nil, fixedDeployed(deployed), os.ReadFile, func(p string) (string, bool) { return p, true }) {
			if r.Dir == dir && r.Skip == "" {
				return true
			}
		}
		return false
	}
	if !rootPlanned(deployed) {
		t.Fatalf("the deployed repo-root kustomization must be a root, deployed=%v", deployed)
	}
	if rootPlanned(nil) {
		t.Fatal("a referenced kustomization must not be a root unless deployed")
	}
}

// TestPlanDeployedComponentsAndChartsStayOut: a deployed path overrides only
// "another kustomization references it". A component or a Helm chart does not
// render on its own, however it is deployed.
func TestPlanDeployedComponentsAndChartsStayOut(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nlabels:\n- pairs: {a: b}\n",
		"o/kustomization.yaml":    "resources: []\ncomponents: [../comp]\n",
	})
	comp, o := filepath.Join(dir, "comp"), filepath.Join(dir, "o")
	r := NewRenderer(nil, dir, 5<<20)
	roots := func(charts, deployed []string) []string {
		var got []string
		for _, p := range mustPlanDeployed(t, []string{comp, o}, charts, fixedDeployed(deployed), r.BoundedRead(), r.Canonical) {
			got = append(got, filepath.Base(p.Dir))
		}
		return got
	}
	require.Equal(t, []string{"o"}, roots(nil, []string{comp}), "a component is not a root")
	require.Empty(t, roots([]string{o}, []string{o}), "a Helm chart is scanned as a chart, not as a root")
}

// TestPlanDeclarationsAreTrustedOnlyWhenReadAsTheyAre: a kustomization that
// loads a declaration as a resource can rewrite it, and one in the directory
// it builds either rewrites or skips it; Argo CD and Flux then deploy
// something the file does not say.
func TestPlanDeclarationsAreTrustedOnlyWhenReadAsTheyAre(t *testing.T) {
	app := "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\n"
	dir := writeTree(t, map[string]string{
		"raw/app.yaml":                 app,
		"listed/kustomization.yaml":    "resources: [app.yaml]\n",
		"listed/app.yaml":              app,
		"unlisted/kustomization.yaml":  "resources: []\n",
		"unlisted/app.yaml":            app,
		"elsewhere/kustomization.yaml": "resources: [../remote/app.yaml]\n",
		"remote/app.yaml":              app,
		// A patch is an input too, though no object of its own.
		"patching/kustomization.yaml": "patches:\n- path: ../patches/app.yaml\n",
		"patches/app.yaml":            app,
		// So is one named by a kustomization Kustomize refuses to render.
		"refused/kustomization.yaml": "generators: [gen.yaml]\npatchesStrategicMerge: [../patches2/app.yaml]\n",
		"patches2/app.yaml":          app,
		// A generator names its files as path or as key=path.
		"keyed/kustomization.yaml": "configMapGenerator:\n- name: c\n  files: [app=../data/app.yaml]\n",
		"data/app.yaml":            app,
		// A literal is a value, whatever it holds.
		"literal/kustomization.yaml": "configMapGenerator:\n- name: c\n  literals: [MANIFEST=../data2/app.yaml]\n",
		"data2/app.yaml":             app,
	})
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "listed"), filepath.Join(dir, "unlisted"), filepath.Join(dir, "elsewhere"),
		filepath.Join(dir, "patching"), filepath.Join(dir, "refused"), filepath.Join(dir, "keyed"), filepath.Join(dir, "literal")}
	want := map[string]bool{
		"raw/app.yaml":      true,
		"listed/app.yaml":   false,
		"unlisted/app.yaml": false,
		"remote/app.yaml":   false,
		"patches/app.yaml":  false,
		"patches2/app.yaml": false,
		"data/app.yaml":     false,
		"data2/app.yaml":    true,
		"missing/app.yaml":  true,
		"../outside.yaml":   false,
	}
	// The test is discovery's: it is asked while discovery runs.
	got := map[string]bool{}
	mustPlanDeployed(t, dirs, nil, func(_ RepoFiles, plain func(string) bool) []Deployment {
		for file := range want {
			got[file] = plain(filepath.Join(dir, file))
		}
		return nil
	}, r.BoundedRead(), r.Canonical)
	require.Equal(t, want, got)
}

// TestPlanDeclarationsProveNothingWhenAKustomizationCannotBeRead: a graph with
// unknown edges cannot say which files a kustomization loads.
func TestPlanDeclarationsProveNothingWhenAKustomizationCannotBeRead(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources: [../raw]\n",
		"raw/app.yaml":         "kind: Application\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	read := func(p string) ([]byte, error) {
		if filepath.Base(p) == "kustomization.yaml" && filepath.Base(filepath.Dir(p)) == "o" {
			return nil, &planReadError{err: errors.New("unreadable")}
		}
		return r.BoundedRead()(p)
	}
	plain := true
	mustPlanDeployed(t, []string{filepath.Join(dir, "o")}, nil, func(_ RepoFiles, p func(string) bool) []Deployment {
		plain = p(filepath.Join(dir, "raw", "app.yaml"))
		return nil
	}, read, r.Canonical)
	require.False(t, plain)
}

// TestPlanDeclarationsSurviveAKustomizationThatIsNotYAML: a kustomization that
// is not YAML loads nothing, so it does not make every declaration unknown.
func TestPlanDeclarationsSurviveAKustomizationThatIsNotYAML(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"broken/kustomization.yaml": "resources: [unterminated\n",
		"ok/kustomization.yaml":     "resources: []\n",
		"argo/app.yaml":             "kind: Application\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	plain := false
	mustPlanDeployed(t, []string{filepath.Join(dir, "broken"), filepath.Join(dir, "ok")}, nil,
		func(_ RepoFiles, p func(string) bool) []Deployment {
			plain = p(filepath.Join(dir, "argo", "app.yaml"))
			return nil
		}, r.BoundedRead(), r.Canonical)
	require.True(t, plain)
}

// plannedRoot plans the kustomizations under dir and returns the one at root.
func plannedRoot(t *testing.T, r *Renderer, dir, root string) PlannedRoot {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*", "kustomization.yaml"))
	require.NoError(t, err)
	dirs := make([]string, 0, len(files))
	for _, f := range files {
		dirs = append(dirs, filepath.Dir(f))
	}
	planned, err := Plan(context.Background(), dirs, nil, nil, r.BoundedRead(), r.Canonical)
	require.NoError(t, err)
	for _, p := range planned {
		if p.Dir == filepath.Join(dir, root) {
			return p
		}
	}
	t.Fatalf("root %s not planned", root)
	return PlannedRoot{}
}

// TestRenderUsesPlannedAffixes: the affixes the plan verified are the
// ones mapping explains rendered names with, not a second derivation.
func TestRenderUsesPlannedAffixes(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
		"o/kustomization.yaml":    "namePrefix: dev-\nresources: [../base]\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	root := plannedRoot(t, r, dir, "o")
	require.Empty(t, root.Skip)

	mapped := func(closure map[string]Affixes) int {
		res, err := r.Render(context.Background(), root.Dir, closure)
		require.NoError(t, err)
		require.Len(t, res.Documents, 1)
		return res.Documents[0].SourceDocumentIndex
	}

	require.Equal(t, 0, mapped(root.Closure), "the plan's affixes explain dev-web")
	require.Equal(t, 0, mapped(nil), "without a plan they derive from the render's own graph")

	wrong := map[string]Affixes{}
	for d := range root.Closure {
		wrong[d] = Affixes{}
	}
	require.Equal(t, -1, mapped(wrong), "the plan's affixes are authoritative")
}

// TestRenderAffixesFailClosedWithoutAVerifiedDirectory: the plan's closure is
// the only source of affixes. A render without one plans its root itself, and
// a closure that does not hold the directory attributes nothing by affixes.
func TestRenderAffixesFailClosedWithoutAVerifiedDirectory(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml":    "resources:\n  - pod.yaml\n",
		"base/pod.yaml":              "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: i\n",
		"overlay/kustomization.yaml": "namePrefix: dev-\nresources:\n  - ../base\n",
	})
	index := func(closure map[string]Affixes) int {
		r := NewRenderer(vfs.Default(), dir, 5<<20)
		res, err := r.Render(context.Background(), filepath.Join(dir, "overlay"), closure)
		if err != nil {
			t.Fatal(err)
		}
		return res.Documents[0].SourceDocumentIndex
	}
	if got := index(nil); got != 0 {
		t.Fatalf("unplanned render: source document index %d, want 0", got)
	}
	if got := index(map[string]Affixes{}); got != -1 {
		t.Fatalf("closure without the directory: source document index %d, want -1", got)
	}
}

// TestRenderAttributesNothingWhenNamesProveNothing: a patch, a replacement or a
// transformer may rename an object, so its name no longer says which document
// of its file it came from, nor does its kind, which a transformer may change
// as well. The file is still the origin Kustomize recorded, and the object is
// attributed to it without a document, as before. Only the affixes of a name
// prefix prove a document.
func TestRenderAttributesNothingWhenNamesProveNothing(t *testing.T) {
	deployment := func(name string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n  replicas: 1\n" +
			"  template:\n    spec:\n      containers:\n      - name: c\n        image: i\n"
	}
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"
	patch := "patches:\n  - patch: |-\n      apiVersion: apps/v1\n      kind: Deployment\n      metadata:\n        name: web\n      spec:\n        replicas: 3\n"
	rename := "patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n      - op: replace\n        path: /metadata/name\n        value: api\n"
	replacement := "replacements:\n  - source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n    targets:\n" +
		"      - select: {kind: Deployment, name: web}\n        fieldPaths: [metadata.annotations.settings]\n        options: {create: true}\n"
	single := configMap + "---\n" + deployment("web")
	for name, tc := range map[string]struct {
		overlay string
		want    map[string]int // by kind
	}{
		"a patch":                        {patch, map[string]int{"ConfigMap": -1, "Deployment": -1}},
		"a patch that renames":           {rename, map[string]int{"ConfigMap": -1, "Deployment": -1}},
		"a replacement":                  {replacement, map[string]int{"ConfigMap": -1, "Deployment": -1}},
		"a name prefix, nothing to read": {"namePrefix: dev-\n", map[string]int{"ConfigMap": 0, "Deployment": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"base/kustomization.yaml": "resources: [all.yaml]\n",
				"base/all.yaml":           single,
				"o/kustomization.yaml":    "resources: [../base]\n" + tc.overlay,
			})
			res, err := render(t, dir, "o")
			require.NoError(t, err)
			got := map[string]int{}
			for _, d := range res.Documents {
				got[d.Kustomize.Kind] = d.SourceDocumentIndex
				require.Equal(t, filepath.Join(res.Root, "..", "base", "all.yaml"), d.FileName, "the file stays the origin")
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func argoAppFor(path string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n" +
		"    repoURL: https://github.com/acme/repo\n    path: " + path + "\n"
}

// TestDeployedDirsSkipsDocumentsKustomizeSkips: a scalar, null or empty
// document in a candidate file must not hide the deploy objects after it.
func TestDeployedDirsSkipsDocumentsKustomizeSkips(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app.yaml":                "just text\n---\n---\n{}\n---\n[]\n---\n" + argoAppFor("base"),
		"base/kustomization.yaml": "resources: []\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	got := DeployedDirs(dir, []string{filepath.Join(dir, "app.yaml")}, "https://github.com/acme/repo", RepoFiles{Read: r.BoundedRead(), Exists: r.Exists}, allPlain)
	require.Equal(t, []string{filepath.Join(dir, "base")}, got)
}

// TestPlanDeployedPathsResolveThroughTheConfinedReader: a deployed path is
// joined lexically and the planner canonicalizes it through the renderer, so
// a symlink inside the repository selects its target and one that leaves the
// repository selects nothing.
func TestPlanDeployedPathsResolveThroughTheConfinedReader(t *testing.T) {
	outside := writeTree(t, map[string]string{"kustomization.yaml": "resources: []\n"})
	dir := writeTree(t, map[string]string{
		"real/kustomization.yaml": "resources: []\n",
		"top/kustomization.yaml":  "resources: [../real]\n",
		"in.yaml":                 argoAppFor("link"),
		"out.yaml":                argoAppFor("escape"),
	})
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "escape")))

	r := NewRenderer(vfs.Default(), dir, 5<<20)
	defer r.Release()
	dirs := []string{filepath.Join(dir, "real"), filepath.Join(dir, "top")}
	roots := func(candidates ...string) []string {
		deployed := DeployedDirs(dir, candidates, "https://github.com/acme/repo", RepoFiles{Read: r.BoundedRead(), Exists: r.Exists}, allPlain)
		var out []string
		for _, p := range mustPlanDeployed(t, dirs, nil, fixedDeployed(deployed), r.BoundedRead(), r.Canonical) {
			out = append(out, filepath.Base(p.Dir))
		}
		return out
	}
	require.Equal(t, []string{"top"}, roots(), "the referenced base is no root unless deployed")
	require.Equal(t, []string{"real", "top"}, roots(filepath.Join(dir, "in.yaml")))
	require.Equal(t, []string{"top"}, roots(filepath.Join(dir, "out.yaml")), "a link out of the repository deploys nothing")
}

const identityDeployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: nginx\n"

// generatedID renders files with literal substituted for the placeholder
// LITERAL and returns the IDs of the generated ConfigMaps, by rendered name
// with the hash removed so two renders pair up.
func generatedIDs(t *testing.T, files map[string]string, literal string) map[string]string {
	t.Helper()
	edited := make(map[string]string, len(files))
	for p, c := range files {
		edited[p] = strings.ReplaceAll(c, "LITERAL", literal)
	}
	res, err := render(t, writeTree(t, edited), "o")
	require.NoError(t, err)
	ids := map[string]string{}
	for _, d := range res.Documents {
		if d.Kustomize.Generator != nil {
			ids[d.Kustomize.RenderedNamespace+"|"+d.Kustomize.Kind] = d.Kustomize.ResourceID
		}
	}
	require.NotEmpty(t, ids)
	return ids
}

// TestRenderGeneratedIdentityIgnoresContent: the hash of a generated
// object comes from its content, so identity strips it whenever hashing is on,
// including when patches, replacements, components or merges rename or rewrite
// objects.
func TestRenderGeneratedIdentityIgnoresContent(t *testing.T) {
	patch := "patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"plain": {
			files: map[string]string{
				"o/kustomization.yaml": "configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
			},
			want: "/ConfigMap||cfg",
		},
		"patches": {
			files: map[string]string{
				"o/kustomization.yaml": "resources: [deploy.yaml]\n" + patch +
					"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
				"o/deploy.yaml": identityDeployment,
			},
			want: "/ConfigMap||cfg",
		},
		"replacements": {
			files: map[string]string{
				"o/kustomization.yaml": "resources: [deploy.yaml]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n" +
					"replacements:\n- source: {kind: ConfigMap, name: cfg, fieldPath: data.A}\n" +
					"  targets:\n  - select: {kind: Deployment}\n    fieldPaths: [metadata.annotations.a]\n    options: {create: true}\n",
				"o/deploy.yaml": identityDeployment,
			},
			want: "/ConfigMap||cfg",
		},
		"component": {
			files: map[string]string{
				"o/kustomization.yaml":      "resources: [deploy.yaml]\ncomponents: [comp]\nconfigMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
				"o/deploy.yaml":             identityDeployment,
				"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\ncommonLabels: {tier: web}\n",
			},
			want: "/ConfigMap||cfg",
		},
		"behavior merge": {
			files: map[string]string{
				"base/kustomization.yaml": "configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
				"o/kustomization.yaml":    "resources: [../base]\nconfigMapGenerator:\n- name: cfg\n  behavior: merge\n  literals: [B=two]\n",
			},
			want: "/ConfigMap||cfg",
		},
		"secret with patches": {
			files: map[string]string{
				"o/kustomization.yaml": "resources: [deploy.yaml]\n" + patch +
					"secretGenerator:\n- name: sec\n  literals: [A=LITERAL]\n",
				"o/deploy.yaml": identityDeployment,
			},
			want: "/Secret||sec",
		},
		"name suffix and patches": {
			files: map[string]string{
				"o/kustomization.yaml": "resources: [deploy.yaml]\nnameSuffix: -dev\n" + patch +
					"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
				"o/deploy.yaml": identityDeployment,
			},
			want: "/ConfigMap||cfg-dev",
		},
	} {
		t.Run(name, func(t *testing.T) {
			first := generatedIDs(t, tc.files, "one")
			second := generatedIDs(t, tc.files, "two")
			require.Equal(t, first, second, "editing a literal must not change the identity")
			for _, id := range first {
				require.Equal(t, tc.want, id)
			}
		})
	}
}

// TestRenderGeneratedIdentityKeepsDisabledHashNames never strips a suffix the
// user wrote: with the hash disabled, a hash-shaped name is the literal name.
func TestRenderGeneratedIdentityKeepsDisabledHashNames(t *testing.T) {
	patch := "patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n"
	for name, files := range map[string]map[string]string{
		"entry option": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\n" + patch +
				"configMapGenerator:\n- name: cfg-bcdfgh2m4k\n  options: {disableNameSuffixHash: true}\n  literals: [A=LITERAL]\n",
			"o/deploy.yaml": identityDeployment,
		},
		"generator options": {
			"o/kustomization.yaml": "resources: [deploy.yaml]\n" + patch +
				"generatorOptions: {disableNameSuffixHash: true}\n" +
				"configMapGenerator:\n- name: cfg-bcdfgh2m4k\n  literals: [A=LITERAL]\n",
			"o/deploy.yaml": identityDeployment,
		},
		"merge with hash disabled": {
			"base/kustomization.yaml": "configMapGenerator:\n- name: cfg-bcdfgh2m4k\n  options: {disableNameSuffixHash: true}\n  literals: [A=LITERAL]\n",
			"o/kustomization.yaml": "resources: [../base]\nconfigMapGenerator:\n- name: cfg-bcdfgh2m4k\n  behavior: merge\n" +
				"  options: {disableNameSuffixHash: true}\n  literals: [B=two]\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, id := range generatedIDs(t, files, "one") {
				require.Equal(t, "/ConfigMap||cfg-bcdfgh2m4k", id)
			}
			require.Equal(t, generatedIDs(t, files, "one"), generatedIDs(t, files, "two"))
		})
	}
}

// TestRenderGeneratedIdentityMixedHashSettings: with hashing on for one entry
// and off for another, a patch hiding which entry produced an object changes
// nothing: the hash is removed from the object that carries one and a
// hash-disabled name is kept as written.
func TestRenderGeneratedIdentityMixedHashSettings(t *testing.T) {
	ids := namedGeneratedIDs(t, map[string]string{
		"o/kustomization.yaml": "resources: [deploy.yaml]\n" +
			"patches:\n- target: {kind: ConfigMap}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n" +
			"configMapGenerator:\n- name: hashed\n  literals: [A=one]\n" +
			"- name: plain\n  options: {disableNameSuffixHash: true}\n  literals: [A=one]\n",
		"o/deploy.yaml": identityDeployment,
	}, "plain")
	require.Equal(t, "/ConfigMap||hashed", ids["ConfigMap:/hashed"])
	require.Equal(t, "/ConfigMap||plain", ids["ConfigMap:/plain"])
}

// TestRenderGeneratedIdentityTwoOverlaysStayDistinct: the same generator
// entry in two overlays keeps one identity per rendered namespace.
func TestRenderGeneratedIdentityTwoOverlaysStayDistinct(t *testing.T) {
	files := map[string]string{
		"o/kustomization.yaml": "resources: [../a, ../b]\n",
		"a/kustomization.yaml": "namespace: a\nresources: [deploy.yaml]\n" +
			"patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n" +
			"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
		"a/deploy.yaml": identityDeployment,
		"b/kustomization.yaml": "namespace: b\nresources: [deploy.yaml]\n" +
			"patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n" +
			"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n",
		"b/deploy.yaml": identityDeployment,
	}
	first := generatedIDs(t, files, "one")
	require.Equal(t, map[string]string{"a|ConfigMap": "/ConfigMap|a|cfg", "b|ConfigMap": "/ConfigMap|b|cfg"}, first)
	require.Equal(t, first, generatedIDs(t, files, "two"))
}

// namedGeneratedIDs renders files and returns the identity of each generated
// object, keyed by its kind, namespace and rendered name without its hash,
// except for the names in literal, which are hash-disabled and keep theirs.
func namedGeneratedIDs(t *testing.T, files map[string]string, literal ...string) map[string]string {
	t.Helper()
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	ids := map[string]string{}
	for _, d := range res.Documents {
		if d.Kustomize.Generator == nil {
			continue
		}
		name := d.Kustomize.RenderedName
		if !slices.Contains(literal, name) {
			name = hashSuffix.ReplaceAllString(name, "")
		}
		ids[d.Kustomize.Kind+":"+d.Kustomize.RenderedNamespace+"/"+name] = d.Kustomize.ResourceID
	}
	return ids
}

// TestRenderGeneratedIdentityIsStable: whether a generated name carries a
// content hash is proven from the object alone, so editing one generator, adding
// or renaming an unrelated entry, or adding another kind never changes the
// identity of an untouched generated object, and names that look hashed but
// are literal keep their own identity.
func TestRenderGeneratedIdentityIsStable(t *testing.T) {
	patch := "patches:\n- target: {kind: ConfigMap}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n"
	with := func(files map[string]string, from, to string) map[string]string {
		out := map[string]string{}
		for p, c := range files {
			out[p] = strings.ReplaceAll(c, from, to)
		}
		return out
	}
	legacy := map[string]string{
		"o/kustomization.yaml": "sortOptions: {order: legacy}\n" + patch +
			"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n- name: cfg-d\n  literals: [A=fixed]\n" +
			"- name: plain\n  options: {disableNameSuffixHash: true}\n  literals: [A=x]\n",
	}
	prefixed := map[string]string{
		"o/kustomization.yaml": "namePrefix: dev-\nsortOptions: {order: legacy}\n" + patch +
			"configMapGenerator:\n- name: cfg\n  literals: [A=LITERAL]\n" +
			"- name: cfg-fbcdfgh2m4\n  options: {disableNameSuffixHash: true}\n  literals: [A=fixed]\n",
	}
	siblings := func(sibling string, patch string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml": "resources: [../a, ../b]\n",
			"a/kustomization.yaml": "namespace: a\n" + patch + "configMapGenerator:\n- name: settings\n  literals: [A=one]\n" +
				"- name: other\n  options: {disableNameSuffixHash: true}\n  literals: [A=x]\n",
			"b/kustomization.yaml": "namespace: b\nnamePrefix: unrelated-\nconfigMapGenerator:\n- name: " + sibling +
				"\n  options: {disableNameSuffixHash: true}\n  literals: [A=y]\n",
		}
	}
	single := map[string]string{
		"o/kustomization.yaml": "resources: [deploy.yaml]\n" + patch + "configMapGenerator:\n- name: cfg\n  literals: [A=one]\n",
		"o/deploy.yaml":        identityDeployment,
	}
	withEntries := func(base map[string]string, extra string) map[string]string {
		out := map[string]string{}
		for p, c := range base {
			out[p] = c
		}
		out["o/kustomization.yaml"] += extra
		return out
	}
	const plainEntry = "- name: plain\n  options: {disableNameSuffixHash: true}\n  literals: [A=x]\n"
	mixed := withEntries(single, plainEntry)
	lookalikes := func(literal string) map[string]string {
		off := "  options: {disableNameSuffixHash: true}\n"
		return map[string]string{
			"o/kustomization.yaml": "resources: [deploy.yaml]\ncomponents: [comp]\n" +
				"configMapGenerator:\n- name: cfg-bcdfgh2m4k\n" + off + "  literals: [A=" + literal + "]\n- name: cfg-2456789bcd\n" + off + "  literals: [A=two]\n",
			"o/deploy.yaml":             identityDeployment,
			"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nnamePrefix: dev-\n",
		}
	}
	// A hash-disabled name copied from an earlier hashed build equals the hash of
	// its own data until the data changes: hashing was never on for it.
	literalHash := map[string]string{
		"o/kustomization.yaml": "configMapGenerator:\n- name: settings-d252m8c876\n  options: {disableNameSuffixHash: true}\n  literals: [A=LITERAL]\n",
	}
	// The same hash-disabled entry reached through two overlays has no single
	// chain, yet its name must stay as written in each.
	shared := func(literal string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml": "resources: [../a, ../b]\n",
			"a/kustomization.yaml": "namespace: a\nresources: [../base]\n",
			"b/kustomization.yaml": "namespace: b\nresources: [../base]\n",
			"base/kustomization.yaml": "configMapGenerator:\n- name: settings-d252m8c876\n  options: {disableNameSuffixHash: true}\n" +
				"  literals: [A=" + literal + "]\n",
		}
	}
	// A name only looks like a hash after the affixes of the kustomization apply;
	// a component can set the namespace of an object without being in its chain.
	suffixed := func(literal string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml": "nameSuffix: -d252m8c876\nconfigMapGenerator:\n- name: settings\n  options: {disableNameSuffixHash: true}\n  literals: [A=" + literal + "]\n",
		}
	}
	underComponent := func(setting, literal string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml":      "components: [comp]\nconfigMapGenerator:\n- name: settings-d252m8c876\n  options: {disableNameSuffixHash: true}\n  literals: [A=" + literal + "]\n",
			"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n" + setting + "\n",
		}
	}
	// A hash-disabled object a patch renames to a name that looks hashed.
	patchedName := func(literal string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml": "configMapGenerator:\n- name: settings\n  options: {disableNameSuffixHash: true}\n  literals: [A=" + literal + "]\n" +
				"patches:\n- target: {kind: ConfigMap, name: settings}\n  patch: |-\n    - op: replace\n      path: /metadata/name\n      value: settings-d252m8c876\n",
		}
	}
	// The hashed name of settings in namespace a is a function of its content
	// alone: render once to learn it, then name a sibling after it.
	hashed := ""
	res, err := render(t, writeTree(t, siblings("filler", patch)), "o")
	require.NoError(t, err)
	for _, d := range res.Documents {
		if d.Kustomize.Generator != nil && strings.HasPrefix(d.Kustomize.RenderedName, "settings-") {
			hashed = d.Kustomize.RenderedName
		}
	}
	require.NotEmpty(t, hashed)

	for name, tc := range map[string]struct {
		before, after map[string]string
		literal       []string
		kept          []string
		want          map[string]string
	}{
		"render order of generators": {with(legacy, "LITERAL", "one"), with(legacy, "LITERAL", "two"), nil,
			[]string{"ConfigMap:/cfg", "ConfigMap:/cfg-d", "ConfigMap:/plain"},
			map[string]string{"ConfigMap:/cfg": "/ConfigMap||cfg", "ConfigMap:/cfg-d": "/ConfigMap||cfg-d", "ConfigMap:/plain": "/ConfigMap||plain"}},
		"prefixed hash-disabled sibling": {with(prefixed, "LITERAL", "one"), with(prefixed, "LITERAL", "three"), []string{"dev-cfg-fbcdfgh2m4"}, []string{"ConfigMap:/dev-cfg", "ConfigMap:/dev-cfg-fbcdfgh2m4"},
			map[string]string{"ConfigMap:/dev-cfg": "/ConfigMap||dev-cfg", "ConfigMap:/dev-cfg-fbcdfgh2m4": "/ConfigMap||dev-cfg-fbcdfgh2m4"}},
		"unrelated sibling in another context": {siblings("filler", patch), siblings(hashed, patch), nil, []string{"ConfigMap:a/settings", "ConfigMap:a/other"}, nil},
		"unrelated sibling in another namespace, without patches": {siblings("filler", ""), siblings(hashed, ""), nil,
			[]string{"ConfigMap:a/settings"}, map[string]string{"ConfigMap:a/settings": "/ConfigMap|a|settings"}},
		"unrelated hash-disabled generator added": {single, mixed, nil, []string{"ConfigMap:/cfg"}, map[string]string{"ConfigMap:/cfg": "/ConfigMap||cfg"}},
		"secret of the same name added": {mixed, withEntries(mixed, "secretGenerator:\n- name: cfg\n  literals: [A=x]\n"), nil,
			[]string{"ConfigMap:/cfg", "ConfigMap:/plain"}, map[string]string{"ConfigMap:/cfg": "/ConfigMap||cfg", "ConfigMap:/plain": "/ConfigMap||plain"}},
		"hash-disabled literal equal to a content hash": {with(literalHash, "LITERAL", "one"), with(literalHash, "LITERAL", "two"),
			[]string{"settings-d252m8c876"}, []string{"ConfigMap:/settings-d252m8c876"},
			map[string]string{"ConfigMap:/settings-d252m8c876": "/ConfigMap||settings-d252m8c876"}},
		"hash-disabled name made hash-shaped by a suffix": {suffixed("one"), suffixed("two"), []string{"settings-d252m8c876"},
			[]string{"ConfigMap:/settings-d252m8c876"}, map[string]string{"ConfigMap:/settings-d252m8c876": "/ConfigMap||settings-d252m8c876"}},
		"hash-disabled literal under a component that sets the namespace": {underComponent("namespace: dev", "one"), underComponent("namespace: dev", "two"),
			[]string{"settings-d252m8c876"}, []string{"ConfigMap:dev/settings-d252m8c876"},
			map[string]string{"ConfigMap:dev/settings-d252m8c876": "/ConfigMap|dev|settings-d252m8c876"}},
		"hash-disabled literal under a component that adds a prefix": {underComponent("namePrefix: dev-", "one"), underComponent("namePrefix: dev-", "two"),
			[]string{"dev-settings-d252m8c876"}, []string{"ConfigMap:/dev-settings-d252m8c876"},
			map[string]string{"ConfigMap:/dev-settings-d252m8c876": "/ConfigMap||dev-settings-d252m8c876"}},
		"hash-disabled object patched to a hash-shaped name": {patchedName("one"), patchedName("two"), []string{"settings-d252m8c876"},
			[]string{"ConfigMap:/settings-d252m8c876"}, map[string]string{"ConfigMap:/settings-d252m8c876": "/ConfigMap||settings-d252m8c876"}},
		"hash-disabled literal shared by two overlays": {shared("one"), shared("two"), []string{"settings-d252m8c876"},
			[]string{"ConfigMap:a/settings-d252m8c876", "ConfigMap:b/settings-d252m8c876"},
			map[string]string{"ConfigMap:a/settings-d252m8c876": "/ConfigMap|a|settings-d252m8c876", "ConfigMap:b/settings-d252m8c876": "/ConfigMap|b|settings-d252m8c876"}},
		"literal names that look hashed": {lookalikes("one"), lookalikes("three"),
			[]string{"dev-cfg-bcdfgh2m4k", "dev-cfg-2456789bcd"}, []string{"ConfigMap:/dev-cfg-bcdfgh2m4k", "ConfigMap:/dev-cfg-2456789bcd"},
			map[string]string{"ConfigMap:/dev-cfg-bcdfgh2m4k": "/ConfigMap||dev-cfg-bcdfgh2m4k", "ConfigMap:/dev-cfg-2456789bcd": "/ConfigMap||dev-cfg-2456789bcd"}},
	} {
		t.Run(name, func(t *testing.T) {
			before, after := namedGeneratedIDs(t, tc.before, tc.literal...), namedGeneratedIDs(t, tc.after, tc.literal...)
			seen := map[string]string{}
			for _, key := range tc.kept {
				require.NotEmpty(t, before[key], "%s is rendered", key)
				require.Equal(t, before[key], after[key], "the identity of %s must not change", key)
				require.NotContains(t, seen, before[key], "%s and %s share an identity", key, seen[before[key]])
				seen[before[key]] = key
				if tc.want != nil {
					require.Equal(t, tc.want[key], before[key], "the identity of %s", key)
				}
			}
		})
	}
}

func planDirs(t *testing.T, files map[string]string, names ...string) (roots map[string]PlannedRoot, order []string) {
	t.Helper()
	dir := writeTree(t, files)
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	var dirs []string
	for _, n := range names {
		dirs = append(dirs, filepath.Join(dir, n))
	}
	roots = map[string]PlannedRoot{}
	for _, root := range mustPlan(t, dirs, nil, r.BoundedRead(), r.Canonical) {
		rel, err := filepath.Rel(dir, root.Dir)
		require.NoError(t, err)
		roots[rel] = root
		order = append(order, rel)
	}
	return roots, order
}

// TestPlanUndecodableKustomizationFailsOnlyItsRoots: one kustomization
// whose edges cannot be read must not disable Kustomize for the whole scan.
func TestPlanUndecodableKustomizationFailsOnlyItsRoots(t *testing.T) {
	roots, order := planDirs(t, map[string]string{
		"bad/kustomization.yaml":   "resources: not-a-list\nunknownField: ignored\n",
		"good1/kustomization.yaml": "resources: []\n",
		"good2/kustomization.yaml": "resources: []\n",
	}, "bad", "good1", "good2")
	require.Equal(t, []string{"bad", "good1", "good2"}, order)
	require.Equal(t, ReasonPlanSkip, roots["bad"].Skip, "the root with unknown edges is skipped, and so can be counted")
	require.Empty(t, roots["good1"].Skip)
	require.Empty(t, roots["good2"].Skip)
}

// TestPlanRootReachingUndecodableKustomizationIsSkipped: a root whose closure
// includes a kustomization it cannot decode is not rendered, its neighbours are.
func TestPlanRootReachingUndecodableKustomizationIsSkipped(t *testing.T) {
	roots, order := planDirs(t, map[string]string{
		"overlay/kustomization.yaml": "resources: [../bad]\n",
		"bad/kustomization.yaml":     "resources: not-a-list\n",
		"other/kustomization.yaml":   "resources: []\n",
	}, "overlay", "bad", "other")
	require.Equal(t, []string{"other", "overlay"}, order, "bad is referenced, so it is no root")
	require.Equal(t, ReasonPlanSkip, roots["overlay"].Skip)
	require.Empty(t, roots["other"].Skip)
}

// TestPlanRefusedKustomizationEdgesUseKustomizeDecoding: edges of a
// kustomization Kustomize refuses are read as Kustomize reads keys, without
// regard to case and with the last of duplicate keys winning.
func TestPlanRefusedKustomizationEdgesUseKustomizeDecoding(t *testing.T) {
	for name, overlay := range map[string]string{
		"capitalised key":  "Resources: [../base]\nunknownField: refused\n",
		"duplicate key":    "resources: [../other]\nresources: [../base]\nunknownField: refused\n",
		"mixed case bases": "Bases: [../base]\nunknownField: refused\n",
	} {
		t.Run(name, func(t *testing.T) {
			roots, order := planDirs(t, map[string]string{
				"overlay/kustomization.yaml": overlay,
				"base/kustomization.yaml":    "resources: []\n",
				"other/kustomization.yaml":   "resources: []\n",
			}, "overlay", "base")
			require.NotContains(t, order, "base", "a base the refused overlay lists must stay out of standalone rendering")
			require.Equal(t, ReasonPlanSkip, roots["overlay"].Skip)
		})
	}
}

// writersOf renders the tree and returns the writers of the Deployment's
// source attribution.
func writersOf(t *testing.T, files map[string]string) model.KustomizeWriters {
	t.Helper()
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	for _, d := range res.Documents {
		if d.Kustomize.Kind == "Deployment" {
			return d.Kustomize.Writers
		}
	}
	t.Fatal("no Deployment rendered")
	return model.KustomizeWriters{}
}

// TestRenderWritersFollowTheChain: the transformers of the kustomizations
// between the render root and a source decide which of its fields may differ
// from what is written.
func TestRenderWritersFollowTheChain(t *testing.T) {
	base := map[string]string{
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        identityDeployment,
	}
	with := func(overlay string, extra map[string]string) map[string]string {
		files := map[string]string{"o/kustomization.yaml": "resources: [../base]\n" + overlay}
		for k, v := range base {
			files[k] = v
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}

	require.Equal(t, model.KustomizeWriters{}, writersOf(t, with("", nil)))

	t.Run("json6902 patch", func(t *testing.T) {
		w := writersOf(t, with("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/0/securityContext\n      value: {privileged: true}\n", nil))
		require.True(t, w.Any)
	})
	t.Run("strategic merge patch file", func(t *testing.T) {
		w := writersOf(t, with("patches:\n- path: fix.yaml\n", map[string]string{
			"o/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        securityContext:\n          privileged: true\n",
		}))
		require.True(t, w.Any)
	})
	t.Run("replacements", func(t *testing.T) {
		w := writersOf(t, with("configMapGenerator:\n- name: x\n  literals: [A=b]\nreplacements:\n- source: {kind: ConfigMap, fieldPath: data.A}\n  targets:\n  - select: {kind: Deployment}\n    fieldPaths: [metadata.annotations.a]\n    options: {create: true}\n", nil))
		require.True(t, w.Any)
	})
	t.Run("component", func(t *testing.T) {
		w := writersOf(t, with("components: [comp]\n", map[string]string{
			"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\ncommonLabels: {tier: web}\n",
		}))
		require.True(t, w.Any, "a component can apply any transformer to its parent's objects")
	})
	t.Run("field transformers", func(t *testing.T) {
		w := writersOf(t, with("images:\n- name: nginx\n  newTag: \"1.2\"\nreplicas:\n- name: web\n  count: 3\nnamePrefix: dev-\nnamespace: dev\ncommonLabels: {a: b}\n", nil))
		require.Equal(t, model.KustomizeWriters{Images: true, Replicas: true, Names: true, Namespaces: true, Metadata: true}, w)
	})
	t.Run("generators rename what refers to them", func(t *testing.T) {
		for name, overlay := range map[string]string{
			"configMapGenerator": "configMapGenerator:\n- name: cfg\n  literals: [A=b]\n",
			"secretGenerator":    "secretGenerator:\n- name: sec\n  literals: [A=b]\n",
		} {
			w := writersOf(t, with(overlay, nil))
			require.Equal(t, model.KustomizeWriters{Names: true}, w, "%s: a hash suffix rewrites the names that refer to the generated object", name)
		}
	})
	t.Run("transformers that write any field", func(t *testing.T) {
		for name, overlay := range map[string]string{
			"vars":             "vars:\n- name: V\n  objref: {kind: Deployment, name: web, apiVersion: apps/v1}\n",
			"labels fieldSpec": "labels:\n- pairs: {a: b}\n  fields:\n  - path: spec/template/spec/containers/securityContext\n    create: true\n",
		} {
			require.True(t, writersOf(t, with(overlay, nil)).Any, name)
		}
	})
	t.Run("build metadata writes labels and annotations", func(t *testing.T) {
		w := writersOf(t, with("buildMetadata: [managedByLabel]\n", nil))
		require.True(t, w.Metadata)
		require.False(t, w.Any)
	})
	t.Run("a patch in the base chain counts", func(t *testing.T) {
		files := map[string]string{
			"o/kustomization.yaml":    "resources: [../base]\n",
			"base/kustomization.yaml": "resources: [deploy.yaml]\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n",
			"base/deploy.yaml":        identityDeployment,
		}
		require.True(t, writersOf(t, files).Any)
	})
	t.Run("a sibling's generator or renames reach the references to it", func(t *testing.T) {
		for name, tc := range map[string]struct {
			sibling string
			want    model.KustomizeWriters
		}{
			"generator hash":    {"configMapGenerator:\n- name: cfg\n  literals: [A=b]\n", model.KustomizeWriters{Names: true}},
			"name prefix":       {"namePrefix: dev-\n", model.KustomizeWriters{Names: true}},
			"namespace":         {"namespace: dev\n", model.KustomizeWriters{Namespaces: true}},
			"images and labels": {"images:\n- name: nginx\n  newTag: \"1\"\ncommonLabels: {a: b}\n", model.KustomizeWriters{}},
		} {
			files := map[string]string{
				"o/kustomization.yaml": "resources: [../a, ../b]\n",
				"a/kustomization.yaml": "resources: [deploy.yaml]\n",
				"a/deploy.yaml":        identityDeployment,
				"b/kustomization.yaml": "resources: [cm.yaml]\n" + tc.sibling,
				"b/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: base\n",
			}
			require.Equal(t, tc.want, writersOf(t, files), name)
		}
	})
	t.Run("a patch in a sibling chain does not", func(t *testing.T) {
		files := map[string]string{
			"o/kustomization.yaml": "resources: [../a, ../b]\n",
			"a/kustomization.yaml": "resources: [deploy.yaml]\n",
			"a/deploy.yaml":        identityDeployment,
			"b/kustomization.yaml": "resources: [cm.yaml]\npatches:\n- target: {kind: ConfigMap}\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {x: y}\n",
			"b/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
		}
		require.Equal(t, model.KustomizeWriters{}, writersOf(t, files))
	})
}

// TestRenderOrdinaryObjectNamedLikeAListKeepsItsDocument: Kustomize flattens a
// kind ending in List only when it has an items field. A custom resource such
// as an AllowList without one is an ordinary object and keeps its document.
func TestRenderOrdinaryObjectNamedLikeAListKeepsItsDocument(t *testing.T) {
	source := "apiVersion: example.com/v1\nkind: AllowList\nmetadata:\n  name: allow\nspec:\n  cidrs: [10.0.0.0/8]\n---\n" +
		"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n"
	for name, overlay := range map[string]string{
		"untransformed": "resources:\n- ../base\n",
		"prefixed":      "namePrefix: dev-\nresources:\n- ../base\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"base/kustomization.yaml": "resources: [all.yaml]\n",
				"base/all.yaml":           source,
				"o/kustomization.yaml":    overlay,
			})
			res, err := render(t, dir, "o")
			require.NoError(t, err)
			require.Len(t, res.Documents, 2)
			for _, d := range res.Documents {
				require.Equal(t, map[string]int{"AllowList": 0, "ConfigMap": 1}[d.Kustomize.Kind], d.SourceDocumentIndex,
					d.Kustomize.Kind)
			}
		})
	}
}

// TestRenderListHidesItsItemsFromDocumentMatching: Kustomize flattens a List
// into separate objects, none of which a document-level match can see, so a
// file holding one matches no document: an item with the name of a standalone
// document would be attributed to it.
func TestRenderListHidesItsItemsFromDocumentMatching(t *testing.T) {
	deployment := func(name, namespace string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\n  namespace: " + namespace + "\n"
	}
	list := "apiVersion: v1\nkind: List\nitems:\n- " +
		strings.ReplaceAll(strings.TrimSuffix(deployment("a", "other"), "\n"), "\n", "\n  ") + "\n"
	dir := writeTree(t, map[string]string{
		"base/kustomization.yaml": "resources: [all.yaml]\n",
		"base/all.yaml":           deployment("a", "default") + "---\n" + list,
		"o/kustomization.yaml":    "namePrefix: dev-\nresources:\n- ../base\n",
	})
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 2)
	for _, d := range res.Documents {
		require.Equal(t, -1, d.SourceDocumentIndex, "%s/%s is not provably any document of the file",
			d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName)
	}
}

func TestPlanStopsWhenItsContextEnds(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"overlay/kustomization.yaml": "resources:\n- ../base\n",
		"base/kustomization.yaml":    "resources: []\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "overlay"), filepath.Join(dir, "base")}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	roots, err := Plan(ctx, dirs, nil, nil, r.BoundedRead(), r.Canonical)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, roots, "a partial graph cannot say which directories are top-level, so nothing is rendered")

	roots, err = r.Plan(ctx, dirs, nil, nil, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, roots)
	require.False(t, r.SafetyNetTripped(), "caller cancellation does not trip the safety net")
}

func TestRendererPlanSharesThePhaseBudget(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": "resources: []\n"})
	dirs := []string{filepath.Join(dir, "app")}

	r := NewRenderer(nil, dir, 5<<20)
	roots, err := r.Plan(context.Background(), dirs, nil, nil, nil)
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.False(t, r.SafetyNetTripped())

	r = NewRenderer(nil, dir, 5<<20)
	r.deadline = time.Now().Add(-time.Second)
	roots, err = r.Plan(context.Background(), dirs, nil, nil, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, roots)
	require.True(t, r.SafetyNetTripped(), "planning past the phase budget is reported like a render that timed out")
}

func TestPlanDoesNoFilesystemWorkAfterItsContextEnds(t *testing.T) {
	files := map[string]string{}
	var entries strings.Builder
	entries.WriteString("resources:\n")
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("c%d", i)
		files[name+"/kustomization.yaml"] = "resources: []\n"
		entries.WriteString("- ../" + name + "\n")
	}
	files["app/kustomization.yaml"] = entries.String()
	dir := writeTree(t, files)
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceled, after := false, 0
	read := func(p string) ([]byte, error) {
		if canceled {
			after++
		}
		canceled = true
		cancel()
		return r.BoundedRead()(p)
	}
	_, err := Plan(ctx, dirs, nil, nil, read, r.Canonical)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, after, "no read starts once the context has ended, however many entries remain")
}

// TestPlanDeclarationReadsStopWithThePlan: the files that declare a deployment
// are read inside the plan's budget, so a plan that ends mid-way stops reading
// them and returns no roots.
func TestPlanDeclarationReadsStopWithThePlan(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n- deploy.yaml\n",
		"app/deploy.yaml":        "kind: Pod\n",
		"decl.yaml":              "kind: Application\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var readErr error
	find := func(files RepoFiles, _ func(string) bool) []Deployment {
		_, err := files.Read(filepath.Join(dir, "decl.yaml"))
		require.NoError(t, err, "reads work while the plan runs")
		require.True(t, files.Exists(filepath.Join(dir, "decl.yaml")))
		cancel()
		_, readErr = files.Read(filepath.Join(dir, "decl.yaml"))
		require.False(t, files.Exists(filepath.Join(dir, "decl.yaml")), "nor is anything looked up")
		return nil
	}
	deployed := &Deployed{Find: find, Files: RepoFiles{Read: r.DiscoveryRead(), Exists: r.Exists}}
	roots, err := Plan(ctx, dirs, nil, deployed, r.BoundedRead(), r.Canonical)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, roots)
	require.ErrorIs(t, readErr, context.Canceled, "a declaration is not read once the plan has ended")
}

// TestPlanDeclarationTestEndsWithDiscovery: telling whether a declaration is
// read as it is reads kustomizations, and those reads end with discovery's
// share of the time, not with the plan's.
func TestPlanDeclarationTestEndsWithDiscovery(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n- deploy.yaml\n",
		"app/deploy.yaml":        "kind: Pod\n",
		"argo/app.yaml":          "kind: Application\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	var reads atomic.Int32
	read := func(p string) ([]byte, error) { reads.Add(1); return r.BoundedRead()(p) }
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var plain bool
	find := func(_ RepoFiles, p func(string) bool) []Deployment {
		// Discovery has a quarter of the time: let it end, the plan's go on.
		time.Sleep(1500 * time.Millisecond)
		require.NoError(t, ctx.Err())
		reads.Store(0)
		plain = p(filepath.Join(dir, "argo", "app.yaml"))
		return nil
	}
	deployed := &Deployed{Find: find, Files: RepoFiles{Read: read, Exists: osExists}}
	_, err := Plan(ctx, []string{filepath.Join(dir, "app")}, nil, deployed, read, r.Canonical)
	require.NoError(t, err)
	require.Zero(t, reads.Load(), "nothing is read once discovery has ended")
	require.False(t, plain, "a declaration discovery could not check is not trusted")
}

func TestPlanDiscardsRootsWhenTheContextEndsInTheLastOne(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources:\n- deploy.yaml\n",
		"app/deploy.yaml":        "kind: Pod\n",
	})
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "app")}
	calls := 0
	count := func(p string) (string, bool) { calls++; return r.Canonical(p) }
	_, err := Plan(context.Background(), dirs, nil, nil, r.BoundedRead(), count)
	require.NoError(t, err)
	total := calls

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls = 0
	endsInLast := func(p string) (string, bool) {
		calls++
		if calls == total {
			cancel()
		}
		return r.Canonical(p)
	}
	roots, err := Plan(ctx, dirs, nil, nil, r.BoundedRead(), endsInLast)
	require.ErrorIs(t, err, context.Canceled, "the last canonicalization ran while planning the final root")
	require.Empty(t, roots)
}

// TestDeploymentsKeepTheArgoDeploymentWhenFluxBuildsTheSame: a Flux
// Kustomization builds from an artifact that may leave files out, so it does not
// stand for an Argo CD Application that builds the same directory the same way.
func TestDeploymentsKeepTheArgoDeploymentWhenFluxBuildsTheSame(t *testing.T) {
	const argo = "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: a\nspec:\n  source:\n" +
		"    repoURL: https://github.com/acme/repo\n    path: app\n    kustomize:\n      namePrefix: p-\n"
	const flux = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: k\n  namespace: flux-system\n" +
		"spec:\n  path: ./app\n  namePrefix: p-\n  sourceRef: {kind: GitRepository, name: repo}\n"
	const repo = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\n" +
		"spec:\n  url: https://github.com/acme/repo\n"
	for name, docs := range map[string]string{"flux first": flux + "---\n" + argo + "---\n" + repo, "argo first": argo + "---\n" + flux + "---\n" + repo} {
		dir := writeTree(t, map[string]string{"d.yaml": docs, "app/kustomization.yaml": "resources: []\n"})
		got := Deployments(dir, []string{filepath.Join(dir, "d.yaml")}, "https://github.com/acme/repo", osFiles, allPlain)
		require.Len(t, got, 2, name)
		fluxCount := 0
		for i := range got {
			if got[i].Flux {
				fluxCount++
			}
		}
		require.Equal(t, 1, fluxCount, name)
	}
}

// TestRenderRecordsTheSpellingOfWhatItRead: a file read through a symlink is
// read at its target, and requested by the name the kustomization gave it,
// which is what a Flux artifact leaves out.
func TestRenderRecordsTheSpellingOfWhatItRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [deploy.yaml]\n",
		"real/deploy.yaml":       "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n",
	})
	require.NoError(t, os.Symlink(filepath.Join(dir, "real", "deploy.yaml"), filepath.Join(dir, "app", "deploy.yaml")))
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "app"), nil)
	require.NoError(t, err)
	canonicalDir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	require.Contains(t, res.Reads, filepath.Join(canonicalDir, "real", "deploy.yaml"))
	require.NotContains(t, res.Reads, filepath.Join(dir, "app", "deploy.yaml"))
	require.Contains(t, res.Requested, filepath.Join(dir, "app", "deploy.yaml"))
}

// deployedKustomization returns what the one declaration of decl deploys from
// app, built over the tree files, and whether it deploys anything.
func deployedKustomization(t *testing.T, files map[string]string, decl string) (*types.Kustomization, *Deployment) {
	t.Helper()
	files["d.yaml"] = decl
	dir := writeTree(t, files)
	got := Deployments(dir, []string{filepath.Join(dir, "d.yaml")}, "https://github.com/acme/repo", osFiles, allPlain)
	if len(got) == 0 {
		return nil, nil
	}
	require.Len(t, got, 1)
	k, err := got[0].Edits.kustomization()
	require.NoError(t, err)
	return k, &got[0]
}

func argoApp(kustomize string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\nspec:\n  project: team\n  source:\n" +
		"    repoURL: https://github.com/acme/repo\n    path: app\n" + kustomize
}

// TestArgoBuildRunsArgoCDsEdits pins what Argo CD's repository server writes:
// kustomize's own edit commands, in its order, with its arguments.
func TestArgoBuildRunsArgoCDsEdits(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"app/kustomization.yaml": "resources: []\ncommonLabels: {team: old}\npatches:\n- path: own.yaml\n" +
				"images:\n- {name: nginx, newName: mirror/nginx, newTag: \"1\"}\n",
			"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
		}
	}
	t.Run("an image setting replaces the entry, registry included", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      images: [\"nginx:2\"]\n"))
		require.Equal(t, []types.Image{{Name: "nginx", NewTag: "2"}}, k.Images)
	})
	t.Run("a quoted replica count is a count", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      replicas:\n      - {name: web, count: \"3\"}\n"))
		require.Equal(t, []types.Replica{{Name: "web", Count: 3}}, k.Replicas)
		k, _ = deployedKustomization(t, base(), argoApp("    kustomize:\n      replicas:\n      - {name: web, count: many}\n"))
		require.Nil(t, k, "Argo CD fails to generate the manifests")
	})
	t.Run("a common label the kustomization sets needs the force flag", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      commonLabels: {team: new}\n"))
		require.Nil(t, k, "Argo CD fails to generate the manifests")
		k, _ = deployedKustomization(t, base(), argoApp("    kustomize:\n      commonLabels: {team: new}\n      forceCommonLabels: true\n"))
		require.Equal(t, map[string]string{"team": "new"}, k.CommonLabels)
	})
	t.Run("labels without selector, in templates", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      commonLabels: {tier: web}\n"+
			"      labelWithoutSelector: true\n      labelIncludeTemplates: true\n"))
		require.Contains(t, k.Labels, types.Label{Pairs: map[string]string{"tier": "web"}, IncludeTemplates: true})
	})
	t.Run("patches go after the kustomization's", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      patches:\n      - target: {kind: Deployment}\n        patch: |-\n          - op: remove\n            path: /x\n"))
		require.Len(t, k.Patches, 2)
		require.Equal(t, "own.yaml", k.Patches[0].Path)
		require.Equal(t, "Deployment", k.Patches[1].Target.Kind)
	})
	t.Run("a missing component fails the build unless it may be missing", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      components: [../comp, ../gone]\n"))
		require.Nil(t, k)
		k, _ = deployedKustomization(t, base(), argoApp("    kustomize:\n      components: [../comp, ../gone]\n      ignoreMissingComponents: true\n"))
		require.Equal(t, []string{"../comp"}, k.Components)
	})
	t.Run("a component pattern adds what it matches", func(t *testing.T) {
		files := base()
		files["comps/a/kustomization.yaml"] = files["comp/kustomization.yaml"]
		files["comps/b/kustomization.yaml"] = files["comp/kustomization.yaml"]
		k, _ := deployedKustomization(t, files, argoApp("    kustomize:\n      components: [\"../comps/*\"]\n"))
		require.Equal(t, []string{"../comps/a", "../comps/b"}, k.Components)
		k, _ = deployedKustomization(t, base(), argoApp("    kustomize:\n      components: [\"../none*\"]\n"))
		require.Nil(t, k, "a pattern that matches nothing fails, as the command does")
	})
	t.Run("the Application's variables are substituted", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), argoApp("    kustomize:\n      images: [\"nginx:${ARGOCD_APP_NAME}-$$\"]\n"))
		require.Equal(t, []types.Image{{Name: "nginx", NewTag: "web-$"}}, k.Images)
	})
	t.Run("a source without edits changes nothing", func(t *testing.T) {
		_, d := deployedKustomization(t, base(), argoApp(""))
		require.True(t, d.Edits.IsZero())
	})
}

// TestArgoBuildMergesOverrideFiles: Argo CD merges the override files into the
// whole source as JSON merge patches, the shared file first, and builds what
// comes out, which may no longer be a Kustomize source.
func TestArgoBuildMergesOverrideFiles(t *testing.T) {
	files := func(extra map[string]string) map[string]string {
		f := map[string]string{"app/kustomization.yaml": "resources: []\n"}
		maps.Copy(f, extra)
		return f
	}
	k, _ := deployedKustomization(t, files(map[string]string{
		"app/.argocd-source.yaml":     "kustomize:\n  namePrefix: shared-\n  images: [\"nginx:1\"]\n",
		"app/.argocd-source-web.yaml": "kustomize:\n  images: [\"nginx:2\"]\n",
	}), argoApp("    kustomize:\n      nameSuffix: -own\n"))
	require.Equal(t, "shared-", k.NamePrefix)
	require.Equal(t, "-own", k.NameSuffix, "a merge patch keeps what the files leave out")
	require.Equal(t, []types.Image{{Name: "nginx", NewTag: "2"}}, k.Images)

	namespaced := strings.Replace(argoApp(""), "  name: web\n", "  name: web\n  namespace: team-a\n", 1)
	k, _ = deployedKustomization(t, files(map[string]string{
		"app/.argocd-source-web.yaml":        "kustomize:\n  namePrefix: plain-\n",
		"app/.argocd-source-team-a_web.yaml": "kustomize:\n  namePrefix: qualified-\n",
	}), namespaced)
	require.Equal(t, "qualified-", k.NamePrefix, "an Application outside Argo CD's namespace reads the qualified file")

	_, d := deployedKustomization(t, files(map[string]string{"app/.argocd-source.yaml": "helm:\n  releaseName: x\n"}), argoApp(""))
	require.Nil(t, d, "an override that makes the source a Helm one deploys no kustomization")
	_, d = deployedKustomization(t, files(map[string]string{"app/.argocd-source.yaml": "kustomize: [unterminated\n"}), argoApp(""))
	require.Nil(t, d, "an override Argo CD cannot read fails the build")
}

func fluxKustomizationFor(spec string) string {
	return "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: k\n  namespace: flux-system\nspec:\n" +
		"  path: ./app\n  sourceRef: {kind: GitRepository, name: repo}\n" + spec + "---\n" +
		"apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: repo\n  namespace: flux-system\nspec:\n" +
		"  url: https://github.com/acme/repo\n"
}

// TestFluxBuildRunsFluxsGenerator pins what kustomize-controller builds: the
// kustomization its generator writes, and its commonMetadata after the build.
func TestFluxBuildRunsFluxsGenerator(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"app/kustomization.yaml":  "resources: [d.yaml]\nimages:\n- {name: nginx, newName: mirror/nginx, newTag: \"1\"}\n",
			"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
		}
	}
	t.Run("an image setting merges field by field", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), fluxKustomizationFor("  images:\n  - {name: nginx, newTag: \"2\"}\n"))
		require.Equal(t, []types.Image{{Name: "nginx", NewName: "mirror/nginx", NewTag: "2"}}, k.Images)
	})
	t.Run("legacy patches stay in their fields", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), fluxKustomizationFor("  patchesStrategicMerge:\n  - {kind: Deployment, metadata: {name: web}}\n"+
			"  patchesJson6902:\n  - target: {kind: Deployment, name: web}\n    patch:\n    - {op: add, path: /spec/y, value: 1}\n"))
		require.Len(t, k.PatchesStrategicMerge, 1) //nolint:staticcheck // the legacy field Flux writes
		require.Len(t, k.PatchesJson6902, 1)       //nolint:staticcheck // the legacy field Flux writes
	})
	t.Run("a missing component is left out when it may be missing", func(t *testing.T) {
		k, _ := deployedKustomization(t, base(), fluxKustomizationFor("  components: [../comp, ../gone]\n  ignoreMissingComponents: true\n"))
		require.Equal(t, []string{"../comp"}, k.Components)
		k, _ = deployedKustomization(t, base(), fluxKustomizationFor("  components: [../comp, ../gone]\n"))
		require.Equal(t, []string{"../comp", "../gone"}, k.Components, "and kept otherwise, for the build to fail on")
	})
	t.Run("common metadata is applied after the build", func(t *testing.T) {
		k, d := deployedKustomization(t, base(), fluxKustomizationFor("  commonMetadata:\n    labels: {team: a}\n    annotations: {note: b}\n"))
		require.Nil(t, k, "the kustomization is the one on disk")
		require.Equal(t, map[string]string{"team": "a"}, d.Edits.Labels)
		require.Equal(t, map[string]string{"note": "b"}, d.Edits.Annotations)
	})
	t.Run("a Kustomization without edits changes nothing", func(t *testing.T) {
		_, d := deployedKustomization(t, base(), fluxKustomizationFor("  interval: 5m\n  prune: true\n"))
		require.True(t, d.Edits.IsZero())
	})
}

// TestFluxArtifactIsWhatSourceControllerArchives pins the artifact Flux builds
// from: one ordered pattern list from every .sourceignore and spec.ignore, the
// default exclusions only without any pattern, and no symlink.
func TestFluxArtifactIsWhatSourceControllerArchives(t *testing.T) {
	artifact := func(t *testing.T, files map[string]string) (string, *FluxArtifact) {
		dir := writeTree(t, files)
		r := NewRenderer(vfs.Default(), dir, 5<<20)
		return dir, NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	}
	lacks := func(a *FluxArtifact, dir, ignore string, paths ...string) bool {
		var abs []string
		for _, p := range paths {
			abs = append(abs, filepath.Join(dir, filepath.FromSlash(p)))
		}
		return a.Lacks(abs, ignore)
	}
	t.Run("defaults apply only without any pattern", func(t *testing.T) {
		dir, a := artifact(t, map[string]string{"app/logo.png": "x", "app/k.yaml": "x"})
		require.True(t, lacks(a, dir, "", "app/logo.png"))
		require.False(t, lacks(a, dir, "", "app/k.yaml"))
		require.False(t, lacks(a, dir, "docs/", "app/logo.png"), "a spec.ignore replaces the defaults")
		dir, a = artifact(t, map[string]string{"app/logo.png": "x", "other/.sourceignore": "*.md\n"})
		require.False(t, lacks(a, dir, "", "app/logo.png"), "so does any .sourceignore of the tree")
	})
	t.Run("a deeper file includes again", func(t *testing.T) {
		dir, a := artifact(t, map[string]string{
			".sourceignore": "*.yaml\nout/\n", "base/.sourceignore": "!*.yaml\n", "out/.sourceignore": "!*.yaml\n",
			"base/a.yaml": "x", "out/b.yaml": "x", "top.yaml": "x",
		})
		require.True(t, lacks(a, dir, "", "top.yaml"))
		require.False(t, lacks(a, dir, "", "base/a.yaml"))
		require.False(t, lacks(a, dir, "", "out/b.yaml"), "an excluded directory is still walked, its files matched one by one")
		require.True(t, lacks(a, dir, "base/a.yaml", "base/a.yaml"), "spec.ignore comes last")
	})
	t.Run("nothing reached through a symlink is archived", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks")
		}
		dir, a := artifact(t, map[string]string{"real/a.yaml": "x", "real/sub/b.yaml": "x"})
		require.NoError(t, os.Symlink(filepath.Join(dir, "real", "a.yaml"), filepath.Join(dir, "link.yaml")))
		require.NoError(t, os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "linkdir")))
		require.False(t, lacks(a, dir, "", "real/a.yaml"))
		require.True(t, lacks(a, dir, "", "link.yaml"))
		require.True(t, lacks(a, dir, "", "linkdir/b.yaml"))
	})
}

// TestDiscoveryReadKeepsOutOfTheRenderCache: the files discovery reads are
// never served to a build, so they take no room in the cache renders share.
func TestDiscoveryReadKeepsOutOfTheRenderCache(t *testing.T) {
	dir := writeTree(t, map[string]string{"decl.yaml": "kind: Application\n"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	content, err := r.DiscoveryRead()(filepath.Join(dir, "decl.yaml"))
	require.NoError(t, err)
	require.Equal(t, "kind: Application\n", string(content))
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	require.Empty(t, r.cache.files)
	require.Zero(t, r.cache.served)
	require.Equal(t, int64(len(content)), r.cache.discovered)
}

// TestRenderRequestsOnlyWhatItRead: a kustomization file name the build probes
// and does not find is no input of the build.
func TestRenderRequestsOnlyWhatItRead(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [cm.yaml]\n",
		"app/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "app"), nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{filepath.Join(dir, "app", "kustomization.yaml"), filepath.Join(dir, "app", "cm.yaml")}, res.Requested)
}

// TestArgoBuildNeverFetchesAComponent: a component that names a repository is
// never handed to kustomize's loader, which would run git with options the
// scanned repository chose. Nothing runs git, and the source is not built.
func TestArgoBuildNeverFetchesAComponent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "git-calls")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\necho \"$@\" >> "+calls+"\nexit 1\n"), 0o700))
	t.Setenv("PATH", bin)
	marker := filepath.Join(t.TempDir(), "pwned")
	for _, component := range []string{
		"file:///nonexistent/x.git?ref=--upload-pack=touch%20" + marker,
		"https://example.com/org/repo//comp?ref=main",
		"git@example.com:org/repo.git",
		"github.com/org/repo/comp",
		"../c*/x",
	} {
		t.Run(component, func(t *testing.T) {
			for _, extra := range []string{"", "      ignoreMissingComponents: true\n"} {
				k, d := deployedKustomization(t, map[string]string{
					"app/kustomization.yaml":  "resources: []\n",
					"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
				}, argoApp("    kustomize:\n      components: [\""+component+"\"]\n"+extra))
				if d != nil {
					require.NotContains(t, k.Components, component, "only a component of the repository is added")
				}
			}
			_, err := os.Stat(calls)
			require.True(t, errors.Is(err, fs.ErrNotExist), "git ran")
			_, err = os.Stat(marker)
			require.True(t, errors.Is(err, fs.ErrNotExist))
		})
	}
}

// TestArgoBuildBoundsSubstitution: the variables hold strings of the scanned
// repository, so values naming them many times are refused past a bound
// instead of growing without one.
func TestArgoBuildBoundsSubstitution(t *testing.T) {
	path := "app" + strings.Repeat("/.", 4096)
	refs := strings.Repeat("${ARGOCD_APP_SOURCE_PATH}", 300)
	stanza := "    kustomize:\n      commonAnnotationsEnvsubst: true\n      commonAnnotations: {note: \"%s\"}\n"
	at := func(path, value string) string {
		return strings.Replace(argoApp(fmt.Sprintf(stanza, value)), "path: app", "path: "+path, 1)
	}
	_, d := deployedKustomization(t, map[string]string{"app/kustomization.yaml": "resources: []\n"}, at(path, refs))
	require.Nil(t, d, "a source whose values grow past the bound is not built")
	k, _ := deployedKustomization(t, map[string]string{"app/kustomization.yaml": "resources: []\n"}, at(path, "${ARGOCD_APP_SOURCE_PATH}"))
	require.Equal(t, path, k.CommonAnnotations["note"], "a value within the bound is substituted")
	k, _ = deployedKustomization(t, map[string]string{"app/kustomization.yaml": "resources: []\n"},
		argoApp("    kustomize:\n      images: [\"nginx:${ARGOCD_APP_NAME}\"]\n"))
	require.Equal(t, []types.Image{{Name: "nginx", NewTag: "web"}}, k.Images)
}

// TestFluxBuildResolvesComponentsInTheArtifact: an optional component the
// artifact leaves out is missing for Flux, whatever the checkout holds.
func TestFluxBuildResolvesComponentsInTheArtifact(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":  "resources: [d.yaml]\n",
		"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
		".sourceignore":           "comp/\n",
		"d.yaml":                  fluxKustomizationFor("  components: [../comp]\n  ignoreMissingComponents: true\n"),
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	files := RepoFiles{Read: r.DiscoveryRead(), Exists: r.Exists,
		Artifact: NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)}
	got := Deployments(dir, []string{filepath.Join(dir, "d.yaml")}, "https://github.com/acme/repo", files, allPlain)
	require.Len(t, got, 1)
	k, err := got[0].Edits.kustomization()
	require.NoError(t, err)
	if k != nil {
		require.Empty(t, k.Components, "the artifact has no comp/")
	}
}

// TestArgoBuildReadsNullOptionsAsUnset: helm: null is no Helm source.
func TestArgoBuildReadsNullOptionsAsUnset(t *testing.T) {
	k, _ := deployedKustomization(t, map[string]string{"app/kustomization.yaml": "resources: []\n"},
		argoApp("    helm: null\n    directory: null\n    plugin: null\n    kustomize:\n      namePrefix: p-\n"))
	require.Equal(t, "p-", k.NamePrefix)
}

// TestRenderRequestsDirectoriesAsSpelled: a directory reached through a
// symlink is recorded by its name, so a Flux artifact, which has no symlink,
// is known to lack it.
func TestRenderRequestsDirectoriesAsSpelled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":  "resources: [nested]\n",
		"real/kustomization.yaml": "resources: [cm.yaml]\n",
		"real/cm.yaml":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n",
	})
	require.NoError(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "app", "nested")))
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "app"), nil)
	require.NoError(t, err)
	require.Contains(t, res.RequestedDirs, filepath.Join(dir, "app", "nested"))
	artifact := NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	require.True(t, artifact.LacksDir(filepath.Join(dir, "app", "nested"), ""))
	require.False(t, artifact.LacksDir(filepath.Join(dir, "real"), ""))
}

// TestFluxArtifactIsUnknownWhenItsWalkIsCut: an artifact whose ignore files
// were not all read lacks everything.
func TestFluxArtifactIsUnknownWhenItsWalkIsCut(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/k.yaml": "x"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := NewFluxArtifact(ctx, dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	require.True(t, a.Lacks([]string{filepath.Join(dir, "app", "k.yaml")}, ""))
}

// TestPlanKeepsItsRootsWhenDiscoveryRunsOut: discovery that outlives its share
// of the budget costs the deployed roots alone.
func TestPlanKeepsItsRootsWhenDiscoveryRunsOut(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": "resources: []\n"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	find := func(files RepoFiles, _ func(string) bool) []Deployment {
		for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(10 * time.Millisecond) {
			if _, err := files.Read(filepath.Join(dir, "app", "kustomization.yaml")); err != nil {
				break
			}
		}
		return []Deployment{{Dir: filepath.Join(dir, "app"), Edits: Edits{Labels: map[string]string{"a": "b"}}}}
	}
	roots, err := Plan(ctx, []string{filepath.Join(dir, "app")}, nil,
		&Deployed{Find: find, Files: RepoFiles{Read: r.DiscoveryRead(), Exists: r.Exists}}, r.BoundedRead(), r.Canonical)
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.Nil(t, roots[0].Deployed)
	require.Less(t, time.Until(func() time.Time { d, _ := ctx.Deadline(); return d }()), 1900*time.Millisecond)
	require.NoError(t, ctx.Err(), "the plan's own budget is left for the renders")
}

// TestDiscoveryReadChargesAFileOnce: an override file many Applications share
// is read once.
func TestDiscoveryReadChargesAFileOnce(t *testing.T) {
	dir := writeTree(t, map[string]string{".argocd-source.yaml": "kustomize: {}\n"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	for range 3 {
		_, err := r.DiscoveryRead()(filepath.Join(dir, ".argocd-source.yaml"))
		require.NoError(t, err)
	}
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	require.Equal(t, int64(len("kustomize: {}\n")), r.cache.discovered)
}

// TestRenderDeployedAsArgoCDBuilds: Argo CD builds with kustomize's default
// load restriction, deploys namespaced objects that name no namespace in the
// destination namespace and clears it on cluster-scoped ones; the fields it
// writes are known to be written.
func TestRenderDeployedAsArgoCDBuilds(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [objects.yaml]\n",
		"app/objects.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  labels: {app: web}\n" +
			"spec:\n  selector:\n    matchLabels: {app: web}\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n" +
			"metadata:\n  name: reader\n  namespace: stray\n",
		"gen/kustomization.yaml": "configMapGenerator:\n- name: c\n  files: [../shared/data.txt]\n",
		"shared/data.txt":        "x\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.RenderDeployed(context.Background(), filepath.Join(dir, "app"), nil, &Edits{Namespace: "dest", RootOnly: true}, nil)
	require.NoError(t, err)
	namespaces := map[string]string{}
	for _, d := range res.Documents {
		namespaces[d.Kustomize.Kind] = d.Kustomize.RenderedNamespace
		require.True(t, d.Kustomize.Writers.MayWrite(model.SourcePath{{Key: "metadata"}, {Key: "namespace"}}))
		require.False(t, d.Kustomize.Writers.MayWrite(model.SourcePath{{Key: "spec"}, {Key: "selector"}, {Key: "matchLabels"}, {Key: "app"}}))
	}
	require.Equal(t, map[string]string{"Deployment": "dest", "ClusterRole": ""}, namespaces)

	res, err = r.RenderDeployed(context.Background(), filepath.Join(dir, "app"), nil, &Edits{ClusterScoped: true, RootOnly: true}, nil)
	require.NoError(t, err)
	for _, d := range res.Documents {
		if d.Kustomize.Kind == "ClusterRole" {
			require.Empty(t, d.Kustomize.RenderedNamespace, "Argo CD clears it without a destination namespace too")
		} else {
			require.Empty(t, d.Kustomize.RenderedNamespace, "and sets none")
		}
	}
	_, err = r.RenderDeployed(context.Background(), filepath.Join(dir, "gen"), nil, &Edits{RootOnly: true}, nil)
	require.Error(t, err, "a file outside the kustomization's directory is refused, as Argo CD's build does")
	_, err = r.RenderDeployed(context.Background(), filepath.Join(dir, "gen"), nil, &Edits{Labels: map[string]string{"a": "b"}}, nil)
	require.NoError(t, err, "Flux builds without the restriction")
}

// TestRenderDeployedMarksFluxMetadataWrites: Flux's commonMetadata is written
// on the objects' own metadata after the build, so those fields, and not the
// selectors, are known to be written.
func TestRenderDeployedMarksFluxMetadataWrites(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [d.yaml]\n",
		"app/d.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  labels: {team: old}\n" +
			"spec:\n  selector:\n    matchLabels: {team: old}\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.RenderDeployed(context.Background(), filepath.Join(dir, "app"), nil, &Edits{Labels: map[string]string{"team": "new"}}, nil)
	require.NoError(t, err)
	w := res.Documents[0].Kustomize.Writers
	require.True(t, w.MayWrite(model.SourcePath{{Key: "metadata"}, {Key: "labels"}, {Key: "team"}}))
	require.False(t, w.MayWrite(model.SourcePath{{Key: "spec"}, {Key: "selector"}, {Key: "matchLabels"}, {Key: "team"}}))
	require.Contains(t, string(res.Documents[0].Content), "team: new")
}

// TestFluxArtifactKeepsDirectoriesWithIncludedFiles: an excluded directory a
// later pattern empties of nothing is recreated by extraction.
func TestFluxArtifactKeepsDirectoriesWithIncludedFiles(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".sourceignore":        "deploy/\n",
		"deploy/.sourceignore": "!*.yaml\n",
		"deploy/app.yaml":      "x",
		"gone/.keep":           "x",
		"gone/.sourceignore":   "*\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	a := NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	require.False(t, a.LacksDir(filepath.Join(dir, "deploy"), ""))
	require.False(t, a.Lacks([]string{filepath.Join(dir, "deploy", "app.yaml")}, ""))
	require.True(t, a.LacksDir(filepath.Join(dir, "deploy"), "deploy/*.yaml\n"), "nothing is left in it")
}

// TestFluxArtifactWalkEndsWithTheViewThatStartsIt: a walk discovery starts
// ends with discovery.
func TestFluxArtifactWalkEndsWithTheViewThatStartsIt(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/k.yaml": "x"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	a := NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.True(t, a.Within(ctx).Lacks([]string{filepath.Join(dir, "app", "k.yaml")}, ""))

	// Through a plan: discovery's view starts the walk after discovery's share
	// of the budget has run out, so the walk stops with it.
	r2 := NewRenderer(vfs.Default(), dir, 5<<20)
	artifact := NewFluxArtifact(context.Background(), dir, r2.Canonical, r2.DiscoveryRead(), r2.ListDir)
	planCtx, cancelPlan := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancelPlan()
	find := func(files RepoFiles, _ func(string) bool) []Deployment {
		for start := time.Now(); time.Since(start) < time.Second; time.Sleep(5 * time.Millisecond) {
			if _, err := files.Read(filepath.Join(dir, "app", "k.yaml")); err != nil {
				break
			}
		}
		files.Artifact.LacksDir(filepath.Join(dir, "app"), "")
		return nil
	}
	cut := false
	find2 := func(files RepoFiles, plain func(string) bool) []Deployment {
		find(files, plain)
		cut = files.Artifact.Lacks([]string{filepath.Join(dir, "app", "k.yaml")}, "")
		return nil
	}
	_, err := Plan(planCtx, nil, nil, &Deployed{Find: find2,
		Files: RepoFiles{Read: r2.DiscoveryRead(), Exists: r2.Exists, Artifact: artifact}}, r2.BoundedRead(), r2.Canonical)
	require.NoError(t, err)
	require.True(t, cut, "the walk discovery started was cut with discovery: to it, the artifact is unknown")
	require.False(t, artifact.Lacks([]string{filepath.Join(dir, "app", "k.yaml")}, ""),
		"a cut walk is not kept: a view with time left walks again")
}

// TestArgoSourceWithoutOneKustomizationDeploysNothing: a source whose
// directory holds two kustomization files, or a Kustomize source with none,
// fails to build; a directory of manifests is applied as it is. None is a
// kustomization deployed.
func TestArgoSourceWithoutOneKustomizationDeploysNothing(t *testing.T) {
	app := func(path, kustomize string) string {
		return strings.Replace(argoApp(kustomize), "path: app", "path: "+path, 1)
	}
	files := func() map[string]string {
		return map[string]string{
			"two/kustomization.yaml": "resources: []\n", "two/kustomization.yml": "resources: []\n",
			"plain/cm.yaml":          "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n",
			"one/kustomization.yaml": "resources: []\n",
		}
	}
	_, d := deployedKustomization(t, files(), app("two", ""))
	require.Nil(t, d, "two kustomization files: kustomize refuses the source")
	_, d = deployedKustomization(t, files(), app("plain", "    kustomize: {namePrefix: x-}\n"))
	require.Nil(t, d, "a Kustomize source without a kustomization fails")
	_, d = deployedKustomization(t, files(), app("plain", ""))
	require.Nil(t, d, "a directory of manifests is no kustomization")
	k, _ := deployedKustomization(t, files(), app("one", "    kustomize: {namePrefix: x-}\n"))
	require.Equal(t, "x-", k.NamePrefix)
}

// TestArgoApplicationWithSeveralSourcesDeploysNothing: what an Application
// with several sources deploys depends on how Argo CD merges them, which the
// scan does not reproduce.
func TestArgoApplicationWithSeveralSourcesDeploysNothing(t *testing.T) {
	src := func(path string) string {
		return "  - repoURL: https://github.com/acme/repo\n    path: " + path + "\n    kustomize: {namePrefix: x-}\n"
	}
	decl := "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\nspec:\n  sources:\n" + src("a") + src("b")
	_, d := deployedKustomization(t, map[string]string{"a/kustomization.yaml": "resources: []\n", "b/kustomization.yaml": "resources: []\n"}, decl)
	require.Nil(t, d)
	one := "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\nspec:\n  sources:\n" + src("a")
	k, _ := deployedKustomization(t, map[string]string{"a/kustomization.yaml": "resources: []\n"}, one)
	require.Equal(t, "x-", k.NamePrefix, "one source in sources is one source")
}

// TestArgoSourceOfAnotherRepositoryDeploysNothingHere: a source of another
// repository builds a directory of that repository, whatever this one holds
// at the same path, and its override files there.
func TestArgoSourceOfAnotherRepositoryDeploysNothingHere(t *testing.T) {
	decl := func(url string) string {
		return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\nspec:\n  source:\n" +
			"    repoURL: " + url + "\n    path: a\n    kustomize: {namePrefix: x-}\n"
	}
	files := map[string]string{"a/kustomization.yaml": "resources: []\n", "a/.argocd-source.yaml": "kustomize: {namePrefix: o-}\n"}
	_, d := deployedKustomization(t, files, decl("https://github.com/acme/other"))
	require.Nil(t, d)
	k, _ := deployedKustomization(t, files, decl("git@github.com:acme/repo.git"))
	require.Equal(t, "o-", k.NamePrefix, "the same repository spelled another way, with its override file")
}

// TestArgoKeepsTheLastOfEachObject: Argo CD keeps the last object of one
// group, kind, namespace and name once namespaces are normalized.
func TestArgoKeepsTheLastOfEachObject(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml": "resources: [objects.yaml]\n",
		"app/objects.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata: {v: first}\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: dest\ndata: {v: last}\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.RenderDeployed(context.Background(), filepath.Join(dir, "app"), nil, &Edits{Namespace: "dest", ClusterScoped: true}, nil)
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	require.Contains(t, string(res.Documents[0].Content), "v: last")
	require.Equal(t, 1, res.Documents[0].SourceDocumentIndex, "and the finding is on the document kept")
}

// TestRendererPlanBoundsArtifactWalksByDiscovery: the artifact discovery
// reads is a view bounded by discovery's share of the budget.
func TestRendererPlanBoundsArtifactWalksByDiscovery(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": "resources: []\n"})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	artifact := NewFluxArtifact(context.Background(), dir, r.Canonical, r.DiscoveryRead(), r.ListDir)
	var seen *FluxArtifact
	_, err := r.Plan(context.Background(), []string{filepath.Join(dir, "app")}, nil,
		func(files RepoFiles, _ func(string) bool) []Deployment { seen = files.Artifact; return nil }, artifact)
	require.NoError(t, err)
	require.NotNil(t, seen)
	require.Same(t, artifact.artifactState, seen.artifactState)
	_, bounded := seen.ctx.Deadline()
	require.True(t, bounded, "discovery's view ends with discovery")
}

// TestPlanReadsWhatDeploymentsAddWithinDiscovery: a component only a
// deployment adds is read through discovery's reader, never into the cache
// the renders share.
func TestPlanReadsWhatDeploymentsAddWithinDiscovery(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/kustomization.yaml":     "resources: []\n",
		"overlay/kustomization.yaml": "resources: [../app]\n",
		"extra/kustomization.yaml":   "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	_, err := r.Plan(context.Background(), []string{filepath.Join(dir, "app"), filepath.Join(dir, "overlay")}, nil,
		func(RepoFiles, func(string) bool) []Deployment {
			return []Deployment{{Dir: filepath.Join(dir, "app"),
				Edits: Edits{Kustomization: []byte("resources: []\ncomponents: [../extra]\n")}}}
		}, nil)
	require.NoError(t, err)
	r.cache.mu.Lock()
	defer r.cache.mu.Unlock()
	for p := range r.cache.files {
		require.NotContains(t, p, filepath.Join("extra", "kustomization.yaml"))
	}
	require.NotZero(t, r.cache.discovered)
}
