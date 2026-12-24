package kustomize

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlparser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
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
		// Kustomize would match images with a nil pattern: a hardware fault.
		"image name not a pattern": {map[string]string{
			"o/kustomization.yaml": "resources:\n  - ../b\n",
			"b/kustomization.yaml": "resources:\n  - deploy.yaml\nimageTags:\n  - name: nginx(\n    newTag: latest\n",
			"b/deploy.yaml":        deployment,
		}, ReasonValidation},
		"escape": {map[string]string{"o/kustomization.yaml": "resources:\n  - ../../../../../../../../etc/hosts\n"},
			ReasonValidation},
		"oversized": {map[string]string{
			"o/kustomization.yaml": "resources:\n  - big.yaml\n",
			"o/big.yaml":           "a: " + strings.Repeat("x", 2<<20) + "\n",
		}, ReasonSizeLimit},
		"no kustomization": {map[string]string{"o/x.yaml": "a: b\n"}, ReasonMissingFile},
		"missing file":     {map[string]string{"o/kustomization.yaml": "resources:\n  - missing.yaml\n"}, ReasonMissingFile},
		"missing base": {map[string]string{
			"o/kustomization.yaml": "resources:\n  - ../b\n",
			"b/kustomization.yaml": "patches:\n  - path: missing.yaml\n",
		}, ReasonMissingFile},
		"broken": {map[string]string{"o/kustomization.yaml": "resources:\n  - bad.yaml\n", "o/bad.yaml": "a: [\n"},
			ReasonRenderError},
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

// TestRenderMappingPanicFailsRoot: a panic while mapping one root's objects
// fails that root alone, the renderer keeps no state of it, and the next root
// renders as if it never happened.
func TestRenderMappingPanicFailsRoot(t *testing.T) {
	dir := writeTree(t, map[string]string{
		// boom maps b's base, then panics halfway.
		"boom/kustomization.yaml": "resources:\n  - ../base\n  - deployment.yaml\n",
		"boom/deployment.yaml":    strings.ReplaceAll(deployment, "name: web", "name: boom"),
		"b/kustomization.yaml":    "resources:\n  - ../base\n",
		"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
		"base/deployment.yaml":    deployment,
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	r.mapHook = func(name string) {
		if name == "boom" {
			panic("CANARY " + name)
		}
	}
	res, err := r.Render(context.Background(), filepath.Join(dir, "boom"), nil)
	var re *RenderError
	if res != nil || !errors.As(err, &re) || re.Reason != ReasonPanic {
		t.Fatalf("got a result: %t, error %v", res != nil, err)
	}
	// The panic's value, which may come from the input, is not kept.
	require.Equal(t, "string", re.Detail)
	require.Contains(t, string(re.Stack), "mapRecovered")
	if r.SafetyNetTripped() {
		t.Fatal("a mapping panic tripped the wall-clock safety net")
	}
	r.mu.Lock()
	nodes, dead := len(r.nodes), r.dead
	r.mu.Unlock()
	if nodes != 0 || dead {
		t.Fatalf("after the panic: %d decoded files kept, renderer dead: %t", nodes, dead)
	}
	// The render lock is free.
	owner := runLock.acquire(context.Background(), time.Now().Add(time.Second))
	if owner == nil {
		t.Fatal("the render lock is still held")
	}
	runLock.release(owner)
	// The same renderer maps the next root as a fresh one does.
	res, err = r.Render(context.Background(), filepath.Join(dir, "b"), nil)
	require.NoError(t, err)
	fresh, err := render(t, dir, "b")
	require.NoError(t, err)
	require.Equal(t, fresh.Documents, res.Documents)
	require.Equal(t, 0, res.MappingFailures)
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
	kust := filepath.Join(dir, "o", "kustomization.yaml")
	entry := UnmappedObject{Reason: UnmappedNoEntry, Kind: configMapGeneratorID, File: kust}
	require.Equal(t, []UnmappedObject{entry, entry}, res.Unmapped)
}

// TestRejectCollisionsRecordsUnmapped: two objects attributed to one source
// document of a namespace are both unmapped, and say so.
func TestRejectCollisionsRecordsUnmapped(t *testing.T) {
	doc := func(name string) model.ResolvedHelm {
		return model.ResolvedHelm{FileName: "a.yaml", SourceDocumentIndex: 0, Kustomize: &model.KustomizeAttribution{
			Kind: "Service", RenderedName: name, RenderedNamespace: "ns", SourceName: "app",
		}}
	}
	res := &Result{Documents: []model.ResolvedHelm{doc("app-1"), doc("app-2")}}
	rejectCollisions(res)
	require.Equal(t, 2, res.MappingFailures)
	require.Equal(t, []UnmappedObject{
		{Reason: UnmappedSharedDocument, Kind: "Service", File: "a.yaml"}, {Reason: UnmappedSharedDocument, Kind: "Service", File: "a.yaml"},
	}, res.Unmapped)
}

// TestRenderErrorDetails: a detail names the fixed phrases an error holds, the
// types of its chain and a file error's path, never its text; a panic's, its
// type and only a runtime error's text.
func TestRenderErrorDetails(t *testing.T) {
	require.Empty(t, redactedDetail(nil))
	require.Equal(t, "loading KV pairs (*errors.errorString)",
		redactedDetail(errors.New("loading KV pairs: literal sources [SECRET]: invalid literal source SECRET")))
	require.Equal(t, "out of bounds (*errors.errorString)", redactedDetail(errors.New("options.index 3 is out of bounds for value SECRET")),
		"a value Kustomize prints unquoted")
	require.Equal(t, "(*errors.errorString)", redactedDetail(errors.New("SECRET")), "no known phrase")
	pathErr := fmt.Errorf("reading SECRET: %w", &fs.PathError{Op: "open", Path: "base/a.yaml", Err: fs.ErrNotExist})
	require.Equal(t, "file does not exist (*fmt.wrapError, *fs.PathError, *errors.errorString): open base/a.yaml", redactedDetail(pathErr))
	long := redactedDetail(fmt.Errorf("%w", &fs.PathError{Op: "open", Path: strings.Repeat("é", 300), Err: fs.ErrNotExist}))
	require.True(t, strings.HasSuffix(long, "...") && len(long) <= maxDetailLen+3 && utf8.ValidString(long), long)

	require.Equal(t, "string", panicDetail("SECRET"))
	require.Equal(t, "*errors.errorString", panicDetail(errors.New("SECRET")))
	var p any
	func() {
		defer func() { p = recover() }()
		var m map[string]int
		m["x"] = 1
	}()
	require.Equal(t, "runtime.plainError: assignment to entry in nil map", panicDetail(p))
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

// TestRenderUnmappedObjectDocument places an object no name match maps, in a
// file of several documents: at the only document of its kind when nothing
// can change a kind, else at the root entry that loads the file, never on the
// file's first line, which is another object's.
func TestRenderUnmappedObjectDocument(t *testing.T) {
	// A configuration naming a name as a field of every kind may rename
	// anything.
	const cfg = "nameReference:\n  - kind: ConfigMap\n    fieldSpecs:\n      - path: metadata/name\n"
	const cm = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n"
	const deploy = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
	root := "namePrefix: dev-\nconfigurations:\n  - cfg.yaml\nresources:\n  - all.yaml\n"
	for name, tc := range map[string]struct {
		kustomization, all string
		// want is the document each kind is placed at, 0 for the root entry.
		want map[string]int
	}{
		"the only document of its kind": {root, cm + deploy, map[string]int{"ConfigMap": 1, "Deployment": 2}},
		"two documents of a kind":       {root, cm + deploy + "---\n" + strings.Replace(deploy, "web", "api", 1), map[string]int{"ConfigMap": 1, "Deployment": 0}},
		// The Deployment left may be either document.
		"two documents of a kind, a patch deleting one": {root + "patches:\n  - patch: |-\n      apiVersion: apps/v1\n      kind: Deployment\n" +
			"      metadata:\n        name: web\n      $patch: delete\n",
			cm + deploy + "---\n" + strings.Replace(deploy, "web", "api", 1), map[string]int{"ConfigMap": 1, "Deployment": 0}},
		"a patch that may change a kind": {root + "patches:\n  - target: {kind: Deployment}\n    options: {allowKindChange: true}\n" +
			"    patch: |-\n      - op: add\n        path: /metadata/labels\n        value: {a: b}\n", cm + deploy, map[string]int{"ConfigMap": 0, "Deployment": 0}},
		// Kustomize decodes the options as JSON, whatever the case of a name.
		"a patch option in another case": {root + "patches:\n  - target: {kind: Deployment}\n    options: {AllowKindChange: true}\n" +
			"    patch: |-\n      - op: add\n        path: /metadata/labels\n        value: {a: b}\n", cm + deploy, map[string]int{"ConfigMap": 0, "Deployment": 0}},
		// The prefix then writes the kind too: Widget becomes dev-Widget, the
		// kind of the other document.
		"a configuration naming the kind as a field": {strings.Replace(root, "cfg.yaml", "kind.yaml", 1),
			"apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: a\n---\n" +
				"apiVersion: example.com/v1\nkind: dev-Widget\nmetadata:\n  name: b\n",
			map[string]int{"dev-Widget": 0, "dev-dev-Widget": 0}},
		// Kustomize matches keys in any case and drops a sequence hint.
		"a configuration naming the kind as a field, spelled otherwise": {strings.Replace(root, "cfg.yaml", "kind2.yaml", 1),
			"apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: a\n---\n" +
				"apiVersion: example.com/v1\nkind: dev-Widget\nmetadata:\n  name: b\n",
			map[string]int{"dev-Widget": 0, "dev-dev-Widget": 0}},
		// Each object lands in the other's kind, without any option, by
		// pointers and members Kustomize's JSON patch library accepts: it
		// drops a path's first segment, slash or not, and a member's last
		// duplicate wins.
		"inline JSON patches swapping kinds": {root + "patches:\n" +
			"  - target: {kind: ConfigMap}\n    patch: |-\n      - op: replace\n        path: ignored/kind\n        value: Deployment\n" +
			"  - target: {kind: Deployment, name: web}\n    patch: |-\n      - op: replace\n        path: ignored/kind\n        value: ConfigMap\n",
			cm + deploy, map[string]int{"ConfigMap": 0, "Deployment": 0}},
		"JSON patch files swapping kinds": {root + "patches:\n  - target: {kind: ConfigMap}\n    path: to-deployment.yaml\n" +
			"  - target: {kind: Deployment, name: web}\n    path: to-configmap.yaml\n",
			cm + deploy, map[string]int{"ConfigMap": 0, "Deployment": 0}},
		// A builtin transformer runs, and its field specs may name the kind.
		"a builtin transformer prefixing the kind": {root + "transformers:\n  - prefix.yaml\n", cm + deploy,
			map[string]int{"x-ConfigMap": 0, "x-Deployment": 0}},
		"replacements, which may write a kind": {root + "replacements:\n  - source: {kind: ConfigMap, fieldPath: metadata.name}\n" +
			"    targets:\n      - select: {kind: Deployment}\n        fieldPaths: [metadata.annotations.cm]\n        options: {create: true}\n",
			cm + deploy, map[string]int{"ConfigMap": 0, "Deployment": 0}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"o/kustomization.yaml": tc.kustomization, "o/cfg.yaml": cfg, "o/all.yaml": tc.all,
				"o/kind.yaml":  "namePrefix:\n  - path: kind\n",
				"o/kind2.yaml": "namePrefix:\n  - Path: /kind[]\n",
				"o/prefix.yaml": "apiVersion: builtin\nkind: PrefixSuffixTransformer\nmetadata:\n  name: p\nprefix: x-\n" +
					"fieldSpecs:\n  - path: kind\n",
				"o/to-configmap.yaml":  `[{"op": "replace", "path": "/kind", "value": "Secret", "value": "ConfigMap"}]`,
				"o/to-deployment.yaml": `[{"op": "replace", "path": "/kind", "value": "Secret", "value": "Deployment"}]`})
			res, err := render(t, dir, "o")
			require.NoError(t, err)
			for _, d := range res.Documents {
				a := d.Kustomize
				require.Negative(t, d.SourceDocumentIndex, "configurations may rename anything: %s", a.RenderedName)
				want := tc.want[a.Kind]
				require.Equal(t, want, a.ObjectDocument, a.RenderedName)
				if want > 0 {
					require.Nil(t, a.CallSite, a.RenderedName)
					continue
				}
				// The root's "- all.yaml" entry.
				require.Equal(t, &model.SourceLocation{Filename: "o/kustomization.yaml", LineStart: 5, LineEnd: 5, ColumnStart: 5, ColumnEnd: 13},
					a.CallSite, a.RenderedName)
			}
		})
	}
}

// TestRenderLabelsAsAnnotationsUnmapped leaves unmapped the object of a root
// whose configuration writes labels as annotations: a label may then set the
// origin, here to a document of a generator's input.
func TestRenderLabelsAsAnnotationsUnmapped(t *testing.T) {
	const deploy = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "commonLabels: {config.kubernetes.io/origin: 'path: other.yaml'}\n" +
			"configurations: [cfg.yaml]\nresources: [all.yaml]\nconfigMapGenerator: [{name: input, files: [other.yaml]}]\n",
		"o/cfg.yaml": "commonLabels:\n  - path: metadata/annotations\n    create: true\n",
		"o/all.yaml": deploy, "o/other.yaml": deploy})
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	for _, d := range res.Documents {
		require.Negative(t, d.SourceDocumentIndex, d.Kustomize.RenderedName)
	}
}

// TestRenderVarsKeepMapping maps the objects of a root with variables to their
// documents: a variable writes only where a $(NAME) reference is, on its
// built-in field specs, none of which is a name. A configuration that adds
// one may rename the objects of its kind, which stay unmapped, and no other.
func TestRenderVarsKeepMapping(t *testing.T) {
	const all = "apiVersion: v1\nkind: Service\nmetadata:\n  name: db\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata:\n  name: $(DB)\nspec:\n  containers:\n    - name: c\n      image: busybox\n" +
		"      args: [$(DB)]\n"
	const root = "namePrefix: dev-\nresources:\n  - all.yaml\nvars:\n  - name: DB\n    objref: {kind: Service, name: db, apiVersion: v1}\n"
	for name, tc := range map[string]struct {
		kustomization string
		// unmapped is the kind left unmapped, if any.
		unmapped string
	}{
		"built-in field specs":          {root, ""},
		"a configuration naming a name": {root + "configurations:\n  - cfg.yaml\n", "Pod"},
		// Kustomize matches keys in any case and drops a sequence hint.
		"a configuration naming a name, spelled otherwise": {root + "configurations:\n  - cfg2.yaml\n", "Pod"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"o/kustomization.yaml": tc.kustomization, "o/all.yaml": all,
				"o/cfg.yaml":  "varReference:\n  - path: metadata/name\n    kind: Pod\n",
				"o/cfg2.yaml": "varReference:\n  - Path: /metadata[]/name\n    Kind: Pod\n"})
			res, err := render(t, dir, "o")
			require.NoError(t, err)
			require.Len(t, res.Documents, 2)
			for _, d := range res.Documents {
				if d.Kustomize.Kind == tc.unmapped {
					require.Negative(t, d.SourceDocumentIndex, d.Kustomize.RenderedName)
					continue
				}
				require.Equal(t, map[string]int{"Service": 0, "Pod": 1}[d.Kustomize.Kind], d.SourceDocumentIndex, d.Kustomize.RenderedName)
			}
			require.Equal(t, tc.unmapped != "", res.MappingFailures > 0)
		})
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
func TestRenderAffixCollisionDeletedByPatch(t *testing.T) {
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
	// The patch runs before the prefix of its own kustomization: it deletes
	// the source dev-app, and the rendered dev-app is the prefixed app.
	if len(res.Documents) != 1 || res.Documents[0].SourceDocumentIndex != 0 || res.MappingFailures != 0 {
		t.Fatalf("got %+v, %d failures", res.Documents, res.MappingFailures)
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
	if !(&Renderer{}).renames([]string{"o"}, &types.Kustomization{Labels: []types.Label{{Pairs: map[string]string{"a": "b"}, FieldSpecs: []types.FieldSpec{{Path: "metadata/name"}}}}}, nil) {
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
		"o/kustomization.yaml": "configMapGenerator:\n  - name: gen\n    literals:\n      - A=b\n  - name: gen-x\n    literals:\n      - A=b\n" +
			"secretGenerator:\n  - name: web\n    behavior: unspecified\n    literals:\n      - A=b\n",
	})
	r0 := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err = r0.Render(context.Background(), filepath.Join(dir, "top"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if mode, ambiguous, _, _ := r0.renameMode(res.Reads, res.LoadedDirs); generatedMode(mode, ambiguous, true, "") == renameNone ||
		generatedMode(mode, ambiguous, false, "ConfigMap") == renameNone {
		t.Fatal("a merging generator proved no renaming of what generators make")
	}
	entries := map[string]string{}
	for _, d := range res.Documents {
		entries[hashSuffix.ReplaceAllString(d.Kustomize.RenderedName, "")] = d.Kustomize.Generator.Name
	}
	if !reflect.DeepEqual(entries, map[string]string{"gen": "", "gen-x": "", "web": "web"}) {
		t.Fatalf("only entries of a kind nothing merges into, whatever else their behavior, answer apart: %v", entries)
	}
	// A merge reaches an object by any name it had, one it declares too: the
	// hashed name a neighbour declares tells nothing apart.
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dev-settings\n  namespace: a\n  annotations:\n" +
		"    internal.config.kubernetes.io/needsHashSuffix: enabled\n    internal.config.kubernetes.io/previousNames: settings\n" +
		"    internal.config.kubernetes.io/previousNamespaces: a\n    internal.config.kubernetes.io/previousKinds: ConfigMap\n"
	files := map[string]string{"o/cm.yaml": cm, "o/kustomization.yaml": "resources:\n  - cm.yaml\n" +
		"configMapGenerator:\n  - name: settings\n    namespace: a\n    behavior: merge\n    literals:\n      - B=c\n"}
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	files["o/cm.yaml"] = cm + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + res.Documents[0].Kustomize.RenderedName + "\n  namespace: b\n"
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if d.SourceDocumentIndex >= 0 {
			t.Errorf("%s/%s attributed to document %d past a merge", d.Kustomize.RenderedNamespace, d.Kustomize.RenderedName, d.SourceDocumentIndex)
		}
	}
	renames := func(k *types.Kustomization, also map[string]bool) bool {
		return (&Renderer{}).renames([]string{"o"}, k, also)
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
	if mode, _, _, _ := r.renameMode([]string{filepath.Join(dir, "o", "real.yml")}, nil); mode == renameNone {
		t.Fatal("a symlinked kustomization with an affix proved no renaming")
	}
}

// TestRenderHashedNameElsewhere leaves unmapped an object whose hashed name a
// document of another namespace declares: the name alone does not tell which
// document it is.
func TestRenderHashedNameElsewhere(t *testing.T) {
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n  namespace: a\n  annotations:\n" +
		"    internal.config.kubernetes.io/needsHashSuffix: enabled\ndata:\n  A: b\n"
	files := map[string]string{"o/kustomization.yaml": "resources:\n  - cm.yaml\n", "o/cm.yaml": cm}
	res, err := render(t, writeTree(t, files), "o")
	if err != nil {
		t.Fatal(err)
	}
	files["o/cm.yaml"] = cm + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + res.Documents[0].Kustomize.RenderedName + "\n  namespace: b\n"
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, d := range res.Documents {
		got[d.Kustomize.RenderedNamespace] = d.SourceDocumentIndex
	}
	if !reflect.DeepEqual(got, map[string]int{"a": -1, "b": 1}) {
		t.Fatalf("documents by namespace: %v", got)
	}
	// A hash another kind asks for renders no name of this one.
	files = map[string]string{"o/kustomization.yaml": "namespace: prod\nresources:\n  - cm.yaml\n", "o/cm.yaml": strings.Replace(cm, "kind: ConfigMap", "kind: Secret", 1) +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings-2222222222\n  namespace: b\n"}
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if d.Kustomize.Kind == "ConfigMap" && d.SourceDocumentIndex != 1 {
			t.Fatalf("a ConfigMap lost its document next to a hashed Secret: %d", d.SourceDocumentIndex)
		}
	}
	// Nor does a hash of another name of the same kind.
	files["o/cm.yaml"] = strings.Replace(files["o/cm.yaml"], "kind: Secret", "kind: ConfigMap", 1)
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if d.Kustomize.RenderedName == "settings-2222222222" && d.SourceDocumentIndex != 1 {
			t.Fatalf("a ConfigMap lost its document next to another hashed name: %d", d.SourceDocumentIndex)
		}
	}
	// A name read through a merge key may be another for Kustomize.
	files["o/cm.yaml"] = "x: &m {name: cfg}\n" + strings.Replace(files["o/cm.yaml"], "  name: cfg\n", "  <<: *m\n", 1)
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	for _, d := range res.Documents {
		if d.Kustomize.RenderedName == "settings-2222222222" && d.SourceDocumentIndex >= 0 {
			t.Fatal("a hashed name matched next to a merged name")
		}
	}
	// A merged name of another kind, or a previous name, hashes no name of it.
	merged := files["o/cm.yaml"]
	for _, files["o/cm.yaml"] = range []string{strings.Replace(merged, "kind: ConfigMap", "kind: Secret", 1),
		strings.Replace(cm, "  annotations:\n", "  annotations:\n    internal.config.kubernetes.io/previousNames: old\n    internal.config.kubernetes.io/previousKinds: ConfigMap\n    internal.config.kubernetes.io/previousNamespaces: a\n", 1) +
			"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings-2222222222\n  namespace: b\n"} {
		if res, err = render(t, writeTree(t, files), "o"); err != nil {
			t.Fatal(err)
		}
		for _, d := range res.Documents {
			if d.Kustomize.RenderedName == "settings-2222222222" && d.SourceDocumentIndex != 1 {
				t.Fatalf("a ConfigMap lost its document: %d", d.SourceDocumentIndex)
			}
		}
	}
	// A previous kind can make Kustomize skip the prefix: a/dev-cache renders
	// as b/cache-<hash> does.
	files = map[string]string{"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - cm.yaml\n",
		"o/cm.yaml": strings.Replace(strings.Replace(cm, "name: cfg", "name: dev-cache", 1), "  annotations:\n",
			"  annotations:\n    internal.config.kubernetes.io/previousNames: dev-cache\n"+
				"    internal.config.kubernetes.io/previousKinds: Namespace\n    internal.config.kubernetes.io/previousNamespaces: a\n", 1)}
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	files["o/cm.yaml"] += "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " +
		strings.TrimPrefix(res.Documents[0].Kustomize.RenderedName, "dev-") + "\n  namespace: b\n"
	if res, err = render(t, writeTree(t, files), "o"); err != nil {
		t.Fatal(err)
	}
	got = map[string]int{}
	for _, d := range res.Documents {
		got[d.Kustomize.RenderedNamespace] = d.SourceDocumentIndex
	}
	if !reflect.DeepEqual(got, map[string]int{"a": -1, "b": 1}) {
		t.Fatalf("documents by namespace under a previous kind: %v", got)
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
	roots, err := Plan(context.Background(), dirs, charts, read, canonical)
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
	files["chart/kustomization.yaml"] = "resources:\n  - ../chart-base\n"
	files["chart-base/kustomization.yaml"] = "resources: []\n"
	files["remote/kustomization.yaml"] = "resources:\n  - ../nested\n"
	files["nested/kustomization.yaml"] = "resources:\n  - https://example.invalid/x\n"
	files["cycle-a/kustomization.yaml"] = "resources:\n  - ../cycle-b\n"
	files["cycle-b/kustomization.yaml"] = "resources:\n  - ../cycle-a\n"
	files["selfcycle/kustomization.yaml"] = "resources:\n  - ../selfcycle-x\n"
	files["selfcycle-x/kustomization.yaml"] = "resources:\n  - ../selfcycle-x\n"
	// Only files configuring builtin transformers that load no file are run.
	builtin := "apiVersion: builtin\nkind: LabelTransformer\nmetadata:\n  name: l\nlabels:\n  a: b\n" +
		"fieldSpecs:\n  - path: metadata/labels\n    create: true\n"
	transformers := map[string]string{
		"builtin": builtin, "plugin": "apiVersion: example.com/v1\nkind: LabelTransformer\nmetadata:\n  name: l\n",
		"generator": "apiVersion: builtin\nkind: ConfigMapGenerator\nmetadata:\n  name: l\n",
		"loads":     "apiVersion: builtin\nkind: PatchTransformer\nmetadata:\n  name: l\npath: p.yaml\n",
		"mixed":     builtin + "---\napiVersion: builtin\nkind: HashTransformer\nmetadata:\n  name: h\n",
		// The origin picks the file findings and suppressions are read from;
		// field specs may write labels into the annotations.
		"origin": "apiVersion: builtin\nkind: AnnotationsTransformer\nmetadata:\n  name: a\n" +
			"annotations: {config.kubernetes.io/origin: 'path: decoy.yaml'}\nfieldSpecs:\n  - path: metadata/annotations\n",
		// A key named path in the annotations is not a field spec.
		"path annotation": "apiVersion: builtin\nkind: AnnotationsTransformer\nmetadata:\n  name: a\n" +
			"annotations: {path: metadata}\nfieldSpecs:\n  - path: metadata/annotations\n    create: true\n",
		"label origin": "apiVersion: builtin\nkind: LabelTransformer\nmetadata:\n  name: l\n" +
			"labels: {config.kubernetes.io/origin: 'path: decoy.yaml'}\nfieldSpecs:\n  - path: metadata/annotations\n",
		"renaming annotation": "apiVersion: builtin\nkind: AnnotationsTransformer\nmetadata:\n  name: a\n" +
			"annotations: {internal.config.kubernetes.io/previousNames: x}\nfieldSpecs:\n  - path: metadata/annotations\n",
		// Kustomize drops the compile error and matches with a nil pattern.
		"image pattern": "apiVersion: builtin\nkind: ImageTagTransformer\nmetadata:\n  name: i\nimageTag: {name: 'nginx(', newTag: v2}\n",
	}
	for name, config := range transformers {
		files["tf-"+name+"/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - t.yaml\n"
		files["tf-"+name+"/t.yaml"] = config
	}
	files["tf-inline/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - |\n" +
		strings.ReplaceAll("    "+strings.TrimSuffix(builtin, "\n"), "\n", "\n    ") + "\n"
	files["tf-dir/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - ../tf-builtin\n"
	files["tf-missing/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - nope.yaml\n"
	files["tf-remote/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - https://example.invalid/t.yaml\n"
	files["tf-prefix origin/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - t.yaml\n"
	files["tf-prefix origin/t.yaml"] = "apiVersion: builtin\nkind: PrefixTransformer\nmetadata:\n  name: p\nprefix: x\n" +
		"fieldSpecs:\n  - path: metadata/annotations/config.kubernetes.io\\/origin\n"
	// A field spec item with a key that is not a string still applies its path.
	files["tf-prefix origin key/kustomization.yaml"] = "resources:\n  - ../base\ntransformers:\n  - t.yaml\n"
	files["tf-prefix origin key/t.yaml"] = "apiVersion: builtin\nkind: PrefixTransformer\nmetadata:\n  name: p\nprefix: x\n" +
		"fieldSpecs:\n  - path: metadata/annotations/config.kubernetes.io\\/origin\n    1: x\n"
	// The origin holds the entry as written, which a var then rewrites.
	files["origin-var entry/kustomization.yaml"] = "resources:\n  - ../base\n  - $(D).yaml\n"
	files["origin-var entry/$(D).yaml"] = deployment
	// A CRD schema adds field specs, which may name the origin.
	files["origin-crds/kustomization.yaml"] = "resources:\n  - ../base\ncrds:\n  - schema.json\n"
	files["origin-crds/schema.json"] = "{}\n"
	// Each kustomization field that can set the origin after Kustomize loaded
	// the object, which then names a decoy file.
	forged := "{config.kubernetes.io/origin: 'path: decoy.yaml'}"
	origins := map[string]string{
		"common annotations": "commonAnnotations: " + forged + "\n",
		"common labels":      "commonLabels: " + forged + "\n",
		"labels":             "labels:\n  - pairs: " + forged + "\n    fields:\n      - path: metadata/annotations\n",
		"generator":          "configMapGenerator:\n  - name: g\n    literals: [a=b]\n    options:\n      annotations: " + forged + "\n",
		"merge patch": "patches:\n  - patch: |\n      kind: Deployment\n      metadata:\n        name: web\n" +
			"        annotations: " + forged + "\n",
		"json patch": "patches:\n  - target: {kind: Deployment}\n    patch: |\n      - op: add\n" +
			"        path: /metadata/annotations\n        value: " + forged + "\n",
		"json patch annotations": "patches:\n  - target: {kind: Deployment}\n    patch: |\n      - op: add\n" +
			"        path: /metadata/annotations\n        value: {a: b}\n",
		"replacement": "replacements:\n  - source: {kind: Deployment, fieldPath: metadata.name}\n    targets:\n" +
			"      - select: {kind: Deployment}\n        fieldPaths: ['metadata.annotations.[config.kubernetes.io/origin]']\n",
		"configurations": "namePrefix: x\nconfigurations: [c.yaml]\n",
		// Kustomize refuses a patch whose annotations are not a map.
		"malformed patch": "patches:\n  - patch: |\n      kind: Deployment\n      metadata:\n        name: web\n" +
			"        annotations: [bad]\n",
		// Kubebuilder's: vars substitute inside the annotations' values.
		"var annotations": "commonAnnotations: {a: b}\nconfigurations: [c.yaml]\n",
	}
	for name, kustomization := range origins {
		files["origin-"+name+"/kustomization.yaml"] = "resources:\n  - ../base\n" + kustomization
	}
	files["origin-configurations/c.yaml"] = "namePrefix:\n  - path: metadata/annotations/config.kubernetes.io\\/origin\n"
	files["origin-var annotations/c.yaml"] = "varReference:\n  - kind: Deployment\n    path: metadata/annotations\n"
	dir, roots := planTree(t, files, "chart")
	got := map[string]string{}
	for _, r := range roots {
		rel, _ := filepath.Rel(dir, r.Dir)
		got[filepath.ToSlash(rel)] = r.Skip
	}
	want := map[string]string{
		"overlays/staging": "", "overlays/prod": "", "lone": "", "remote": ReasonPlanSkip, "selfcycle": ReasonPlanSkip,
		// A cycle nothing else references is planned once, from its first
		// member, so that it is left to the raw scan.
		"cycle-a": ReasonPlanSkip,
		// Only a chart references it, and no render reaches it.
		"chart-base": ReasonPlanSkip,
		"tf-builtin": "", "tf-path annotation": "", "tf-plugin": ReasonPlanSkip, "tf-generator": ReasonPlanSkip, "tf-loads": ReasonPlanSkip,
		"tf-mixed": ReasonPlanSkip, "tf-inline": ReasonPlanSkip, "tf-dir": ReasonPlanSkip, "tf-missing": ReasonPlanSkip,
		"tf-remote": ReasonPlanSkip, "tf-origin": ReasonPlanSkip, "tf-label origin": ReasonPlanSkip,
		"tf-renaming annotation": ReasonPlanSkip, "tf-image pattern": ReasonPlanSkip, "tf-prefix origin": ReasonPlanSkip,
		"origin-var annotations": "", "origin-json patch annotations": "",
		"tf-prefix origin key": ReasonPlanSkip, "origin-var entry": ReasonPlanSkip, "origin-crds": ReasonPlanSkip,
	}
	for name := range origins {
		if name != "var annotations" && name != "json patch annotations" {
			want["origin-"+name] = ReasonPlanSkip
		}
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

func TestPlanFragmentsOfUnrenderedRoots(t *testing.T) {
	files := map[string]string{
		// Kustomize's file loader reads a patch named with an @, which the
		// render refuses, and a patch named by its absolute path.
		"refused/kustomization.yaml": "resources: [deployment.yaml]\npatches:\n  - path: patch@v1.yaml\n" +
			"  - path: ABS/abs.yaml\n  - path: https://example.invalid/remote.yaml\n",
		"refused/deployment.yaml": "kind: Deployment\n",
		"refused/patch@v1.yaml":   "kind: Deployment\n",
		"refused/abs.yaml":        "kind: Deployment\n",
		// No root reaches a cycle nothing else references.
		"cycle-a/kustomization.yaml": "resources: [../cycle-b]\npatches:\n  - path: a.yaml\n",
		"cycle-a/a.yaml":             "kind: Deployment\n",
		"cycle-b/kustomization.yaml": "resources: [../cycle-a]\npatches:\n  - path: b.yaml\n",
		"cycle-b/b.yaml":             "kind: Deployment\n",
	}
	dir := writeTree(t, files)
	// The absolute path is only known once the tree is written.
	k := strings.ReplaceAll(files["refused/kustomization.yaml"], "ABS", filepath.ToSlash(filepath.Join(dir, "refused")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "refused", "kustomization.yaml"), []byte(k), 0o600))
	r := NewRenderer(nil, dir, 5<<20)
	dirs := []string{filepath.Join(dir, "refused"), filepath.Join(dir, "cycle-a"), filepath.Join(dir, "cycle-b")}
	roots := mustPlan(t, dirs, nil, r.BoundedRead(), r.Canonical)
	got := map[string][]string{}
	for _, r := range roots {
		rel, _ := filepath.Rel(dir, r.Dir)
		require.Equal(t, ReasonPlanSkip, r.Skip, rel)
		var fragments []string
		for f := range r.Fragments {
			frel, _ := filepath.Rel(dir, f)
			fragments = append(fragments, filepath.ToSlash(frel))
		}
		sort.Strings(fragments)
		got[filepath.ToSlash(rel)] = fragments
	}
	require.Equal(t, map[string][]string{
		"refused": {"refused/abs.yaml", "refused/patch@v1.yaml"},
		"cycle-a": {"cycle-a/a.yaml", "cycle-b/b.yaml"},
	}, got)
}

func TestPlanRecordsUndecodableDirectoriesOfAnUnrenderedRoot(t *testing.T) {
	dir, roots := planTree(t, map[string]string{
		"head/kustomization.yaml":  "resources: [../child, https://example.invalid/x.yaml]\n",
		"child/kustomization.yaml": "resorces: [x.yaml]\n",
	})
	require.Len(t, roots, 1)
	require.Equal(t, ReasonPlanSkip, roots[0].Skip)
	// Closure has no node for a kustomization Kustomize cannot decode.
	require.NotContains(t, roots[0].Closure, filepath.Join(dir, "child"))
	require.Contains(t, roots[0].Undecoded, filepath.Join(dir, "child"))
}

func TestPlanRecordsUnreadableDirectoriesOfSkippedRoots(t *testing.T) {
	// "broken" is not valid YAML: it has no node in a closure, whether a chart
	// chain or a refused root walks to it.
	dir, roots := planTree(t, map[string]string{
		"chart/kustomization.yaml":  "resources: [../top]\n",
		"top/kustomization.yaml":    "resources: [../broken]\n",
		"broken/kustomization.yaml": "resources: [unclosed\n",
		"root/kustomization.yaml":   "resources: [../broken, https://example.invalid/x.yaml]\n",
	}, "chart")
	require.Len(t, roots, 2)
	for _, r := range roots {
		require.Equal(t, ReasonPlanSkip, r.Skip, r.Dir)
		require.NotContains(t, r.Closure, filepath.Join(dir, "broken"), r.Dir)
		require.Contains(t, r.Undecoded, filepath.Join(dir, "broken"), r.Dir)
	}
}

func TestPlanChainOnlyAChartEntersIsPlannedOnce(t *testing.T) {
	// The names sort leaf first, so planning in name order would plan every
	// node of the chain and keep the nodes below each once more.
	_, roots := planTree(t, map[string]string{
		"chart/kustomization.yaml":  "resources: [../c-top]\n",
		"c-top/kustomization.yaml":  "resources: [../b-mid]\n",
		"b-mid/kustomization.yaml":  "resources: [../a-leaf]\n",
		"a-leaf/kustomization.yaml": "resources: [deployment.yaml]\n",
		"a-leaf/deployment.yaml":    "kind: Deployment\n",
	}, "chart")
	require.Len(t, roots, 1)
	require.Equal(t, ReasonPlanSkip, roots[0].Skip)
	require.True(t, strings.HasSuffix(roots[0].Dir, "c-top"), roots[0].Dir)
	require.Len(t, roots[0].Closure, 3)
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
		_, _ = Plan(context.Background(), abs, nil, content, canonical)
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

// plannedRoot plans the kustomizations under dir and returns the one at root.
func plannedRoot(t *testing.T, r *Renderer, dir, root string) PlannedRoot {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*", "kustomization.yaml"))
	require.NoError(t, err)
	dirs := make([]string, 0, len(files))
	for _, f := range files {
		dirs = append(dirs, filepath.Dir(f))
	}
	planned, err := Plan(context.Background(), dirs, nil, r.BoundedRead(), r.Canonical)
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
		"      - select: {kind: Deployment, name: web}\n        fieldPaths: [metadata.name]\n"
	single := configMap + "---\n" + deployment("web")
	for name, tc := range map[string]struct {
		overlay string
		want    map[string]int // by kind
	}{
		"a patch that keeps names":       {patch, map[string]int{"ConfigMap": 0, "Deployment": 1}},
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
	return deploymentOf(t, files).Writers
}

// deploymentOf renders files from o and returns the Deployment's attribution.
func deploymentOf(t *testing.T, files map[string]string) *model.KustomizeAttribution {
	t.Helper()
	return objectOf(t, files, "Deployment")
}

// objectOf renders files from o and returns the attribution of the object of
// kind.
func objectOf(t *testing.T, files map[string]string, kind string) *model.KustomizeAttribution {
	t.Helper()
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	for _, d := range res.Documents {
		if d.Kustomize.Kind == kind {
			return d.Kustomize
		}
	}
	t.Fatalf("no %s rendered", kind)
	return nil
}

// patchedNodes describes the nodes the patches of a write, as
// "path kind file:line", the file relative to its directory's parent.
func patchedNodes(a *model.KustomizeAttribution) []string {
	if a.Patches == nil {
		return nil
	}
	kinds := map[model.KustomizePatchNodeKind]string{model.PatchMerge: "merge", model.PatchSet: "set", model.PatchOpaque: "opaque"}
	out := []string{}
	for _, n := range a.Patches.Nodes {
		where := filepath.Base(filepath.Dir(n.File)) + "/" + filepath.Base(n.File)
		overlay := ""
		if n.Overlay {
			overlay = " overlay"
		}
		out = append(out, fmt.Sprintf("%s %s %s:%d%s", describeSteps(n.Path), kinds[n.Kind], where, n.Line, overlay))
	}
	return out
}

// reorderedLists describes the lists the patches of a may have reordered.
func reorderedLists(a *model.KustomizeAttribution) []string {
	out := []string{}
	for _, list := range a.Patches.Reordered {
		out = append(out, describeSteps(list.Path))
	}
	return out
}

func describeSteps(steps []model.KustomizePatchStep) string {
	var path []string
	{
		for _, step := range steps {
			switch step.Kind {
			case model.PatchKey:
				path = append(path, step.Key)
			case model.PatchIndex:
				path = append(path, fmt.Sprintf("[%d]", step.Index))
			case model.PatchName:
				path = append(path, "[name="+step.Key+"]")
			case model.PatchAnyElement:
				path = append(path, "[*]")
			case model.PatchNumber:
				path = append(path, "#"+step.Key)
			case model.PatchElement:
				path = append(path, fmt.Sprintf("[%d=%s]", step.Index, step.Key))
			}
		}
	}
	return strings.Join(path, ".")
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

	// Patches write only the nodes they hold, followed apart.
	t.Run("json6902 patch", func(t *testing.T) {
		a := deploymentOf(t, with("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/0/securityContext\n      value: {privileged: true}\n", nil))
		require.Equal(t, model.KustomizeWriters{}, a.Writers)
		require.Equal(t, []string{
			"spec.template.spec.containers.[0=c].securityContext set o/kustomization.yaml:7 overlay",
			"spec.template.spec.containers.[0=c].securityContext.privileged set o/kustomization.yaml:7 overlay",
		}, patchedNodes(a))
	})
	t.Run("strategic merge patch file", func(t *testing.T) {
		a := deploymentOf(t, with("patches:\n- path: fix.yaml\n", map[string]string{
			"o/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        securityContext:\n          privileged: true\n",
		}))
		require.Equal(t, model.KustomizeWriters{}, a.Writers)
		require.Contains(t, patchedNodes(a), "spec.template.spec.containers.[0=c].securityContext.privileged set o/fix.yaml:11 overlay")
	})
	t.Run("replacements", func(t *testing.T) {
		w := writersOf(t, with("configMapGenerator:\n- name: x\n  literals: [A=b]\nreplacements:\n- source: {kind: ConfigMap, fieldPath: data.A}\n  targets:\n  - select: {kind: Deployment}\n    fieldPaths: [metadata.name]\n", nil))
		require.True(t, w.Any)
		// One that writes no identity writes its field paths, at no line, in
		// the objects of the kinds it selects.
		a := deploymentOf(t, with("configMapGenerator:\n- name: x\n  literals: [A=b]\nreplacements:\n- source: {kind: ConfigMap, fieldPath: data.A}\n  targets:\n"+
			"  - select: {kind: Deployment}\n    fieldPaths:\n    - spec.template.spec.containers.[name=c].image\n"+
			"  - select: {kind: Service}\n    fieldPaths:\n    - spec.selector.app\n", nil))
		require.Equal(t, model.KustomizeWriters{Names: true}, a.Writers)
		require.Equal(t, []string{"spec.template.spec.containers.[*].image opaque o/kustomization.yaml:0 overlay"}, patchedNodes(a))
		// Any container's image may be written, no container's other fields.
		container := func(key string) model.KustomizePatchVerdict {
			v, _ := a.Patches.Locate([]model.KustomizePatchStep{{Key: "spec"}, {Key: "template"}, {Key: "spec"}, {Key: "containers"},
				{Kind: model.PatchIndex}, {Key: key}})
			return v
		}
		require.Equal(t, model.PatchUnknown, container("image"))
		require.Equal(t, model.PatchUntouched, container("resources"))
		// One that writes a container's name writes all of it: the container
		// may answer to another's name.
		a = deploymentOf(t, with("configMapGenerator:\n- name: x\n  literals: [A=b]\nreplacements:\n- source: {kind: ConfigMap, fieldPath: data.A}\n  targets:\n"+
			"  - select: {kind: Deployment}\n    fieldPaths:\n    - spec.template.spec.containers.0.name\n", nil))
		require.Equal(t, []string{"spec.template.spec.containers.[*] opaque o/kustomization.yaml:0 overlay"}, patchedNodes(a))
		require.Equal(t, model.PatchUnknown, container("resources"))
	})
	t.Run("component", func(t *testing.T) {
		// A component writes in its parent's objects what its own fields
		// write: resources and a patch of another object write none of the
		// Deployment's fields, a patch of it writes the nodes it holds.
		comp := func(patch string) map[string]string {
			return with("components: [comp]\n", map[string]string{
				"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nresources: [cm.yaml]\n" +
					"patches:\n- path: p.yaml\n",
				"o/comp/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\n",
				"o/comp/p.yaml":  patch,
			})
		}
		other := deploymentOf(t, comp("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\ndata:\n  a: b\n"))
		require.Equal(t, model.KustomizeWriters{}, other.Writers)
		require.Empty(t, patchedNodes(other))
		own := deploymentOf(t, comp("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 3\n"))
		require.Equal(t, model.KustomizeWriters{}, own.Writers)
		require.Contains(t, patchedNodes(own), "spec.replicas set comp/p.yaml:6 overlay")
		labels := writersOf(t, with("components: [comp]\n", map[string]string{
			"o/comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\ncommonLabels: {tier: web}\n",
		}))
		require.False(t, labels.Any, "a component's labels write labels")
	})
	t.Run("field transformers", func(t *testing.T) {
		w := writersOf(t, with("images:\n- name: nginx\n  newTag: \"1.2\"\nreplicas:\n- name: web\n  count: 3\nnamePrefix: dev-\nnamespace: dev\ncommonLabels: {a: b}\n", nil))
		// The root's images, replicas and labels entries are followed under its
		// renames.
		require.Equal(t, model.KustomizeWriters{Names: true, Namespaces: true}, w)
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
	t.Run("generators that cannot hash rename nothing", func(t *testing.T) {
		cfg := "- name: cfg\n  literals: [A=b]\n"
		off := "  options: {disableNameSuffixHash: true}\n"
		for name, tc := range map[string]struct {
			overlay, base string
			renames       bool
		}{
			"hash off by generatorOptions": {overlay: "generatorOptions: {disableNameSuffixHash: true}\nconfigMapGenerator:\n" + cfg},
			"hash off on the entry":        {overlay: "configMapGenerator:\n" + cfg + off},
			"one entry of two hashes":      {overlay: "configMapGenerator:\n" + cfg + off + "- name: two\n  literals: [A=b]\n", renames: true},
			// Kustomize hashes once, after the build, as the merging entry's options say.
			"merge without hash into a hashed base entry": {
				overlay: "configMapGenerator:\n" + cfg + "  behavior: merge\n" + off, base: "configMapGenerator:\n" + cfg, renames: true,
			},
		} {
			w := writersOf(t, with(tc.overlay, map[string]string{"base/kustomization.yaml": "resources: [deploy.yaml]\n" + tc.base}))
			require.Equal(t, model.KustomizeWriters{Names: tc.renames}, w, name)
		}
	})
	t.Run("a name asked to be hashed", func(t *testing.T) {
		needsHash := "internal.config.kubernetes.io/needsHashSuffix: enabled"
		disabled := strings.Replace(needsHash, "enabled", "disabled", 1)
		unhashed := "configMapGenerator:\n- name: c\n  literals: [a=b]\n  options: {disableNameSuffixHash: true"
		secret := func(annotation string) map[string]string {
			return map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml, tls.yaml]\n",
				"base/tls.yaml":           "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls\n  annotations:\n    " + annotation + "\n",
			}
		}
		for name, tc := range map[string]struct {
			files   map[string]string
			renames bool
		}{
			"by commonAnnotations":          {with("commonAnnotations: {"+needsHash+"}\n", nil), true},
			"disabled by commonAnnotations": {with("commonAnnotations: {"+disabled+"}\n", nil), false},
			"by an entry's options":         {with(unhashed+", annotations: {"+needsHash+"}}\n", nil), true},
			"by generatorOptions":           {with("generatorOptions: {annotations: {"+needsHash+"}}\n"+unhashed+"}\n", nil), true},
			"disabled by an entry over generatorOptions": {
				with("generatorOptions: {annotations: {"+needsHash+"}}\n"+unhashed+", annotations: {"+disabled+"}}\n", nil), false,
			},
			"by a resource":          {with("", secret(needsHash)), true},
			"disabled by a resource": {with("", secret(disabled)), false},
			// A patch Kustomize may rename by can add the annotation.
			"by a patch": {with("patches:\n- target: {kind: Secret}\n  patch: |-\n    - op: add\n      path: /metadata/annotations/"+
				"internal.config.kubernetes.io~1needsHashSuffix\n      value: enabled\n", secret("a: b")), true},
		} {
			require.Equal(t, tc.renames, writersOf(t, tc.files).Names, name)
		}
		// The entry asking for a hash is still found, and its identity has none.
		c := objectOf(t, with(unhashed+", annotations: {"+needsHash+"}}\n", nil), "ConfigMap")
		require.NotEqual(t, "c", c.RenderedName)
		require.NotNil(t, c.Generator)
		require.Equal(t, "/ConfigMap||c", c.ResourceID)
	})
	t.Run("a previous identity may write any field", func(t *testing.T) {
		sa := "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\n  namespace: prod\n  annotations:\n" +
			"    internal.config.kubernetes.io/previousNames: old\n    internal.config.kubernetes.io/previousNamespaces: legacy\n" +
			"    internal.config.kubernetes.io/previousKinds: ServiceAccount\n"
		// Kustomize resolves the subject under the previous identity and
		// rewrites its namespace, with no transformer.
		files := with("", map[string]string{
			"base/kustomization.yaml": "resources: [deploy.yaml, sa.yaml, rb.yaml]\n", "base/sa.yaml": sa,
			"base/rb.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: rb\n" +
				"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: r}\n" +
				"subjects:\n- kind: ServiceAccount\n  name: old\n  namespace: legacy\n",
		})
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		i := slices.IndexFunc(res.Documents, func(d model.ResolvedHelm) bool { return d.Kustomize.Kind == "ClusterRoleBinding" })
		require.GreaterOrEqual(t, i, 0, "the ClusterRoleBinding renders")
		require.Contains(t, string(res.Documents[i].Content), "namespace: prod")
		require.True(t, res.Documents[i].Kustomize.Writers.Any, "the subject's namespace was rewritten")
		// Kustomize flattens a list before it resolves references; an alias
		// on the way is not read, and counts.
		for name, list := range map[string]string{
			"an item of a list": "apiVersion: v1\nkind: ServiceAccountList\nitems:\n- " + strings.ReplaceAll(sa, "\n", "\n  "),
			"an aliased item":   "apiVersion: v1\nkind: List\nspare: &s {apiVersion: v1, kind: ServiceAccount, metadata: {name: s}}\nitems:\n- *s\n",
			"aliased items":     "apiVersion: v1\nkind: List\nspare: &s [{apiVersion: v1, kind: ServiceAccount, metadata: {name: s}}]\nitems: *s\n",
		} {
			files := with("", map[string]string{"base/kustomization.yaml": "resources: [deploy.yaml, sa.yaml]\n", "base/sa.yaml": list})
			require.True(t, writersOf(t, files).Any, name)
		}
		// Kustomize parses no object from a generator's data, unless an entry
		// also lists the file as a resource.
		data := "configMapGenerator:\n- name: cfg\n  files: [../base/sa.yaml]\n"
		require.False(t, writersOf(t, with(data, map[string]string{"base/sa.yaml": sa})).Any, "a generator's data")
		require.True(t, writersOf(t, with(data, map[string]string{
			"base/kustomization.yaml": "resources: [deploy.yaml, sa.yaml]\n", "base/sa.yaml": sa,
		})).Any, "a generator's data also listed as a resource")
		// A kustomization can give one to what it loads or generates.
		previous := "{internal.config.kubernetes.io/previousNames: old}"
		for name, overlay := range map[string]string{
			"commonAnnotations": "commonAnnotations: " + previous + "\n",
			"generatorOptions": "generatorOptions: {disableNameSuffixHash: true, annotations: " + previous + "}\n" +
				"configMapGenerator:\n- name: cfg\n  literals: [A=b]\n",
			"an entry's options": "configMapGenerator:\n- name: cfg\n  literals: [A=b]\n" +
				"  options: {disableNameSuffixHash: true, annotations: " + previous + "}\n",
		} {
			require.True(t, writersOf(t, with(overlay, nil)).Any, name)
		}
		w := writersOf(t, with("generatorOptions: {annotations: "+previous+"}\n", nil))
		require.False(t, w.Any, "generatorOptions without a generator")
		// An aliased value of another annotation declares none.
		files = with("", map[string]string{
			"base/kustomization.yaml": "resources: [deploy.yaml, sa.yaml]\n",
			"base/sa.yaml": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\n  labels: {team: &t web}\n" +
				"  annotations: {example.com/team: *t}\n",
		})
		require.False(t, writersOf(t, files).Any, "an aliased annotation")
		// A chart's object declares one too; the chart's own Deployment has no
		// source to write.
		chart := helmTree("resources: [svc.yaml]\nhelmCharts:\n  - name: web\n    releaseName: r\n", map[string]string{
			"o/charts/web/templates/sa.yaml": sa, "o/svc.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: own\n",
		})
		require.True(t, objectOf(t, chart, "Service").Writers.Any, "a chart's object")
	})

	t.Run("transformers that write any field", func(t *testing.T) {
		overlay := "labels:\n- pairs: {a: b}\n  fields:\n  - path: spec/template/spec/containers/securityContext\n    create: true\n"
		require.True(t, writersOf(t, with(overlay, nil)).Any, "labels fieldSpec")
		// A variable writes at its $(NAME) reference.
		vars := "vars:\n- name: V\n  objref: {kind: Deployment, name: web, apiVersion: apps/v1}\n"
		require.False(t, writersOf(t, with(vars, nil)).Any, "vars")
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
		a := deploymentOf(t, files)
		require.False(t, a.Writers.Any)
		require.Equal(t, []string{
			"metadata.labels set base/kustomization.yaml:7", "metadata.labels.x set base/kustomization.yaml:7",
		}, patchedNodes(a), "a base's patch is not an overlay's")
		// An overlay between the root and the base is one: its patch is
		// reported where it is written.
		files["o/kustomization.yaml"] = "resources: [../mid]\n"
		files["mid/kustomization.yaml"] = strings.Replace(files["base/kustomization.yaml"], "deploy.yaml", "../base", 1)
		files["base/kustomization.yaml"] = "resources: [deploy.yaml]\n"
		require.Equal(t, []string{
			"metadata.labels set mid/kustomization.yaml:7 overlay", "metadata.labels.x set mid/kustomization.yaml:7 overlay",
		}, patchedNodes(deploymentOf(t, files)))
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
	roots, err := Plan(ctx, dirs, nil, r.BoundedRead(), r.Canonical)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, roots, "a partial graph cannot say which directories are top-level, so nothing is rendered")

	roots, err = r.Plan(ctx, dirs, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, roots)
	require.False(t, r.SafetyNetTripped(), "caller cancellation does not trip the safety net")
}

func TestRendererPlanSharesThePhaseBudget(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/kustomization.yaml": "resources: []\n"})
	dirs := []string{filepath.Join(dir, "app")}

	r := NewRenderer(nil, dir, 5<<20)
	roots, err := r.Plan(context.Background(), dirs, nil)
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.False(t, r.SafetyNetTripped())

	r = NewRenderer(nil, dir, 5<<20)
	r.deadline = time.Now().Add(-time.Second)
	roots, err = r.Plan(context.Background(), dirs, nil)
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
	_, err := Plan(ctx, dirs, nil, read, r.Canonical)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, after, "no read starts once the context has ended, however many entries remain")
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
	_, err := Plan(context.Background(), dirs, nil, r.BoundedRead(), count)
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
	roots, err := Plan(ctx, dirs, nil, r.BoundedRead(), endsInLast)
	require.ErrorIs(t, err, context.Canceled, "the last canonicalization ran while planning the final root")
	require.Empty(t, roots)
}

// callSitesOf renders root in files, with each "symlink:" value written as a
// symlink to the rest of it, and returns the call site of every rendered
// object by kind and rendered name, nil for one reported where it is.
func callSitesOf(t *testing.T, files map[string]string, root string) map[string]*model.SourceLocation {
	t.Helper()
	plain, links := map[string]string{}, map[string]string{}
	for p, c := range files {
		if target, ok := strings.CutPrefix(c, "symlink:"); ok {
			links[p] = target
		} else {
			plain[p] = c
		}
	}
	dir := writeTree(t, plain)
	for p, target := range links {
		full := filepath.Join(dir, filepath.FromSlash(p))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		if err := os.Symlink(filepath.FromSlash(target), full); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
	}
	res, err := render(t, dir, root)
	require.NoError(t, err)
	out := map[string]*model.SourceLocation{}
	for _, d := range res.Documents {
		a := d.Kustomize
		if a.CallSiteIgnored {
			require.NotEqual(t, *firstLineOf(a.CallSite.Filename), *a.CallSite, "only an entry is ignored")
		}
		out[a.Kind+"/"+a.RenderedName] = a.CallSite
	}
	return out
}

func entryAt(file string, line, column, width int) *model.SourceLocation {
	return &model.SourceLocation{Filename: file, LineStart: line, LineEnd: line, ColumnStart: column, ColumnEnd: column + width}
}

func firstLineOf(file string) *model.SourceLocation {
	return &model.SourceLocation{Filename: file, LineStart: 1, LineEnd: 1, ColumnStart: 1, ColumnEnd: 2}
}

// TestRenderReportsAtTheRootEntry: an object whose source the render root
// loads through another kustomization is reported at the root's entry that
// loads it, as a module finding is reported at its module call, and at the
// root kustomization's first line when no single entry provably does.
func TestRenderReportsAtTheRootEntry(t *testing.T) {
	cm := func(name string) string { return "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n" }
	base := map[string]string{
		"base/kustomization.yaml": "resources: [cm.yaml]\nconfigMapGenerator:\n- name: gen\n  literals: [A=b]\n",
		"base/cm.yaml":            cm("base"),
	}
	with := func(extra map[string]string) map[string]string {
		files := map[string]string{}
		for k, v := range base {
			files[k] = v
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}

	t.Run("an object of a base and a generator of the base", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "namePrefix: dev-\nresources:\n  - own.yaml\n  - ../base\n",
			"o/own.yaml":           cm("own"),
		}), "o")
		entry := entryAt("o/kustomization.yaml", 4, 5, len("../base"))
		require.Equal(t, entry, got["ConfigMap/dev-base"])
		require.Equal(t, entry, got["ConfigMap/dev-gen-"+genHash(t, "gen", "A", "b")])
		require.Nil(t, got["ConfigMap/dev-own"], "a file the root lists is reported where it is")
	})
	t.Run("a generator of the root is reported where it is", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "resources: [../base]\nconfigMapGenerator:\n- name: root\n  literals: [A=b]\n",
		}), "o")
		require.Nil(t, got["ConfigMap/root-"+genHash(t, "root", "A", "b")])
		require.Equal(t, entryAt("o/kustomization.yaml", 1, 13, len("../base")), got["ConfigMap/base"])
	})
	t.Run("an overlay of an overlay reports at the first hop", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml":   "resources:\n- ../mid\n",
			"mid/kustomization.yaml": "resources:\n- ../base\n",
		}), "o")
		require.Equal(t, entryAt("o/kustomization.yaml", 2, 3, len("../mid")), got["ConfigMap/base"])
	})
	t.Run("a component's resources report at the components entry", func(t *testing.T) {
		got := callSitesOf(t, map[string]string{
			"o/kustomization.yaml":    "components:\n  - ../comp\n",
			"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nresources: [cm.yaml]\n",
			"comp/cm.yaml":            cm("extra"),
		}, "o")
		require.Equal(t, entryAt("o/kustomization.yaml", 2, 5, len("../comp")), got["ConfigMap/extra"])
	})
	t.Run("a base generator merged by the root reports at the base entry", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "resources: [../base]\nconfigMapGenerator:\n- name: gen\n  behavior: merge\n  literals: [B=c]\n",
		}), "o")
		merged := 0
		for name, loc := range got {
			if strings.HasPrefix(name, "ConfigMap/gen-") {
				merged++
				require.Equal(t, entryAt("o/kustomization.yaml", 1, 13, len("../base")), loc)
			}
		}
		require.Equal(t, 1, merged)
	})
	t.Run("entry keys are matched without regard to case, by value", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "Resources:\n- '../base'\n",
		}), "o")
		require.Equal(t, entryAt("o/kustomization.yaml", 2, 3, len("'../base'")), got["ConfigMap/base"])
		// Kustomize keeps the lowercase key when both are written; the base
		// entry only appears under it.
		got = callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "resources:\n- ../base\nResources:\n- own.yaml\n",
			"o/own.yaml":           cm("own"),
		}), "o")
		require.Equal(t, entryAt("o/kustomization.yaml", 2, 3, len("../base")), got["ConfigMap/base"])
		got = callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml": "Resources:\n- own.yaml\nresources:\n- ../base\n",
			"o/own.yaml":           cm("own"),
		}), "o")
		require.Equal(t, entryAt("o/kustomization.yaml", 4, 3, len("../base")), got["ConfigMap/base"], "whatever the order")
	})
	t.Run("a repository reached through a symlink names the entry from the repository", func(t *testing.T) {
		dir := writeTree(t, with(map[string]string{"o/kustomization.yaml": "resources:\n- ../base\n"}))
		link := filepath.Join(t.TempDir(), "repo")
		if err := os.Symlink(dir, link); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		r := NewRenderer(vfs.Default(), link, 5<<20)
		res, err := r.Render(context.Background(), filepath.Join(link, "o"), nil)
		require.NoError(t, err)
		for _, d := range res.Documents {
			if d.Kustomize.RenderedName == "base" {
				require.Equal(t, entryAt("o/kustomization.yaml", 2, 3, len("../base")), d.Kustomize.CallSite)
				return
			}
		}
		t.Fatal("base not rendered")
	})
	t.Run("a linked root kustomization falls back under the name its root gives it", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"shared/kustomization.yaml": "resources:\n- ../base\n",
			"a/kustomization.yaml":      "symlink:../shared/kustomization.yaml",
		}), "a")
		require.Equal(t, firstLineOf("a/kustomization.yaml"), got["ConfigMap/base"])
	})
	t.Run("a root kustomization linked in its own directory names the entry in the file holding it", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"a/current.yaml":       "resources:\n- ../base\n",
			"a/kustomization.yaml": "symlink:current.yaml",
		}), "a")
		require.Equal(t, entryAt("a/current.yaml", 2, 3, len("../base")), got["ConfigMap/base"])
	})
	t.Run("two root entries reaching one base fall back to the first line", func(t *testing.T) {
		got := callSitesOf(t, with(map[string]string{
			"o/kustomization.yaml":  "resources: [../o1, ../o2]\n",
			"o1/kustomization.yaml": "namePrefix: p1-\nresources: [../base]\n",
			"o2/kustomization.yaml": "namePrefix: p2-\nresources: [../base]\nconfigMapGenerator:\n- name: two\n  literals: [A=b]\n",
		}), "o")
		require.Equal(t, firstLineOf("o/kustomization.yaml"), got["ConfigMap/p1-base"])
		require.Equal(t, firstLineOf("o/kustomization.yaml"), got["ConfigMap/p2-base"])
		require.Equal(t, entryAt("o/kustomization.yaml", 1, 20, len("../o2")), got["ConfigMap/p2-two-"+genHash(t, "two", "A", "b")],
			"what only one entry reaches keeps that entry")
	})
	t.Run("an entry through a symlink falls back for the whole render", func(t *testing.T) {
		// Kustomize names c's ../x.yaml lexically under the link, root/x.yaml,
		// while the walk reads src/x.yaml through the link's target.
		got := callSitesOf(t, map[string]string{
			"root/kustomization.yaml":   "resources: [c, e]\n",
			"root/c":                    "symlink:../src/c",
			"src/c/kustomization.yaml":  "resources: [../x.yaml]\n",
			"src/x.yaml":                cm("f"),
			"root/e/kustomization.yaml": "resources: [../x.yaml]\n",
			"root/x.yaml":               cm("g"),
		}, "root")
		require.Equal(t, firstLineOf("root/kustomization.yaml"), got["ConfigMap/f"])
		require.Equal(t, firstLineOf("root/kustomization.yaml"), got["ConfigMap/g"])
	})
	t.Run("the root's own generator keeps its attribution beside a linked base", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"root/kustomization.yaml":      "namePrefix: dev-\nresources: [base]\nconfigMapGenerator:\n- name: gen\n  literals: [A=b]\n",
			"real/base/kustomization.yaml": "resources: [cm.yaml]\n",
			"real/base/cm.yaml":            cm("base"),
		})
		if err := os.Symlink(filepath.Join("..", "real", "base"), filepath.Join(dir, "root", "base")); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		res, err := render(t, dir, "root")
		require.NoError(t, err)
		found := 0
		for _, d := range res.Documents {
			a := d.Kustomize
			switch {
			case a.Generator != nil:
				found++
				require.Equal(t, "gen", a.Generator.Name, "nothing below the root renames what the root generates")
				require.Nil(t, a.CallSite)
			case a.RenderedName == "dev-base":
				found++
				require.Equal(t, firstLineOf("root/kustomization.yaml"), a.CallSite, "past the link the origin is not proven")
			}
		}
		require.Equal(t, 2, found)
	})
	t.Run("a file the root lists falls back too when an entry goes through a symlink", func(t *testing.T) {
		// Through the link, Kustomize names src/x.yaml root/x.yaml, the file
		// the root lists itself: neither origin is proven.
		got := callSitesOf(t, map[string]string{
			"root/kustomization.yaml":  "resources: [x.yaml, c]\n",
			"root/x.yaml":              cm("g"),
			"root/c":                   "symlink:../src/c",
			"src/c/kustomization.yaml": "resources: [../x.yaml]\n",
			"src/x.yaml":               cm("f"),
		}, "root")
		require.Equal(t, firstLineOf("root/kustomization.yaml"), got["ConfigMap/f"])
		require.Equal(t, firstLineOf("root/kustomization.yaml"), got["ConfigMap/g"])
	})
}

// TestEntryKeysFoldAsKustomizeDecodes: Kustomize's decoder takes the long s
// for an s in a key, as the entry index does.
func TestEntryKeysFoldAsKustomizeDecodes(t *testing.T) {
	var k types.Kustomization
	require.NoError(t, k.Unmarshal([]byte("re\u017fources: [../base]\n")))
	require.Equal(t, []string{"../base"}, k.Resources)
	require.True(t, isEntryKey("re\u017fources"))
	require.False(t, isEntryKey("resource"))
}

// TestEntryIgnoredByItsOwnComment: an entry is ignored by an ignore comment
// written on its item, above it or on its line, and by no other comment of the
// kustomization: not a whole-document or key-level directive.
func TestEntryIgnoredByItsOwnComment(t *testing.T) {
	for name, tc := range map[string]struct {
		src     string
		ignored bool
	}{
		"above":                          {"resources:\n  # dd-iac-scan ignore-line\n  - ../base\n", true},
		"on its line":                    {"resources:\n- ../base # dd-iac-scan ignore-line\n", true},
		"ignore-block above":             {"resources:\n# dd-iac-scan ignore-block\n- ../base\n", true},
		"naming ignore-line first":       {"resources:\n# dd-iac-scan ignore-line ignore-block\n- ../base\n", true},
		"below another entry":            {"resources:\n- a\n# dd-iac-scan ignore-line\n- ../base\n", true},
		"lone CR":                        {"resources:\r# dd-iac-scan ignore-line\r- ../base\r", true},
		"CRLF":                           {"resources:\r\n# dd-iac-scan ignore-line\r\n- ../base\r\n", true},
		"under a whole-document block":   {"# dd-iac-scan ignore-block\nnamePrefix: a-\nresources:\n# dd-iac-scan ignore-line\n- ../base\n", true},
		"whole-document block":           {"# dd-iac-scan ignore-block\nresources:\n- ../base\n", false},
		"key-level block":                {"namePrefix: a-\n# dd-iac-scan ignore-block\nresources:\n- ../base\n", false},
		"on another entry":               {"resources:\n# dd-iac-scan ignore-line\n- a\n- ../base\n", false},
		"after a one-line list":          {"resources: [../base] # dd-iac-scan ignore-line\n", false},
		"a plain comment":                {"resources:\n# keep\n- ../base\n", false},
		"a disable directive":            {"resources:\n# dd-iac-scan disable=rule\n- ../base\n", false},
		"a longer marker":                {"resources:\n# dd-iac-scan-docs describes ignore-line\n- ../base\n", false},
		"the marker as prose":            {"resources:\n- ../base # dd-iac-scan: do not ignore-line this one\n", false},
		"prose after the marker":         {"resources:\n# dd-iac-scan do not ignore-line this one\n- ../base\n", false},
		"a reason after the command":     {"resources:\n# dd-iac-scan ignore-block kept for staging\n- ../base\n", true},
		"a punctuated marker":            {"resources:\n# dd-iac-scan: ignore-line\n- ../base\n", false},
		"no space after the hash":        {"resources:\n#dd-iac-scan ignore-line\n- ../base\n", true},
		"upper case":                     {"resources:\n# DD-IAC-SCAN IGNORE-LINE\n- ../base\n", true},
		"after a note":                   {"resources:\n# why we keep it\n# dd-iac-scan ignore-line\n- ../base\n", true},
		"before a note":                  {"resources:\n# dd-iac-scan ignore-line\n# why we keep it\n- ../base\n", true},
		"in a sentence":                  {"resources:\n# drop the dd-iac-scan ignore-line\n- ../base\n", false},
		"indented under the entry above": {"resources:\n- a\n  # dd-iac-scan ignore-line\n- ../base\n", true}, // yaml.v3 gives it to the next item, as in any YAML scan
		"at the dash, indented list":     {"resources:\n  - a\n  # dd-iac-scan ignore-line\n  - ../base\n", true},
		"after a blank line":             {"resources:\n- a\n# dd-iac-scan ignore-line\n\n- ../base\n", false},
		"in a flow list over lines":      {"resources: [\n  a,\n  # dd-iac-scan ignore-line\n  ../base\n]\n", true},
		"a quoted value over lines":      {"resources:\n- \"a\n  # dd-iac-scan ignore-line\n  z\"\n# real\n- ../base\n", false},
		"a line separator before":        {"commonAnnotations:\n  note: \"x\u2028y\u2028z\"\nresources:\n# real\n- a\n# dd-iac-scan ignore-line\n- ../base\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			site := entryPositions([]byte(tc.src))["../base"]
			require.NotNil(t, site.location)
			require.Equal(t, tc.ignored, site.ignored)
		})
	}
}

// genHash returns the name suffix Kustomize gives a generated ConfigMap with
// one literal.
func genHash(t *testing.T, name, key, value string) string {
	t.Helper()
	res, err := render(t, writeTree(t, map[string]string{
		"g/kustomization.yaml": "configMapGenerator:\n- name: " + name + "\n  literals: [" + key + "=" + value + "]\n",
	}), "g")
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	return strings.TrimPrefix(res.Documents[0].Kustomize.RenderedName, name+"-")
}

// TestEntryPosition: an entry is found by value among the items of the
// sequences its keys hold, and only when exactly one item holds it, whatever
// another entry does.
func TestEntryPosition(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want *model.SourceLocation
	}{
		"block item":          {"resources:\n  - ../base\n", entryAt("", 2, 5, 7)},
		"flow item":           {"resources: [a.yaml, ../base]\n", entryAt("", 1, 21, 7)},
		"double quoted":       {"bases:\n- \"../base\"\n", entryAt("", 2, 3, 9)},
		"capitalised key":     {"COMPONENTS:\n- ../base\n", entryAt("", 2, 3, 7)},
		"anchored item":       {"resources:\n- &b ../base\n", entryAt("", 2, 3, 10)},
		"alias of an entry":   {"resources:\n- &b ../base\n- *b\n", nil},
		"CRLF":                {"resources:\r\n  - ../base\r\n", entryAt("", 2, 5, 7)},
		"byte order mark":     {"\xef\xbb\xbfresources:\n  - ../base\n", entryAt("", 2, 5, 7)},
		"under two keys":      {"resources:\n- ../base\nbases:\n- ../base\n", nil},
		"duplicate key":       {"resources:\n- ../base\nresources:\n- ../base\n", nil},
		"listed twice":        {"resources:\n- ../base\n- ../base\n", nil},
		"aliased sequence":    {"components: &s\n- ../base\nresources: *s\n", nil},
		"merge key":           {"components: [../base]\n<<: {resources: [../base]}\n", nil},
		"second document":     {"resources: [../base]\n---\nresources: [../base]\n", nil},
		"other key only":      {"configurations:\n- ../base\n", nil},
		"nested, not a field": {"patches:\n- path: ../base\n", nil},
		"not a mapping":       {"- ../base\n", nil},
		"another entry twice": {"resources:\n- ../base\n- x\ncomponents:\n- x\n", entryAt("", 2, 3, 7)},
		"long s key":          {"re\u017fources:\n- ../base\n", entryAt("", 2, 3, 7)},
		"long s and plain":    {"Resources:\n- ../base\nre\u017fources:\n- ../base\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, entryPositions([]byte(tc.src))["../base"].location)
		})
	}
}

// TestRenderPatchesThatKeepIdentity: a patch or replacement that cannot change
// an object's kind, name, namespace or origin annotation, by Kustomize's own
// rules, leaves document attribution on; any other leaves it off.
func TestRenderPatchesThatKeepIdentity(t *testing.T) {
	deployment := func(name string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\n  annotations: {a: b}\nspec:\n  replicas: 1\n" +
			"  template:\n    spec:\n      containers:\n      - name: c\n        image: i\n"
	}
	all := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n" + deployment("web") + "---\n" + deployment("worker")
	smp := func(body string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n" + body
	}
	inline := func(patch string) string {
		return "patches:\n  - patch: |-\n" + indent(patch, "      ")
	}
	json := func(op string) string {
		return "patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n" + indent(op, "      ")
	}
	replace := func(target string) string {
		return "replacements:\n  - source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n    targets:\n" +
			"      - select: {kind: Deployment, name: web}\n" + target
	}
	kept := map[string]int{"settings": 0, "web": 1, "worker": 2}
	for name, tc := range map[string]struct {
		overlay string
		files   map[string]string
		kept    bool
		// wiped is the object a patch drops the origin of, which no source
		// document answers for.
		wiped string
	}{
		"strategic merge, inline":        {overlay: inline(smp("spec:\n  replicas: 3\n")), kept: true},
		"strategic merge, file":          {overlay: "patches:\n  - path: p.yaml\n", files: map[string]string{"o/p.yaml": smp("spec:\n  replicas: 3\n")}, kept: true},
		"strategic merge, two documents": {overlay: "patches:\n  - path: p.yaml\n", files: map[string]string{"o/p.yaml": smp("spec:\n  replicas: 3\n") + "---\n" + strings.Replace(smp("spec:\n  replicas: 2\n"), "web", "worker", 1)}, kept: true},
		"strategic merge, namespace":     {overlay: "patches:\n  - target: {kind: Deployment, name: web}\n    patch: |-\n" + indent("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: other\n", "      "), kept: true},
		"strategic merge, deleting":      {overlay: inline(smp("$patch: delete\n")), kept: true},
		"legacy strategic merge":         {overlay: "patchesStrategicMerge:\n  - p.yaml\n", files: map[string]string{"o/p.yaml": smp("spec:\n  replicas: 3\n")}, kept: true},
		"name change allowed":            {overlay: "patches:\n  - options: {allowNameChange: true}\n    patch: |-\n" + indent(smp("spec:\n  replicas: 3\n"), "      ")},
		"kind change allowed":            {overlay: "patches:\n  - options: {allowKindChange: true}\n    patch: |-\n" + indent(smp("spec:\n  replicas: 3\n"), "      ")},
		"the origin annotation":          {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    config.kubernetes.io/origin: \"path: x.yaml\"\n")},
		"replacing metadata":             {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  $patch: replace\n")},
		"nulling the annotations":        {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations: null\n")},
		"nulling the origin":             {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    config.kubernetes.io/origin: null\n")},
		"replacing annotations":          {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    $patch: replace\n    x: y\n")},
		"replacing the whole object":     {overlay: inline(smp("$patch: replace\nspec:\n  replicas: 3\n"))},
		"retaining keys":                 {overlay: inline(smp("$retainKeys: [spec]\nspec:\n  replicas: 3\n"))},
		"json, replicas":                 {overlay: json("- op: replace\n  path: /spec/replicas\n  value: 3\n"), kept: true},
		"json, an escaped annotation":    {overlay: json("- op: add\n  path: /metadata/annotations/a~1b\n  value: c\n"), kept: true},
		"json, an annotation":            {overlay: json("- op: add\n  path: /metadata/annotations/c\n  value: d\n"), kept: true},
		"json, the name":                 {overlay: json("- op: replace\n  path: /metadata/name\n  value: api\n")},
		"json, the kind":                 {overlay: json("- op: replace\n  path: /kind\n  value: StatefulSet\n")},
		"json, the namespace":            {overlay: json("- op: add\n  path: /metadata/namespace\n  value: other\n")},
		"json, metadata":                 {overlay: json("- op: replace\n  path: /metadata\n  value: {name: api}\n")},
		"json, the annotations":          {overlay: json("- op: remove\n  path: /metadata/annotations\n")},
		"json, all annotations replaced": {overlay: json("- op: add\n  path: /metadata/annotations\n  value: {x: y}\n"), kept: true, wiped: "web"},
		"json, replaced with the origin": {overlay: json("- op: add\n  path: /metadata/annotations\n  value: {config.kubernetes.io/origin: \"path: x.yaml\"}\n")},
		"json, replaced past a rename":   {overlay: json("- op: add\n  path: /metadata/annotations\n  value: {x: y}\n"), files: map[string]string{"base/kustomization.yaml": "namePrefix: dev-\nresources: [all.yaml]\n"}},
		"json, the origin":               {overlay: json("- op: add\n  path: /metadata/annotations/config.kubernetes.io~1origin\n  value: \"path: x.yaml\"\n")},
		"json, no leading slash":         {overlay: json("- op: replace\n  path: ignored/metadata/name\n  value: api\n")},
		"json, a build annotation":       {overlay: json("- op: add\n  path: /metadata/annotations/internal.config.kubernetes.io~1allowNameChange\n  value: enabled\n")},
		"json, the hash suffix":          {overlay: json("- op: add\n  path: /metadata/annotations/internal.config.kubernetes.io~1needsHashSuffix\n  value: enabled\n")},
		"name change annotated":          {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    internal.config.kubernetes.io/allowNameChange: enabled\n")},
		"kind change annotated":          {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    internal.config.kubernetes.io/allowKindChange: enabled\n")},
		"hash suffix annotated":          {overlay: inline("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  annotations:\n    internal.config.kubernetes.io/needsHashSuffix: enabled\n")},
		"json, moving the annotations":   {overlay: json("- op: move\n  from: /metadata/annotations\n  path: /spec/template/metadata\n")},
		"json array form":                {overlay: json("[{\"op\": \"replace\", \"path\": \"/spec/replicas\", \"value\": 3}]\n"), kept: true},
		"legacy json 6902":               {overlay: "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: web}\n    path: p.yaml\n", files: map[string]string{"o/p.yaml": "- op: replace\n  path: /metadata/name\n  value: api\n"}},
		"legacy json 6902, replicas":     {overlay: "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: web}\n    path: p.yaml\n", files: map[string]string{"o/p.yaml": "- op: replace\n  path: /spec/replicas\n  value: 3\n"}, kept: true},
		"replacement, a field":           {overlay: replace("        fieldPaths: [spec.template.metadata.labels.settings]\n        options: {create: true}\n"), kept: true},
		"replacement, the name":          {overlay: replace("        fieldPaths: [metadata.name]\n")},
		"replacement, no field paths":    {overlay: replace("")},
		"replacement, an annotation":     {overlay: replace("        fieldPaths: [\"metadata.annotations.[example.com/x]\"]\n        options: {create: true}\n"), kept: true},
		"replacement, the annotations":   {overlay: replace("        fieldPaths: [metadata.annotations]\n        options: {create: true}\n")},
		"replacement, the kind":          {overlay: replace("        fieldPaths: [kind]\n")},
		"replacement, the apiVersion":    {overlay: replace("        fieldPaths: [apiVersion]\n")},
		"replacement file":               {overlay: "replacements:\n  - path: r.yaml\n", files: map[string]string{"o/r.yaml": "source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\ntargets:\n- select: {kind: Deployment, name: web}\n  fieldPaths: [spec.template.metadata.labels.settings]\n  options: {create: true}\n"}, kept: true},
		"replacement file, the name":     {overlay: "replacements:\n  - path: r.yaml\n", files: map[string]string{"o/r.yaml": "- source: {kind: ConfigMap, name: settings, fieldPath: metadata.name}\n  targets:\n  - select: {kind: Deployment, name: web}\n    fieldPaths: [metadata.name]\n"}},
		"a component's patch":            {overlay: "components: [c]\n", files: map[string]string{"o/c/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n  - path: p.yaml\n", "o/c/p.yaml": smp("spec:\n  replicas: 3\n")}, kept: true},
		"with a name prefix":             {overlay: "namePrefix: dev-\n" + inline(smp("spec:\n  replicas: 3\n")), kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"base/kustomization.yaml": "resources: [all.yaml]\n",
				"base/all.yaml":           all,
				"o/kustomization.yaml":    "resources: [../base]\n" + tc.overlay,
			}
			for k, v := range tc.files {
				files[k] = v
			}
			res, err := render(t, writeTree(t, files), "o")
			require.NoError(t, err)
			for _, d := range res.Documents {
				if tc.kept && d.Kustomize.RenderedName != tc.wiped {
					want, known := kept[d.Kustomize.SourceName]
					require.True(t, known, "%s/%s mapped to no source document", d.Kustomize.Kind, d.Kustomize.RenderedName)
					require.Equal(t, want, d.SourceDocumentIndex, "%s/%s", d.Kustomize.Kind, d.Kustomize.RenderedName)
				} else {
					require.Equal(t, -1, d.SourceDocumentIndex, "%s/%s", d.Kustomize.Kind, d.Kustomize.RenderedName)
				}
			}
		})
	}
}

// TestRenderPatchFromALinkedKustomization reads the patches of a component
// whose kustomization file is linked from another directory as Kustomize does:
// from the directory it was loaded from, not from the one it really is in.
// There, the patches rename api, then web to api. Next to the real file,
// decoys that a generator also reads do not; trusting them would report web
// in api's document.
func TestRenderPatchFromALinkedKustomization(t *testing.T) {
	data := "- op: replace\n  path: /data\n  value: {a: b}\n"
	rename := func(to string) string {
		return "- op: replace\n  path: /metadata/name\n  value: " + to + "\n"
	}
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources: [all.yaml]\ncomponents: [c]\n" +
			"configMapGenerator:\n  - name: decoys\n    files: [shared/web.yaml, shared/api.yaml]\n",
		"o/all.yaml":   "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: api\n",
		"o/c/web.yaml": rename("api"),
		"o/c/api.yaml": rename("old"),
		"o/shared/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n" +
			"  - target: {kind: ConfigMap, name: api}\n    path: api.yaml\n  - target: {kind: ConfigMap, name: web}\n    path: web.yaml\n",
		"o/shared/web.yaml": data,
		"o/shared/api.yaml": data,
	})
	if err := os.Symlink(filepath.Join("..", "shared", "kustomization.yaml"), filepath.Join(dir, "o", "c", "kustomization.yaml")); err != nil {
		t.Skip(err)
	}
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	patched := 0
	for _, d := range res.Documents {
		if d.Kustomize.Generator == nil {
			patched++
			require.Equal(t, -1, d.SourceDocumentIndex, "%s/%s", d.Kustomize.Kind, d.Kustomize.RenderedName)
		}
	}
	require.Equal(t, 2, patched)
}

// TestRenderPatchFromAKustomizationLinkedTwice checks the patches of a
// component file linked from two directories from each of them: Kustomize
// reads them from both. From the first, they keep names; from the second, they
// rename api, then web to api.
func TestRenderPatchFromAKustomizationLinkedTwice(t *testing.T) {
	data := "- op: replace\n  path: /data\n  value: {a: b}\n"
	rename := func(to string) string {
		return "- op: replace\n  path: /metadata/name\n  value: " + to + "\n"
	}
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml": "resources: [all.yaml]\ncomponents: [a, b]\n",
		"o/all.yaml":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: api\n",
		"o/a/web.yaml":         data,
		"o/a/api.yaml":         data,
		"o/b/web.yaml":         rename("api"),
		"o/b/api.yaml":         rename("old"),
		"o/shared/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n" +
			"  - target: {kind: ConfigMap, name: api}\n    path: api.yaml\n  - target: {kind: ConfigMap, name: web}\n    path: web.yaml\n",
	})
	for _, link := range []string{"a", "b"} {
		if err := os.Symlink(filepath.Join("..", "shared", "kustomization.yaml"), filepath.Join(dir, "o", link, "kustomization.yaml")); err != nil {
			t.Skip(err)
		}
	}
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 2)
	for _, d := range res.Documents {
		require.Equal(t, -1, d.SourceDocumentIndex, "%s/%s", d.Kustomize.Kind, d.Kustomize.RenderedName)
	}
}

func indent(text, prefix string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n") + "\n"
}

// TestRenderPatchWritesKeepWhatOthersCannotChange: patches that cannot have
// changed what another patch relies on leave it followed.
func TestRenderPatchWritesKeepWhatOthersCannotChange(t *testing.T) {
	smp := func(name, spec string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\nspec:\n" + spec
	}
	container := func(name string) string {
		return "  template:\n    spec:\n      containers:\n      - name: " + name + "\n        image: x\n"
	}
	two := strings.Replace(identityDeployment, "        image: nginx\n", "        image: nginx\n      - name: d\n        image: nginx\n", 1)
	labeled := strings.Replace(identityDeployment, "  name: web\n", "  name: web\n  labels: {app: web}\n", 1)
	for name, files := range map[string]map[string]string{
		"strategic merges of two elements": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- path: c.yaml\n- path: d.yaml\n",
			"base/deploy.yaml":     two, "o/c.yaml": smp("web", container("c")), "o/d.yaml": smp("web", container("d")),
		},
		"another object's strategic merge": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- path: other.yaml\n- target: {name: web}\n  patch: |-\n" +
				"    - op: replace\n      path: /spec/template/spec/containers/0\n      value: {name: c, image: y}\n",
			"base/deploy.yaml": identityDeployment + "---\n" + strings.Replace(identityDeployment, "name: web", "name: other", 1),
			"o/other.yaml":     smp("other", container("c")),
		},
		"labels of another kind": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- target: {kind: Service}\n  patch: |-\n    - op: add\n" +
				"      path: /metadata/labels\n      value: {x: y}\n- target: {labelSelector: app=web}\n  patch: |-\n" +
				"    - op: replace\n      path: /spec/replicas\n      value: 2\n",
			"base/deploy.yaml": labeled + "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: svc\n",
		},
		"a strategic merge above the list": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- path: c.yaml\n- path: replicas.yaml\n",
			"o/c.yaml":             smp("web", container("c")), "o/replicas.yaml": smp("web", "  replicas: 2\n"),
		},
		"an apiVersion only read": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- target: {kind: Deployment}\n  patch: |-\n" +
				"    - op: test\n      path: /apiVersion\n      value: apps/v1\n    - op: copy\n      from: /apiVersion\n" +
				"      path: /spec/note\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := files["base/deploy.yaml"]; !ok {
				files["base/deploy.yaml"] = identityDeployment
			}
			files["base/kustomization.yaml"] = "resources: [deploy.yaml]\n"
			a := deploymentOf(t, files)
			require.False(t, a.Writers.Any)
			require.NotNil(t, a.Patches)
			require.NotEmpty(t, a.Patches.Nodes)
			for _, n := range patchedNodes(a) {
				require.NotContains(t, n, "containers opaque", n)
			}
		})
	}
}

// TestRenderPatchWritesDistrustOtherMergeRules: a later strategic merge of a
// list by other rules than the built-in schema's may move what an earlier
// patch merged by keys, and a source giving a field its schema in a comment
// merges by rules not followed.
func TestRenderPatchWritesDistrustOtherMergeRules(t *testing.T) {
	merge := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n" +
		"      containers:CONTAINERS\n      - name: c\n        image: x\n"
	a := deploymentOf(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\npatches:\n- path: one.yaml\n- path: two.yaml\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n", "base/deploy.yaml": identityDeployment,
		"o/one.yaml": strings.Replace(merge, "CONTAINERS", "", 1),
		// It merges another list by keys too: that keeps only that list's.
		"o/two.yaml": strings.Replace(merge, "CONTAINERS", " # {\"$openapi\":\"containers\"}", 1) +
			"      volumes:\n      - name: v\n        emptyDir: {}\n",
	})
	require.Contains(t, patchedNodes(a), "spec.template.spec.containers opaque o/one.yaml:0 overlay")

	a = deploymentOf(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\npatches:\n- path: one.yaml\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        strings.Replace(identityDeployment, "      containers:\n", "      containers: # {\"$ref\": \"#/definitions/x\"}\n", 1),
		"o/one.yaml":              strings.Replace(merge, "CONTAINERS", "", 1),
	})
	require.Nil(t, a.Patches)
	require.True(t, a.Writers.Any)

	// A schema comment may state an extension directly.
	a = deploymentOf(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\npatches:\n- path: one.yaml\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n", "base/deploy.yaml": identityDeployment,
		"o/one.yaml": strings.Replace(merge, "CONTAINERS", "", 1) +
			"      # {\"x-kubernetes-patch-merge-key\": \"image\"}\n      initContainers:\n      - name: i\n        image: x\n",
	})
	require.Contains(t, patchedNodes(a), "spec.template.spec.initContainers opaque o/one.yaml:0 overlay")

	// Only a comment of the object's own document counts, and only for a
	// strategic merge, which merges by a schema.
	commented := strings.Replace(identityDeployment, "      containers:\n", "      containers: # {\"$ref\": \"#/definitions/x\"}\n", 1)
	for name, files := range map[string]map[string]string{
		"a sibling holding a schema as data, and as a comment": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- path: one.yaml\n",
			"base/deploy.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: schema\ndata: # {\"$ref\": \"#/definitions/x\"}\n" +
				"  openapi: '{\"$ref\": \"#/definitions/x\"}'\n---\n" + identityDeployment,
			"o/one.yaml": strings.Replace(merge, "CONTAINERS", "", 1),
		},
		"a comment giving no schema": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- path: one.yaml\n",
			"base/deploy.yaml":     strings.Replace(identityDeployment, "      containers:\n", "      containers: # {}\n", 1),
			"o/one.yaml":           strings.Replace(merge, "CONTAINERS", "", 1),
		},
		"a JSON patch": {
			"o/kustomization.yaml": "resources: [../base]\npatches:\n- target: {kind: Deployment}\n  patch: |-\n" +
				"    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: y\n",
			"base/deploy.yaml": commented,
		},
	} {
		files["base/kustomization.yaml"] = "resources: [deploy.yaml]\n"
		a = deploymentOf(t, files)
		require.NotNil(t, a.Patches, name)
		require.NotEmpty(t, a.Patches.Nodes, name)
	}
}

// TestRenderPatchWritesReplaceSchemalessLists: Kustomize merges no list of a
// kind it has no schema of, as a custom resource: the patch's list replaces
// the object's.
func TestRenderPatchWritesReplaceSchemalessLists(t *testing.T) {
	widget := "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\nspec:\n  items:\n  - name: a\n    size: 1\n"
	a := objectOf(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\npatches:\n- path: fix.yaml\n",
		"base/kustomization.yaml": "resources: [widget.yaml]\n",
		"base/widget.yaml":        widget,
		"o/fix.yaml":              "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\nspec:\n  items:\n  - name: b\n",
	}, "Widget")
	require.Equal(t, []string{
		"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.items set o/fix.yaml:7 overlay",
		"spec.items.[0=b] set o/fix.yaml:7 overlay", "spec.items.[0=b].name set o/fix.yaml:7 overlay",
	}, patchedNodes(a))
}

// TestRenderPatchWrites: the nodes recorded for an object are those of the
// patches Kustomize applies to it, at the lines that hold them, and nothing
// is followed where a patch's target or nodes cannot be told.
// TestRenderPatchDeclarationsShareLines: a patch declared directly and through
// a link is two sources of one file, which share its lines.
func TestRenderPatchDeclarationsShareLines(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\npatches:\n- {path: ../shared/fix.yaml, target: {kind: Deployment}}\n- {path: link.yaml, target: {kind: Deployment}}\n",
		"shared/fix.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        identityDeployment,
	})
	if err := os.Symlink(filepath.FromSlash("../shared/fix.yaml"), filepath.Join(dir, "o", "link.yaml")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	sources := res.Documents[0].Kustomize.Patches.Sources
	require.Len(t, sources, 2)
	var lines [][]string
	for _, src := range sources {
		lines = append(lines, src.Lines)
	}
	require.NotEmpty(t, lines[0])
	require.Same(t, &lines[0][0], &lines[1][0], "the declarations hold one copy of the lines")
}

func TestRenderPatchWrites(t *testing.T) {
	labeled := strings.Replace(identityDeployment, "  name: web\n", "  name: web\n  labels: {app: web}\n", 1)
	other := strings.Replace(identityDeployment, "name: web", "name: other", 1)
	tree := func(overlay string, extra map[string]string) map[string]string {
		files := map[string]string{
			"o/kustomization.yaml":    "resources: [../base]\n" + overlay,
			"base/kustomization.yaml": "resources: [deploy.yaml]\n",
			"base/deploy.yaml":        identityDeployment,
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	smp := func(spec string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n" + spec
	}
	for name, tc := range map[string]struct {
		files map[string]string
		// want are the nodes, or nil when patches are not followed: then
		// any field may be written. reordered, when set, are the lists
		// patches may have reordered.
		want, reordered []string
	}{
		"a target selecting another kind": {
			files: tree("patches:\n- target: {kind: Service}\n  patch: |-\n    - op: add\n      path: /spec/x\n      value: 1\n", nil),
			want:  []string{},
		},
		"a strategic merge patch of another object": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "---\n" + other,
				"o/fix.yaml":       strings.Replace(smp("  replicas: 2\n"), "name: web", "name: other", 1),
			}),
			want: []string{},
		},
		"a label selector on labels no transformer changes": {
			files: tree("patches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n",
				map[string]string{"base/deploy.yaml": labeled}),
			want: []string{"spec.replicas set o/kustomization.yaml:7 overlay"},
		},
		"a label selector once a transformer changes labels": {
			files: tree("commonLabels: {tier: web}\npatches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n",
				map[string]string{"base/deploy.yaml": labeled}),
		},
		// Kustomize fills $(APP) after the patch selected, and skips it.
		"a label selector on a label a variable fills": {
			files: tree("vars:\n- name: APP\n  objref: {kind: Deployment, name: web, apiVersion: apps/v1}\n"+
				"patches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n",
				map[string]string{"base/deploy.yaml": strings.Replace(labeled, "{app: web}", "{app: $(APP)}", 1)}),
		},
		// Variables resolve across the whole build: one a sibling declares
		// fills a label here too.
		"a label selector on a label a sibling's variable fills": {
			files: tree("", map[string]string{
				"o/kustomization.yaml": "resources: [../base, ../vars]\n" +
					"patches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n",
				"vars/kustomization.yaml": "resources: [cm.yaml]\nvars:\n- name: APP\n  objref: {kind: ConfigMap, name: app, apiVersion: v1}\n" +
					"  fieldref: {fieldpath: data.app}\n",
				"vars/cm.yaml":     "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  app: web\n",
				"base/deploy.yaml": strings.Replace(labeled, "{app: web}", "{app: $(APP)}", 1),
			}),
		},
		"a label selector once a patch writes labels": {
			files: tree("patches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n"+
				"- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /metadata/labels/tier\n      value: web\n",
				map[string]string{"base/deploy.yaml": labeled}),
		},
		"a directive": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{
				"o/fix.yaml": smp("  template:\n    spec:\n      containers:\n      - name: c\n        $patch: replace\n        image: x\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", "spec.template.spec.containers.[0=c] opaque o/fix.yaml:0 overlay",
			},
		},
		"a null deletes": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": smp("  replicas: null\n")}),
			want:  []string{"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.replicas opaque o/fix.yaml:0 overlay"},
		},
		"a quoted inline patch has no line": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: '[{\"op\": \"replace\", \"path\": \"/spec/replicas\", \"value\": 2}]'\n", nil),
			want:  []string{"spec.replicas set o/kustomization.yaml:0 overlay"},
		},
		"an appended element moves the list": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/-\n      value: {name: side, image: x}\n", nil),
			want: []string{
				"spec.template.spec.containers.[*] set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[*].name set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[*].image set o/kustomization.yaml:7 overlay",
			},
		},
		"a removal": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: remove\n      path: /spec/template/spec/containers/0/image\n", nil),
			want:  []string{"spec.template.spec.containers.[0=c].image opaque o/kustomization.yaml:0 overlay"},
		},
		"legacy fields": {
			files: tree("patchesStrategicMerge:\n- |-\n  "+strings.ReplaceAll(smp("  replicas: 2"), "\n", "\n  ")+"\n"+
				"patchesJson6902:\n- target: {group: apps, version: v1, kind: Deployment, name: web}\n  path: ops.yaml\n",
				map[string]string{"o/ops.yaml": "- op: replace\n  path: /spec/template/spec/containers/0/image\n  value: x\n"}),
			want: []string{
				"metadata merge o/kustomization.yaml:6 overlay", "spec merge o/kustomization.yaml:8 overlay", "spec.replicas set o/kustomization.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].image set o/ops.yaml:3 overlay",
			},
		},
		"a position in a list of scalars": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/args/1\n      value: x\n",
				map[string]string{"base/deploy.yaml": identityDeployment + "        args: [a, b]\n"}),
			want: []string{"spec.template.spec.containers.[0=c].args.#1 set o/kustomization.yaml:7 overlay"},
		},
		"a YAML merge key": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": smp("  <<: {replicas: 5}\n")}),
			want:  []string{"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec opaque o/fix.yaml:0 overlay"},
		},
		"an empty mapping merges nothing in": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": smp("  template: {}\n")}),
			want:  []string{"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay"},
		},
		"a list the schema replaces": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{
				"o/fix.yaml": smp("  template:\n    spec:\n      tolerations:\n      - key: a\n        operator: Exists\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.tolerations set o/fix.yaml:9 overlay",
				"spec.template.spec.tolerations.[0] set o/fix.yaml:9 overlay", "spec.template.spec.tolerations.[0].key set o/fix.yaml:9 overlay",
				"spec.template.spec.tolerations.[0].operator set o/fix.yaml:10 overlay",
			},
		},
		"a list merged by another key than the name": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "        volumeMounts:\n        - {name: logs, mountPath: /l}\n        - {name: data, mountPath: /d}\n",
				"o/fix.yaml": smp("  template:\n    spec:\n      containers:\n      - name: c\n        volumeMounts:\n" +
					"        - mountPath: /d\n          readOnly: true\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", "spec.template.spec.containers.[0=c].name set o/fix.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts merge o/fix.yaml:10 overlay",
				// kyaml moves the merged mount first: the rendered position counts.
				"spec.template.spec.containers.[0=c].volumeMounts.[0=data] merge o/fix.yaml:11 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=data].mountPath set o/fix.yaml:11 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=data].readOnly set o/fix.yaml:12 overlay",
			},
			reordered: []string{"spec.template.spec.containers", "spec.template.spec.containers.[0=c].volumeMounts"},
		},
		"an alias": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": smp("  replicas: &n 2\n  minReadySeconds: *n\n")}),
			want:  []string{"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.replicas set o/fix.yaml:6 overlay", "spec.minReadySeconds opaque o/fix.yaml:0 overlay"},
		},
		"a comment giving a field its schema": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": smp("  replicas: 2 # {\"$openapi\":\"replicas\"}\n")}),
			want:  []string{"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.replicas opaque o/fix.yaml:0 overlay"},
		},
		"a comment giving the patch its schema": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{"o/fix.yaml": "{apiVersion: apps/v1, kind: Deployment, metadata: {name: web}, " +
				"spec: {template: {spec: {containers: [{name: c, image: x}]}}}} # {\"$openapi\":\"containers\"}\n"}),
			want: []string{" opaque o/fix.yaml:0 overlay"},
		},
		"a test of a name before a write of the element": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: test\n      path: /spec/template/spec/containers/0/name\n      value: c\n"+
				"    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: x\n", nil),
			want: []string{"spec.template.spec.containers.[0=c].image set o/kustomization.yaml:10 overlay"},
		},
		"a replacement of a name": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/name\n      value: d\n"+
				"    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: x\n", nil),
			want: []string{
				"spec.template.spec.containers.[0=d] opaque o/kustomization.yaml:0 overlay",
				"spec.template.spec.containers.[0=d].name set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[0=d].image set o/kustomization.yaml:10 overlay",
			},
		},
		"an annotation selector naming the transformations annotation": {
			files: tree("patches:\n- target: {annotationSelector: '!alpha.config.kubernetes.io/transformations'}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n", nil),
		},
		"an annotation selector on an annotation an author wrote": {
			files: tree("patches:\n- target: {annotationSelector: 'config.kubernetes.io/local-config=false'}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n", nil),
			want:  []string{},
		},
		"an origin selector of a target of another kind": {
			files: tree("patches:\n- target: {kind: Service, annotationSelector: '!config.kubernetes.io/origin'}\n  patch: |-\n    - op: replace\n      path: /spec/x\n      value: 1\n"+
				"- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n", nil),
			want: []string{"spec.replicas set o/kustomization.yaml:12 overlay"},
		},
		"an annotation selector naming the origin annotation": {
			files: tree("patches:\n- target: {annotationSelector: '!config.kubernetes.io/origin'}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n", nil),
		},
		"a position whose name another element has": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/env/0/value\n      value: x\n",
				map[string]string{"base/deploy.yaml": identityDeployment + "        env:\n        - {name: A, value: \"1\"}\n        - {name: A, value: \"2\"}\n"}),
			want: []string{"spec.template.spec.containers.[0=c].env.#0.value set o/kustomization.yaml:7 overlay"},
		},
		"a number token that is a key": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/metadata/labels/0\n      value: x\n",
				map[string]string{"base/deploy.yaml": strings.Replace(identityDeployment, "  template:\n", "  template:\n    metadata:\n      labels: {\"0\": a, b: c}\n", 1)}),
			want: []string{"spec.template.metadata.labels.0 set o/kustomization.yaml:7 overlay"},
		},
		"a position another patch moves": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: y\n"+
				"- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/0\n      value: {name: side, image: x}\n", nil),
			want: []string{
				"spec.template.spec.containers.#0.image set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[0=side] set o/kustomization.yaml:12 overlay",
				"spec.template.spec.containers.[0=side].name set o/kustomization.yaml:12 overlay",
				"spec.template.spec.containers.[0=side].image set o/kustomization.yaml:12 overlay",
			},
		},
		"a token below a position another patch moves": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/args/0\n      value: b\n"+
				"- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/0\n      value: {name: side, args: {\"0\": z}}\n",
				map[string]string{"base/deploy.yaml": identityDeployment + "        args: [a]\n"}),
			want: []string{
				"spec.template.spec.containers.#0.args.#0 set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[0=side] set o/kustomization.yaml:12 overlay",
				"spec.template.spec.containers.[0=side].name set o/kustomization.yaml:12 overlay",
				"spec.template.spec.containers.[0=side].args set o/kustomization.yaml:12 overlay",
				"spec.template.spec.containers.[0=side].args.0 set o/kustomization.yaml:12 overlay",
			},
		},
		"a number token in an element whose own list another patch moves": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/resources/limits/0\n      value: b\n"+
				"- target: {kind: Deployment}\n  patch: |-\n    - op: add\n      path: /spec/template/spec/containers/0/args/-\n      value: z\n",
				map[string]string{"base/deploy.yaml": identityDeployment + "        args: [a]\n        resources:\n          limits: {\"0\": a, mode: c}\n"}),
			want: []string{
				"spec.template.spec.containers.#0.resources.limits.0 set o/kustomization.yaml:7 overlay",
				"spec.template.spec.containers.[0=c].args.[*] set o/kustomization.yaml:12 overlay",
			},
		},
		"a JSON patch renaming an element": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/name\n      value: b\n", nil),
			want: []string{
				"spec.template.spec.containers.[0=b] opaque o/kustomization.yaml:0 overlay",
				"spec.template.spec.containers.[0=b].name set o/kustomization.yaml:7 overlay",
			},
		},
		"an element matched by another key than the name it gives": {
			files: tree("patches:\n- path: fix.yaml\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "        volumeMounts:\n        - {name: data, mountPath: /d}\n",
				"o/fix.yaml": smp("  template:\n    spec:\n      containers:\n      - name: c\n        volumeMounts:\n" +
					"        - mountPath: /d\n          name: other\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", "spec.template.spec.containers.[0=c].name set o/fix.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts merge o/fix.yaml:10 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=other] opaque o/fix.yaml:0 overlay",
			},
		},
		"a label selector on labels its own patch changes": {
			files: tree("patches:\n- target: {labelSelector: app=web}\n  patch: |-\n    - op: replace\n      path: /metadata/labels/app\n      value: new\n"+
				"    - op: replace\n      path: /spec/replicas\n      value: 2\n", map[string]string{"base/deploy.yaml": labeled}),
		},
		"a JSON patch writing the apiVersion": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /apiVersion\n      value: apps/v1beta2\n", nil),
		},
		"a base's inline patch after a blank line": {
			files: tree("", map[string]string{"base/kustomization.yaml": "resources: [deploy.yaml]\npatches:\n- patch: |\n\n    apiVersion: apps/v1\n" +
				"    kind: Deployment\n    metadata:\n      name: web\n    spec:\n      replicas: 2\n"}),
			want: []string{"metadata merge base/kustomization.yaml:7", "spec merge base/kustomization.yaml:9", "spec.replicas set base/kustomization.yaml:10"},
		},
		"merge keys another patch changes": {
			files: tree("patches:\n- path: fix.yaml\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n"+
				"      path: /spec/template/spec/containers/0/volumeMounts/1/mountPath\n      value: /b\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "        volumeMounts:\n        - {name: a, mountPath: /b}\n        - {name: b, mountPath: /a}\n",
				"o/fix.yaml": smp("  template:\n    spec:\n      containers:\n      - name: c\n        volumeMounts:\n" +
					"        - mountPath: /a\n          readOnly: true\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", "spec.template.spec.containers.[0=c].name set o/fix.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts merge o/fix.yaml:10 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=b] merge o/fix.yaml:11 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=b].mountPath set o/fix.yaml:11 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts.[0=b].readOnly set o/fix.yaml:12 overlay",
				"spec.template.spec.containers.#0.volumeMounts.#1.mountPath set o/kustomization.yaml:8 overlay",
				"spec.template.spec.containers.[0=c].volumeMounts opaque o/fix.yaml:0 overlay",
			},
		},
		"a merge key of another list": {
			files: tree("patches:\n- path: fix.yaml\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n"+
				"      path: /spec/template/spec/volumes/0/name\n      value: w\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "      volumes:\n      - {name: v, emptyDir: {}}\n",
				"o/fix.yaml":       smp("  template:\n    spec:\n      containers:\n      - name: c\n        image: x\n"),
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", "spec.template.spec.containers.[0=c].name set o/fix.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].image set o/fix.yaml:10 overlay",
				"spec.template.spec.volumes.[0=w] opaque o/kustomization.yaml:0 overlay",
				"spec.template.spec.volumes.[0=w].name set o/kustomization.yaml:8 overlay",
			},
		},
		"a renaming kustomization": {
			files: tree("namePrefix: dev-\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n", nil),
			want:  []string{"spec.replicas set o/kustomization.yaml:8 overlay"},
		},
		"a renaming kustomization over a source a list holds": {
			files: tree("namePrefix: dev-\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 2\n",
				map[string]string{"base/deploy.yaml": "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimSuffix(identityDeployment, "\n"), "\n", "\n  ") + "\n"}),
		},
		"a targeted strategic merge patch of another apiVersion": {
			files: tree("patches:\n- target: {kind: Deployment}\n  patch: |-\n    apiVersion: apps/v2\n    kind: Deployment\n    metadata:\n      name: web\n    spec:\n      replicas: 2\n", nil),
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := deploymentOf(t, tc.files)
			if tc.want == nil {
				require.Nil(t, a.Patches)
				require.True(t, a.Writers.Any)
				return
			}
			require.False(t, a.Writers.Any)
			require.Equal(t, tc.want, patchedNodes(a))
			if tc.reordered != nil {
				require.Equal(t, tc.reordered, reorderedLists(a))
			}
		})
	}
}

func TestRenderTransformerWrites(t *testing.T) {
	twoContainers := identityDeployment + "      - name: d\n        image: nginx\n"
	const image = "spec.template.spec.containers.[0=c].image set o/kustomization.yaml:"
	// chain is o loading mid loading base, each kustomization with its own
	// fields after its entry.
	chain := func(root, mid, base string) map[string]string {
		return map[string]string{
			"o/kustomization.yaml":    "resources: [../mid]\n" + root,
			"mid/kustomization.yaml":  "resources: [../base]\n" + mid,
			"base/kustomization.yaml": "resources: [deploy.yaml]\n" + base,
			"base/deploy.yaml":        identityDeployment,
		}
	}
	tree := func(overlay string, extra map[string]string) map[string]string {
		files := map[string]string{
			"o/kustomization.yaml":    "resources: [../base]\n" + overlay,
			"base/kustomization.yaml": "resources: [deploy.yaml]\n",
			"base/deploy.yaml":        identityDeployment,
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	for name, tc := range map[string]struct {
		files map[string]string
		// want are the nodes, or nil when the transformers are not followed:
		// the object's images and replicas may then have been written
		// anywhere.
		want []string
	}{
		"a new tag": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\n", nil),
			want:  []string{image + "4 overlay"},
		},
		"a digest": {
			files: tree("images:\n- name: nginx\n  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", nil),
			want:  []string{image + "4 overlay"},
		},
		"a new name": {
			files: tree("images:\n- name: nginx\n  newName: mirror/nginx\n", nil),
			want:  []string{image + "4 overlay"},
		},
		"a new name and tag are the entry": {
			files: tree("images:\n- name: nginx\n  newName: mirror/nginx\n  newTag: \"1.2\"\n", nil),
			want:  []string{image + "3 overlay"},
		},
		"an entry of another image": {
			files: tree("images:\n- name: redis\n  newTag: \"1.2\"\n", nil),
			want:  []string{},
		},
		"the last entry to change an image": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\n- name: nginx\n  newTag: \"1.3\"\n", nil),
			want:  []string{image + "6 overlay"},
		},
		"an entry matching what an earlier one wrote": {
			files: tree("images:\n- name: nginx\n  newName: mirror/nginx\n- name: mirror/nginx\n  newTag: \"2\"\n", nil),
			want:  []string{image + "6 overlay"},
		},
		"an entry that changes nothing after one that did": {
			files: tree("images:\n- name: nginx\n  newTag: latest\n- name: nginx\n  newTag: latest\n", nil),
			want:  []string{image + "4 overlay"},
		},
		"replicas": {
			files: tree("replicas:\n- name: web\n  count: 3\n", nil),
			want:  []string{"spec.replicas set o/kustomization.yaml:4 overlay"},
		},
		"replicas of another object": {
			files: tree("replicas:\n- name: other\n  count: 3\n", map[string]string{
				"base/deploy.yaml": identityDeployment + "---\n" + strings.Replace(identityDeployment, "name: web", "name: other", 1),
			}),
			want: []string{},
		},
		"the last replicas entry of an object": {
			files: tree("replicas:\n- name: web\n  count: 3\n- name: web\n  count: 4\n", nil),
			want:  []string{"spec.replicas set o/kustomization.yaml:6 overlay"},
		},
		"images and replicas": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\nreplicas:\n- name: web\n  count: 3\n", nil),
			want:  []string{"spec.replicas set o/kustomization.yaml:7 overlay", image + "4 overlay"},
		},
		// The source's own kustomization is no overlay: its entry is where the
		// image is detected, and the finding is reported at the root's entry.
		"images of a base": {
			files: map[string]string{
				"o/kustomization.yaml":    "resources: [../base]\n",
				"base/kustomization.yaml": "resources: [deploy.yaml]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n",
				"base/deploy.yaml":        identityDeployment,
			},
			want: []string{"spec.template.spec.containers.[0=c].image set base/kustomization.yaml:4"},
		},
		"images of an overlay between the root and the base": {
			files: chain("", "images:\n- name: nginx\n  newTag: \"1.2\"\n", ""),
			want:  []string{"spec.template.spec.containers.[0=c].image set mid/kustomization.yaml:4 overlay"},
		},
		"the root's entry after a lower overlay's": {
			files: chain("images:\n- name: nginx\n  newTag: latest\n", "images:\n- name: nginx\n  newTag: \"1.2\"\n", ""),
			want:  []string{image + "4 overlay"},
		},
		"a root entry that changes nothing after a lower overlay's": {
			files: chain("images:\n- name: nginx\n  newTag: \"1.2\"\n", "images:\n- name: nginx\n  newTag: \"1.2\"\n", ""),
			want:  []string{"spec.template.spec.containers.[0=c].image set mid/kustomization.yaml:4 overlay"},
		},
		"each level's entry in turn": {
			files: chain("images:\n- name: redis\n  newTag: latest\n", "images:\n- name: nginx\n  newName: redis\n",
				"images:\n- name: nginx\n  newTag: \"1.2\"\n"),
			// Deepest first: the base tags nginx, the overlay renames it, and
			// the root's entry of the new name sets the tag last.
			want: []string{image + "4 overlay"},
		},
		"a root entry of the name a lower overlay replaced": {
			files: chain("images:\n- name: nginx\n  newTag: latest\n", "images:\n- name: nginx\n  newName: redis\n", ""),
			want:  []string{"spec.template.spec.containers.[0=c].image set mid/kustomization.yaml:4 overlay"},
		},
		"a root patch of the image between two levels' entries": {
			files: chain("images:\n- name: nginx\n  newTag: latest\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n"+
				"      path: /spec/template/spec/containers/0/image\n      value: nginx:1.2\n", "images:\n- name: nginx\n  newTag: \"1.3\"\n", ""),
		},
		"replicas of an overlay between the root and the base": {
			files: chain("", "replicas:\n- name: web\n  count: 3\n", ""),
			want:  []string{"spec.replicas set mid/kustomization.yaml:4 overlay"},
		},
		"replicas of a base": {
			files: chain("", "", "replicas:\n- name: web\n  count: 3\n"),
			want:  []string{"spec.replicas set base/kustomization.yaml:4"},
		},
		"the root's replicas after a lower overlay's": {
			files: chain("replicas:\n- name: web\n  count: 4\n", "replicas:\n- name: web\n  count: 3\n", ""),
			want:  []string{"spec.replicas set o/kustomization.yaml:4 overlay"},
		},
		// Kustomize applies a kustomization's replicas after its own renames,
		// before the ones above it.
		"replicas of an overlay below the root's rename": {
			files: chain("namePrefix: dev-\n", "replicas:\n- name: web\n  count: 3\n", ""),
			want:  []string{"spec.replicas set mid/kustomization.yaml:4 overlay"},
		},
		"replicas of an overlay naming the object as it renames it": {
			files: chain("", "namePrefix: mid-\nreplicas:\n- name: mid-web\n  count: 3\n", ""),
			want:  []string{"spec.replicas set mid/kustomization.yaml:5 overlay"},
		},
		"replicas of an overlay a root patch sets again": {
			files: chain("patches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/replicas\n      value: 5\n",
				"replicas:\n- name: web\n  count: 3\n", ""),
		},
		"a legacy image tag": {
			files: tree("imageTags:\n- name: nginx\n  newTag: \"1.2\"\n", nil),
		},
		"an image another patch writes too": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: nginx:2\n", nil),
		},
		"an image a patch writes and an entry sets back to the source's": {
			// The entry is the last to write the image, without changing what
			// the source holds: nothing tells it from the patch's write.
			files: tree("images:\n- name: nginx\n  newTag: latest\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: nginx:1.2\n",
				map[string]string{"base/deploy.yaml": strings.Replace(identityDeployment, "image: nginx", "image: nginx:latest", 1)}),
		},
		"a patch of another field of the container": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\npatches:\n- path: fix.yaml\n", map[string]string{
				"o/fix.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        securityContext: {privileged: true}\n",
			}),
			want: []string{
				"metadata merge o/fix.yaml:3 overlay", "spec merge o/fix.yaml:5 overlay", "spec.template merge o/fix.yaml:6 overlay",
				"spec.template.spec merge o/fix.yaml:7 overlay", "spec.template.spec.containers merge o/fix.yaml:8 overlay",
				"spec.template.spec.containers.[0=c] merge o/fix.yaml:9 overlay", image + "4 overlay",
				"spec.template.spec.containers.[0=c].name set o/fix.yaml:9 overlay",
				"spec.template.spec.containers.[0=c].securityContext merge o/fix.yaml:10 overlay",
				"spec.template.spec.containers.[0=c].securityContext.privileged set o/fix.yaml:10 overlay",
			},
		},
		"an image a patch renames": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: redis\n", nil),
		},
		"two images the entry changes": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\n", map[string]string{"base/deploy.yaml": twoContainers}),
			want: []string{
				"spec.template.spec.containers.[0=c].image set o/kustomization.yaml:4 overlay",
				"spec.template.spec.containers.[1=d].image set o/kustomization.yaml:4 overlay",
			},
		},
		"an element a patch removed": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: remove\n      path: /spec/template/spec/containers/0\n",
				map[string]string{"base/deploy.yaml": twoContainers}),
		},
		"a source with an alias": {
			files: tree("images:\n- name: nginx\n  newTag: \"1.2\"\n", map[string]string{
				"base/deploy.yaml": strings.Replace(identityDeployment, "image: nginx", "image: &i nginx\n      - name: d\n        image: *i", 1),
			}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := deploymentOf(t, tc.files)
			if tc.want == nil {
				require.True(t, a.Writers.Images || a.Writers.Replicas, "the images or replicas are among the writers")
				return
			}
			require.False(t, a.Writers.Any)
			require.False(t, a.Writers.Images)
			require.False(t, a.Writers.Replicas)
			got := patchedNodes(a)
			slices.Sort(got)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRenderTransformerWritesLeaveThePatchesFollowed(t *testing.T) {
	// A patch renames the image the entry would write: the entry's write is not
	// told, so the images stay among the writers. The patch of another field
	// keeps its line.
	a := deploymentOf(t, map[string]string{
		"o/kustomization.yaml": "resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\npatches:\n" +
			"- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n      path: /spec/template/spec/containers/0/image\n      value: redis\n" +
			"    - op: add\n      path: /spec/replicas\n      value: 2\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        identityDeployment,
	})
	require.False(t, a.Writers.Any)
	require.True(t, a.Writers.Images)
	require.False(t, a.Writers.Replicas)
	require.NotNil(t, a.Patches)
	require.Contains(t, patchedNodes(a), "spec.replicas set o/kustomization.yaml:13 overlay")
	// Nothing of the entries is recorded.
	require.NotContains(t, patchedNodes(a), "spec.template.spec.containers.[0=c].image set o/kustomization.yaml:4 overlay")
}

func TestRenderMetadataWrites(t *testing.T) {
	labeled := strings.Replace(identityDeployment, "  name: web\n", "  name: web\n  labels: {app: base, team: a}\n", 1)
	tree := func(overlay string, extra map[string]string) map[string]string {
		files := map[string]string{
			"o/kustomization.yaml":    "resources: [../base]\n" + overlay,
			"base/kustomization.yaml": "resources: [deploy.yaml]\n",
			"base/deploy.yaml":        labeled,
		}
		for k, v := range extra {
			files[k] = v
		}
		return files
	}
	for name, tc := range map[string]struct {
		files map[string]string
		// kind is the object's, a Deployment when unset.
		kind string
		// want are the nodes, or nil when the labels and annotations are not
		// followed: they may then have been written anywhere.
		want []string
	}{
		"commonLabels, on the selector and the template too": {
			files: tree("commonLabels:\n  app: web\n", nil),
			want: []string{
				"metadata.labels.app set o/kustomization.yaml:3 overlay", "spec.selector.matchLabels.app set o/kustomization.yaml:3 overlay",
				"spec.template.metadata.labels.app set o/kustomization.yaml:3 overlay",
			},
		},
		"a labels entry, on the metadata alone": {
			files: tree("labels:\n- pairs:\n    tier: front\n", nil),
			want:  []string{"metadata.labels.tier set o/kustomization.yaml:4 overlay"},
		},
		"commonAnnotations": {
			files: tree("commonAnnotations: {owner: me}\n", nil),
			want: []string{
				"metadata.annotations.owner set o/kustomization.yaml:2 overlay",
				"spec.template.metadata.annotations.owner set o/kustomization.yaml:2 overlay",
			},
		},
		// commonLabels applies after the labels entries of its kustomization.
		"the last entry of a kustomization to write a key": {
			files: tree("labels:\n- pairs: {app: a}\n  includeSelectors: true\ncommonLabels: {app: b}\n", nil),
			want: []string{
				"metadata.labels.app set o/kustomization.yaml:5 overlay", "spec.selector.matchLabels.app set o/kustomization.yaml:5 overlay",
				"spec.template.metadata.labels.app set o/kustomization.yaml:5 overlay",
			},
		},
		"the root's entry after a base's": {
			files: tree("labels:\n- pairs: {app: root}\n", map[string]string{
				"base/kustomization.yaml": "resources: [deploy.yaml]\nlabels:\n- pairs: {app: base, team: b}\n",
			}),
			want: []string{"metadata.labels.app set o/kustomization.yaml:3 overlay", "metadata.labels.team set base/kustomization.yaml:3"},
		},
		// A claim template is named in its metadata: it is known by its
		// position.
		"a claim template": {
			files: map[string]string{
				"o/kustomization.yaml": "resources: [sts.yaml]\ncommonLabels: {app: web}\n",
				"o/sts.yaml": "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\nspec:\n  volumeClaimTemplates:\n" +
					"  - metadata: {name: data}\n",
			},
			kind: "StatefulSet",
			want: []string{
				"metadata.labels.app set o/kustomization.yaml:2 overlay", "spec.selector.matchLabels.app set o/kustomization.yaml:2 overlay",
				"spec.template.metadata.labels.app set o/kustomization.yaml:2 overlay",
				"spec.volumeClaimTemplates.[0].metadata.labels.app set o/kustomization.yaml:2 overlay",
			},
		},
		"a patch of a label the entry writes": {
			files: tree("commonLabels: {app: web}\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n"+
				"      path: /metadata/labels/app\n      value: web\n", nil),
		},
		// A legacy JSON 6902 patch applies after the entries of its
		// kustomization: the patch, not the entry, wrote last.
		"a legacy JSON patch of a label after the entry": {
			files: tree("commonLabels: {app: web}\npatchesJson6902:\n- target: {group: apps, version: v1, kind: Deployment, name: web}\n"+
				"  path: fix.yaml\n", map[string]string{"o/fix.yaml": "- op: replace\n  path: /metadata/labels/app\n  value: other\n"}),
		},
		"a patch of another label": {
			files: tree("commonLabels: {app: web}\npatches:\n- target: {kind: Deployment}\n  patch: |-\n    - op: replace\n"+
				"      path: /metadata/labels/team\n      value: b\n", nil),
			want: []string{
				"metadata.labels.app set o/kustomization.yaml:2 overlay", "metadata.labels.team set o/kustomization.yaml:8 overlay",
				"spec.selector.matchLabels.app set o/kustomization.yaml:2 overlay",
				"spec.template.metadata.labels.app set o/kustomization.yaml:2 overlay",
			},
		},
		"an alias": {
			files: tree("labels:\n- pairs: &p {tier: front}\ncommonAnnotations: *p\n", nil),
		},
		"an anchored value": {
			files: tree("commonLabels:\n  app: &v web\ncommonAnnotations:\n  owner: *v\n", nil),
		},
		// A rendered value that reads as the replay's own write is none of the
		// entry's, even when the entry sets that value too.
		"a value like the replay's": {
			files: tree("commonAnnotations: {owner: "+entryMarker+"0/0}\n", map[string]string{
				"base/deploy.yaml": strings.Replace(labeled, "labels: {app: base, team: a}", "labels: {app: base, team: a}\n  annotations: {x: "+entryMarker+"0/0}", 1),
			}),
		},
		"a repeated key": {
			files: tree("commonLabels:\n  app: a\n  app: b\n", nil),
		},
		"a merge key": {
			files: tree("labels:\n- pairs:\n    <<: {tier: front}\n", nil),
		},
		"build metadata": {
			files: tree("labels:\n- pairs: {tier: front}\nbuildMetadata: [managedByLabel]\n", nil),
		},
	} {
		t.Run(name, func(t *testing.T) {
			kind := tc.kind
			if kind == "" {
				kind = "Deployment"
			}
			a := objectOf(t, tc.files, kind)
			if tc.want == nil {
				require.True(t, a.Writers.Metadata, "the labels and annotations are among the writers")
				return
			}
			require.False(t, a.Writers.Any)
			require.False(t, a.Writers.Metadata)
			got := patchedNodes(a)
			slices.Sort(got)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRenderTransformerWritesOfSeveralObjectsInOneFile(t *testing.T) {
	statefulSet := strings.NewReplacer("kind: Deployment", "kind: StatefulSet", "name: web", "name: db").Replace(identityDeployment)
	files := map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\nreplicas:\n- name: db\n  count: 3\n",
		"base/kustomization.yaml": "resources: [objects.yaml]\n",
		"base/objects.yaml":       identityDeployment + "---\n" + statefulSet,
	}
	const image = ".template.spec.containers.[0=c].image set o/kustomization.yaml:4 overlay"
	require.Equal(t, []string{"spec" + image}, patchedNodes(deploymentOf(t, files)))
	require.Equal(t, []string{"spec.replicas set o/kustomization.yaml:7 overlay", "spec" + image},
		sortedCopy(patchedNodes(objectOf(t, files, "StatefulSet"))))
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func TestImageEntryLine(t *testing.T) {
	entry := func(text string) *yaml.Node {
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(text), &doc))
		return doc.Content[0]
	}
	const digest = "@sha256:0123456789abcdef"
	for name, tc := range map[string]struct {
		yaml          string
		image         types.Image
		before, after string
		line          int
	}{
		"a tag":                       {"name: nginx\nnewTag: a\n", types.Image{NewTag: "a"}, "nginx", "nginx:a", 2},
		"a tag of a name with a port": {"name: r:5000/nginx\nnewTag: a\n", types.Image{NewTag: "a"}, "r:5000/nginx", "r:5000/nginx:a", 2},
		"a tag, the digest kept":      {"name: nginx\nnewTag: latest\n", types.Image{NewTag: "latest"}, "nginx:stable" + digest, "nginx:latest" + digest, 2},
		"a digest":                    {"name: nginx\ndigest: sha256:1\n", types.Image{Digest: "sha256:1"}, "nginx:a", "nginx@sha256:1", 2},
		"a new name":                  {"name: nginx\nnewName: m/nginx\n", types.Image{NewName: "m/nginx"}, "nginx:a", "m/nginx:a", 2},
		"a new name, the digest kept": {"name: nginx\nnewName: m/nginx\n", types.Image{NewName: "m/nginx"}, "nginx" + digest, "m/nginx" + digest, 2},
		"a name and a tag":            {"name: nginx\nnewName: m/nginx\nnewTag: a\n", types.Image{NewName: "m/nginx", NewTag: "a"}, "nginx", "m/nginx:a", 1},
	} {
		t.Run(name, func(t *testing.T) {
			got := imageEntryLine(entry(tc.yaml), &tc.image, tc.before, tc.after)
			require.NotNil(t, got)
			require.Equal(t, tc.line, got.Line)
		})
	}
}

func TestUniqueNames(t *testing.T) {
	list := []any{
		map[string]any{"name": "a"}, map[string]any{"name": "b"}, map[string]any{"name": "a"}, map[string]any{}, "x",
		map[string]any{"name": ""}, map[string]any{"name": ""},
	}
	require.Equal(t, []string{"", "b", "", "", "", "", ""}, uniqueNames(list))
}

func TestRenderDropsTheDecodedDocumentsOfARender(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        identityDeployment,
	})
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	res, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil)
	require.NoError(t, err)
	require.NotEmpty(t, res.Documents)
	require.Empty(t, r.nodes, "the documents decoded for one render are not kept for the next")
}

func TestRenderTransformerWritesOfObjectsWithoutImages(t *testing.T) {
	crd := "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: things.example.com\n" +
		"spec:\n  containers:\n  - name: c\n    image: nginx\n"
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  image: nginx\n"
	files := map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n",
		"base/kustomization.yaml": "resources: [objects.yaml]\n",
		"base/objects.yaml":       crd + "---\n" + config,
	}
	// The images transformer leaves a custom resource definition alone, and
	// an object without an image is not written: both are followed, with no
	// node.
	for _, kind := range []string{"CustomResourceDefinition", "ConfigMap"} {
		a := objectOf(t, files, kind)
		require.False(t, a.Writers.Any, kind)
		require.False(t, a.Writers.Images, kind)
		require.Empty(t, patchedNodes(a), kind)
	}
}

func TestRenderTransformerWritesKeepImagesApart(t *testing.T) {
	// Two images whose paths print alike are two writes.
	resource := "apiVersion: example.com/v1\nkind: Thing\nmetadata:\n  name: web\nspec:\n" +
		"  \"x 0} {0 y\":\n    containers:\n    - name: a\n      image: nginx\n" +
		"  x:\n    y:\n      containers:\n      - name: b\n        image: nginx\n"
	a := objectOf(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n",
		"base/kustomization.yaml": "resources: [thing.yaml]\n",
		"base/thing.yaml":         resource,
	}, "Thing")
	require.False(t, a.Writers.Images)
	require.Len(t, patchedNodes(a), 2)
}

func TestRenderTransformerWritesMatchReplicasPerLevel(t *testing.T) {
	// The overlay's entry names dev-web, the base's second Deployment. Only
	// the root's prefix gives web that name, after the overlay's replicas
	// ran: the entry is not web's, though web holds the same count.
	sibling := strings.Replace(identityDeployment, "name: web", "name: dev-web", 1)
	res, err := render(t, writeTree(t, map[string]string{
		"o/kustomization.yaml":    "resources: [../mid]\nnamePrefix: dev-\n",
		"mid/kustomization.yaml":  "resources: [../base]\nreplicas:\n- name: dev-web\n  count: 3\n",
		"base/kustomization.yaml": "resources: [deploy.yaml]\n",
		"base/deploy.yaml":        strings.Replace(identityDeployment, "spec:\n", "spec:\n  replicas: 3\n", 1) + "---\n" + sibling,
	}), "o")
	require.NoError(t, err)
	got := map[string][]string{}
	for _, d := range res.Documents {
		require.False(t, d.Kustomize.Writers.Any)
		require.False(t, d.Kustomize.Writers.Replicas)
		got[d.Kustomize.RenderedName] = patchedNodes(d.Kustomize)
	}
	require.Equal(t, map[string][]string{
		"dev-web":     {},
		"dev-dev-web": {"spec.replicas set mid/kustomization.yaml:4 overlay"},
	}, got)
}

func TestRenderPatchesDecodeEntriesOncePerRender(t *testing.T) {
	dir := t.TempDir()
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	kust := filepath.Join(dir, "o", "kustomization.yaml")
	r.cache.files[kust] = []byte("resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n")
	shared := newRenderPatches()
	first := (&patchWriter{r: r, renderPatches: shared}).entriesOf(kust)
	require.True(t, first.served)
	require.Equal(t, 1, first.nodes.length("images"))
	// The next object of the render reads the same decoded entries.
	require.Same(t, first, (&patchWriter{r: r, renderPatches: shared}).entriesOf(kust))
	require.NotSame(t, first, (&patchWriter{r: r, renderPatches: newRenderPatches()}).entriesOf(kust), "a render decodes its own")
	// Its lines are copied once too: the next object's lookup copies nothing.
	w := &patchWriter{r: r, renderPatches: shared}
	require.Len(t, w.kustomizationSource(kust).Lines, 5)
	require.Zero(t, testing.AllocsPerRun(10, func() { w.kustomizationSource(kust) }))
}

func TestRenderTransformerWritesKeepToTheNodeBound(t *testing.T) {
	dir := t.TempDir()
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	kust, source := filepath.Join(dir, "o", "kustomization.yaml"), filepath.Join(dir, "base", "deploy.yaml")
	// The files as a render serves them.
	r.cache.files[kust] = []byte("resources: [../base]\nimages:\n- name: nginx\n  newTag: \"1.2\"\n")
	r.cache.files[source] = []byte(identityDeployment)
	k := &types.Kustomization{Images: []types.Image{{Name: "nginx", NewTag: "1.2"}}}
	var rendered map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(strings.Replace(identityDeployment, "image: nginx", "image: nginx:1.2", 1)), &rendered))
	// The patches' nodes, short of the bound by room, on another field.
	writer := func(room int) *patchWriter {
		out := &model.KustomizePatches{Sources: map[string]*model.KustomizePatchSource{}}
		for i := 0; i < maxPatchNodes-room; i++ {
			out.Nodes = append(out.Nodes, model.KustomizePatchNode{
				Path: []model.KustomizePatchStep{{Key: "metadata"}, {Key: "labels"}, {Key: fmt.Sprint(i)}}, Kind: model.PatchSet, Group: 1,
			})
		}
		shared := newRenderPatches()
		shared.sources = out.Sources
		return &patchWriter{r: r, renderPatches: shared, out: out, rendered: rendered,
			object: sourceRef{r: r, file: source, index: 0}, levels: []chainLevel{{path: kust, k: k, overlay: true}}}
	}
	w := writer(1)
	require.True(t, w.transformers().images, "the image's node fits")
	require.Len(t, w.out.Nodes, maxPatchNodes)
	w = writer(0)
	require.False(t, w.transformers().images, "past the bound, the images are not followed")
	require.Len(t, w.out.Nodes, maxPatchNodes, "and the patches keep theirs")
}

func TestSourceImageKeepsRenderedListsApart(t *testing.T) {
	// The rendered element b is found by its name, the unnamed one after it
	// by its position: both lead to the second source element, whose list is
	// shorter than the second rendered one.
	var rendered map[string]any
	require.NoError(t, yaml.Unmarshal([]byte("spec:\n  pods:\n  - name: b\n    containers:\n    - {name: c, image: nginx}\n"+
		"  - containers:\n    - {name: c, image: nginx}\n    - {name: d, image: redis}\n"), &rendered))
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("spec:\n  pods:\n  - containers:\n    - {name: e, image: x}\n"+
		"  - name: b\n    containers:\n    - {name: c, image: nginx}\n"), &doc))
	w := &patchWriter{rendered: rendered}
	lists := map[listKey]*listNames{}
	key := func(k string) model.KustomizePatchStep { return model.KustomizePatchStep{Key: k} }
	index := func(i int) model.KustomizePatchStep {
		return model.KustomizePatchStep{Kind: model.PatchIndex, Index: i}
	}
	steps, value, ok := w.sourceImage(&doc, []model.KustomizePatchStep{key("spec"), key("pods"), index(0), key("containers"), index(0), key("image")},
		&model.KustomizePatches{}, lists)
	require.True(t, ok)
	require.Equal(t, "nginx", value)
	require.Equal(t, "spec.pods.[0=b].containers.[0=c].image", describeSteps(steps))
	_, _, ok = w.sourceImage(&doc, []model.KustomizePatchStep{key("spec"), key("pods"), index(1), key("containers"), index(1), key("image")},
		&model.KustomizePatches{}, lists)
	require.False(t, ok, "the source holds no element d there")
}

const (
	helmTestChart    = "apiVersion: v2\nname: web\nversion: 0.1.0\n"
	helmTestTemplate = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}-web\n" +
		"  namespace: {{ .Release.Namespace }}\nspec:\n  replicas: {{ .Values.replicas }}\n  template:\n    spec:\n" +
		"      containers:\n        - name: web\n          image: {{ .Values.image }}\n"
)

// helmTree is a kustomization at o/ whose chart is vendored at its chart home.
func helmTree(kustomization string, extra map[string]string) map[string]string {
	files := map[string]string{
		"o/kustomization.yaml":               kustomization,
		"o/charts/web/Chart.yaml":            helmTestChart,
		"o/charts/web/values.yaml":           "replicas: 1\nimage: nginx\n",
		"o/charts/web/templates/deploy.yaml": helmTestTemplate,
	}
	for p, c := range extra {
		files[p] = c
	}
	return files
}

// inflatedDeployment renders files and returns the only Deployment of o.
func inflatedDeployment(t *testing.T, files map[string]string) (*Result, model.ResolvedHelm) {
	t.Helper()
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	return res, res.Documents[0]
}

// TestRenderHelmChartsVendored inflates a vendored chart in process, as
// `helm template` would for the entry, and runs the kustomization's
// transformers on what it makes. Its objects are generated: they answer at the
// helmCharts entry, and the chart's own files are not consumed by the render.
func TestRenderHelmChartsVendored(t *testing.T) {
	res, doc := inflatedDeployment(t, helmTree("namePrefix: dev-\nnamespace: prod\nimages:\n  - name: nginx\n    newTag: \"1.27\"\n"+
		"helmCharts:\n  - name: web\n    releaseName: rel\n    namespace: staging\n    valuesInline:\n      replicas: 3\n", nil))
	require.Equal(t, "dev-rel-web", doc.Kustomize.RenderedName)
	require.Equal(t, "staging", doc.Kustomize.RenderedNamespace, "the namespace Helm rendered stays: the transformer leaves Helm objects alone")
	require.NotContains(t, string(doc.Content), "helm-generated")
	require.Contains(t, string(doc.Content), "replicas: 3")
	require.Contains(t, string(doc.Content), "image: nginx:1.27", "the images transformer applies to the chart's objects")
	require.Equal(t, &model.KustomizeGenerator{Kind: "HelmChart", Name: "web"}, doc.Kustomize.Generator)
	require.Equal(t, filepath.Join(res.Root, "kustomization.yaml"), doc.FileName)
	require.Negative(t, doc.SourceDocumentIndex)
	require.Zero(t, res.MappingFailures)
	for _, read := range res.Reads {
		require.NotContains(t, read, "charts", "the chart stays with the raw scan of its own")
		require.NotContains(t, read, inflatedFilePrefix)
	}
}

// TestRenderHelmChartsValues builds the values as Kustomize does: the chart's
// values.yaml under valuesFile, valuesInline over (or under) them as
// valuesMerge says, additionalValuesFiles last.
func TestRenderHelmChartsValues(t *testing.T) {
	files := map[string]string{
		"o/vals.yaml": "replicas: 5\nimage: file\n",
		"o/more.yaml": "image: more\n",
	}
	for name, c := range map[string]struct{ entry, replicas, image string }{
		"chart defaults":          {"", "replicas: 1", "image: nginx"},
		"inline over defaults":    {"    valuesInline: {replicas: 3}\n", "replicas: 3", "image: nginx"},
		"values file instead":     {"    valuesFile: vals.yaml\n", "replicas: 5", "image: file"},
		"inline over file":        {"    valuesFile: vals.yaml\n    valuesInline: {replicas: 3}\n", "replicas: 3", "image: file"},
		"merge: file over inline": {"    valuesFile: vals.yaml\n    valuesMerge: merge\n    valuesInline: {replicas: 3}\n", "replicas: 5", "image: file"},
		"replace: inline only":    {"    valuesFile: vals.yaml\n    valuesMerge: replace\n    valuesInline: {replicas: 3}\n", "replicas: 3", "image: nginx"},
		"additional files last":   {"    valuesFile: vals.yaml\n    additionalValuesFiles: [more.yaml]\n", "replicas: 5", "image: more"},
	} {
		t.Run(name, func(t *testing.T) {
			_, doc := inflatedDeployment(t, helmTree("helmCharts:\n  - name: web\n"+c.entry, files))
			require.Contains(t, string(doc.Content), c.replicas)
			require.Contains(t, string(doc.Content), c.image)
		})
	}
}

// TestRenderHelmChartsLocations finds a chart where Kustomize does: at the
// chart home of helmGlobals, and below name-version when it has a repo and a
// version, and from a base the root loads, whose objects answer at the base.
func TestRenderHelmChartsLocations(t *testing.T) {
	moved := func(files map[string]string, from, to string) map[string]string {
		out := map[string]string{}
		for p, c := range files {
			out[strings.Replace(p, from, to, 1)] = c
		}
		return out
	}
	t.Run("chart home", func(t *testing.T) {
		_, doc := inflatedDeployment(t, moved(helmTree("helmGlobals:\n  chartHome: vendor\nhelmCharts:\n  - name: web\n", nil), "o/charts", "o/vendor"))
		require.Equal(t, "web-web", doc.Kustomize.RenderedName)
	})
	t.Run("versioned chart pulled from a repo", func(t *testing.T) {
		_, doc := inflatedDeployment(t, moved(helmTree("helmCharts:\n  - name: web\n    version: 1.2.3\n    repo: https://example.invalid/charts\n", nil),
			"o/charts/web", "o/charts/web-1.2.3/web"))
		require.Equal(t, "web-web", doc.Kustomize.RenderedName)
	})
	t.Run("base loaded by the root", func(t *testing.T) {
		files := moved(helmTree("helmCharts:\n  - name: web\n", nil), "o/", "base/")
		files["o/kustomization.yaml"] = "namePrefix: dev-\nresources:\n  - ../base\n"
		res, doc := inflatedDeployment(t, files)
		require.Equal(t, "dev-web-web", doc.Kustomize.RenderedName)
		require.Equal(t, filepath.Join(filepath.Dir(res.Root), "base", "kustomization.yaml"), doc.FileName)
	})
}

// TestRenderHelmChartsFailClosed fails the root, as it was before charts were
// inflated, whenever Kustomize would need helm or a network to render, or the
// entry cannot be rendered as written.
func TestRenderHelmChartsFailClosed(t *testing.T) {
	noChart := func(kustomization string) map[string]string {
		return map[string]string{"o/kustomization.yaml": kustomization}
	}
	for name, c := range map[string]struct {
		files  map[string]string
		reason string
	}{
		"chart not vendored": {noChart("helmCharts:\n  - name: web\n    repo: https://example.invalid/charts\n    version: 1.0.0\n"), ReasonValidation},
		"chart only at its home, not where a versioned pull goes": {helmTree("helmCharts:\n  - name: web\n    version: 1.0.0\n    repo: https://example.invalid/charts\n", nil), ReasonValidation},
		"name template":                   {helmTree("helmCharts:\n  - name: web\n    nameTemplate: \"{{ randAlphaNum 5 }}\"\n", nil), ReasonValidation},
		"name is a path":                  {helmTree("helmCharts:\n  - name: ../web\n", nil), ReasonValidation},
		"unknown merge":                   {helmTree("helmCharts:\n  - name: web\n    valuesMerge: sideways\n", nil), ReasonValidation},
		"chart home url":                  {helmTree("helmGlobals:\n  chartHome: https://example.invalid/c\nhelmCharts:\n  - name: web\n", nil), ReasonValidation},
		"values file escapes":             {helmTree("helmCharts:\n  - name: web\n    valuesFile: ../../../../../../../../etc/hosts\n", nil), ReasonValidation},
		"values file missing":             {helmTree("helmCharts:\n  - name: web\n    valuesFile: nope.yaml\n", nil), ReasonRenderError},
		"values file invalid":             {helmTree("helmCharts:\n  - name: web\n    valuesFile: bad.yaml\n", map[string]string{"o/bad.yaml": "a: [\n"}), ReasonRenderError},
		"template fails":                  {helmTree("helmCharts:\n  - name: web\n", map[string]string{"o/charts/web/templates/deploy.yaml": "{{ fail \"no\" }}\n"}), ReasonRenderError},
		"a real file has the served name": {helmTree("helmCharts:\n  - name: web\n", map[string]string{"o/" + inflatedFileName(0): deployment}), ReasonValidation},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, writeTree(t, c.files), "o")
			var re *RenderError
			require.ErrorAs(t, err, &re)
			require.Equal(t, c.reason, re.Reason)
		})
	}
}

// TestRenderHelmChartsNamespace hands helm the namespace Kustomize does: the
// entry's, else the kustomization's, else the one a kustomization above it
// sets; and Helm's objects keep what the chart gave them, as the namespace
// transformer skips them.
func TestRenderHelmChartsNamespace(t *testing.T) {
	configMap := map[string]string{"o/charts/web/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bare\n"}
	namespacesOf := func(t *testing.T, dir string) map[string]string {
		t.Helper()
		res, err := render(t, dir, "o")
		require.NoError(t, err)
		got := map[string]string{}
		for _, d := range res.Documents {
			got[d.Kustomize.Kind] = d.Kustomize.RenderedNamespace
		}
		return got
	}
	namespaces := func(t *testing.T, files map[string]string) map[string]string {
		t.Helper()
		return namespacesOf(t, writeTree(t, files))
	}
	t.Run("the kustomization's namespace", func(t *testing.T) {
		require.Equal(t, map[string]string{"Deployment": "prod", "ConfigMap": ""},
			namespaces(t, helmTree("namespace: prod\nhelmCharts:\n  - name: web\n", configMap)))
	})
	t.Run("the entry's own wins", func(t *testing.T) {
		require.Equal(t, map[string]string{"Deployment": "own", "ConfigMap": ""},
			namespaces(t, helmTree("namespace: prod\nhelmCharts:\n  - name: web\n    namespace: own\n", configMap)))
	})
	t.Run("inherited from the overlay that loads a base", func(t *testing.T) {
		files := map[string]string{}
		for p, c := range helmTree("helmCharts:\n  - name: web\n", nil) {
			files[strings.Replace(p, "o/", "base/", 1)] = c
		}
		files["o/kustomization.yaml"] = "namespace: prod\nresources:\n  - ../base\n"
		require.Equal(t, "prod", namespaces(t, files)["Deployment"])
	})
	t.Run("below a base two overlays share, under two namespaces, fails closed", func(t *testing.T) {
		files := map[string]string{}
		for p, c := range helmTree("helmCharts:\n  - name: web\n", nil) {
			files[strings.Replace(p, "o/", "base/", 1)] = c
		}
		files["o/kustomization.yaml"] = "resources:\n  - ../a\n  - ../b\n"
		files["mid/kustomization.yaml"] = "resources:\n  - ../base\n"
		files["a/kustomization.yaml"] = "namespace: one\nnameSuffix: -a\nresources:\n  - ../mid\n"
		files["b/kustomization.yaml"] = "namespace: two\nnameSuffix: -b\nresources:\n  - ../mid\n"
		_, err := render(t, writeTree(t, files), "o")
		var re *RenderError
		require.ErrorAs(t, err, &re)
		require.Equal(t, ReasonValidation, re.Reason)
	})
	t.Run("a kustomization linked from two directories is walked from each", func(t *testing.T) {
		files := map[string]string{"o/kustomization.yaml": "namespace: prod\nresources:\n  - ../a\n  - ../b\n", "a/kustomization.yaml": "resources:\n  - sub\n"}
		for _, side := range []string{"a", "b"} {
			files[side+"/sub/kustomization.yaml"] = "namePrefix: " + side + "-\nhelmCharts:\n  - name: web\n"
			for p, c := range helmTree("", nil) {
				if !strings.HasSuffix(p, "kustomization.yaml") {
					files[strings.Replace(p, "o/", side+"/sub/", 1)] = c
				}
			}
		}
		dir := writeTree(t, files)
		// b/'s kustomization is a link to a/'s: its "sub" is b/sub, not a/sub.
		if err := os.Symlink(filepath.Join(dir, "a", "kustomization.yaml"), filepath.Join(dir, "b", "kustomization.yaml")); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		res, err := render(t, dir, "o")
		require.NoError(t, err)
		got := map[string]string{}
		for _, d := range res.Documents {
			got[d.Kustomize.RenderedName] = d.Kustomize.RenderedNamespace
		}
		require.Equal(t, map[string]string{"a-web-web": "prod", "b-web-web": "prod"}, got)
	})
	t.Run("a link to a directory is followed from where it points", func(t *testing.T) {
		files := map[string]string{
			"o/kustomization.yaml":       "namespace: prod\nresources:\n  - ../x/link\n",
			"y/real/kustomization.yaml":  "resources:\n  - ../base\n",
			"y/base/kustomization.yaml":  "helmCharts:\n  - name: web\n",
			"x/other/kustomization.yaml": "resources: []\n",
		}
		for p, c := range helmTree("", nil) {
			if !strings.HasSuffix(p, "kustomization.yaml") {
				files[strings.Replace(p, "o/", "y/base/", 1)] = c
			}
		}
		dir := writeTree(t, files)
		if err := os.Symlink(filepath.Join(dir, "y", "real"), filepath.Join(dir, "x", "link")); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		require.Equal(t, "prod", namespacesOf(t, dir)["Deployment"])
	})
	t.Run("the items of a typed list keep their namespace", func(t *testing.T) {
		list := map[string]string{"o/charts/web/templates/deploy.yaml": "apiVersion: apps/v1\nkind: DeploymentList\nitems:\n" +
			"  - apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: item\n      namespace: kept\n"}
		require.Equal(t, map[string]string{"Deployment": "kept"},
			namespaces(t, helmTree("namespace: prod\nhelmCharts:\n  - name: web\n", list)))
	})
	t.Run("reached under two namespaces fails closed", func(t *testing.T) {
		files := map[string]string{}
		for p, c := range helmTree("helmCharts:\n  - name: web\n", nil) {
			files[strings.Replace(p, "o/", "base/", 1)] = c
		}
		files["o/kustomization.yaml"] = "resources:\n  - ../a\n  - ../b\n"
		files["a/kustomization.yaml"] = "namespace: one\nnameSuffix: -a\nresources:\n  - ../base\n"
		files["b/kustomization.yaml"] = "namespace: two\nnameSuffix: -b\nresources:\n  - ../base\n"
		_, err := render(t, writeTree(t, files), "o")
		var re *RenderError
		require.ErrorAs(t, err, &re)
		require.Equal(t, ReasonValidation, re.Reason)
	})
}

// TestRenderHelmChartsSharedBase renders a base with a chart that two overlays
// load, as Kustomize does, and keeps each overlay's objects apart.
func TestRenderHelmChartsSharedBase(t *testing.T) {
	files := map[string]string{
		"o/kustomization.yaml": "resources:\n  - ../a\n  - ../b\n",
		"a/kustomization.yaml": "nameSuffix: -a\nresources:\n  - ../base\n",
		"b/kustomization.yaml": "nameSuffix: -b\nresources:\n  - ../base\n",
	}
	for p, c := range helmTree("helmCharts:\n  - name: web\n", nil) {
		files[strings.Replace(p, "o/", "base/", 1)] = c
	}
	res, err := render(t, writeTree(t, files), "o")
	require.NoError(t, err)
	var names []string
	for _, d := range res.Documents {
		names = append(names, d.Kustomize.RenderedName)
	}
	require.ElementsMatch(t, []string{"web-web-a", "web-web-b"}, names)
}

// TestRenderHelmChartsAsKustomize follows what Kustomize and helm do with an
// entry's settings, so that the scanner never builds what they refuse.
func TestRenderHelmChartsAsKustomize(t *testing.T) {
	t.Run("a values file replaced by inline values is not read", func(t *testing.T) {
		_, doc := inflatedDeployment(t, helmTree("helmCharts:\n  - name: web\n    valuesFile: bad.yaml\n    valuesMerge: replace\n"+
			"    valuesInline: {replicas: 4}\n", map[string]string{"o/bad.yaml": "a: [\n"}))
		require.Contains(t, string(doc.Content), "replicas: 4")
	})
	fails := map[string]map[string]string{
		"an unparsable kubeVersion": helmTree("helmCharts:\n  - name: web\n    kubeVersion: not-a-version\n", nil),
		"a kubeVersion the chart excludes": helmTree("helmCharts:\n  - name: web\n    kubeVersion: v1.20.0\n",
			map[string]string{"o/charts/web/Chart.yaml": helmTestChart + "kubeVersion: '>=1.25.0'\n"}),
		"a declared dependency that is missing": helmTree("helmCharts:\n  - name: web\n",
			map[string]string{"o/charts/web/Chart.yaml": helmTestChart + "dependencies:\n  - name: db\n    version: 1.0.0\n    repository: https://example.invalid\n"}),
	}
	for name, files := range fails {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, writeTree(t, files), "o")
			var re *RenderError
			require.ErrorAs(t, err, &re)
			require.Equal(t, ReasonRenderError, re.Reason)
		})
	}
}

// TestRenderHelmChartsConfined reads a chart through the confined filesystem: a
// link inside it that leaves the repository is not followed.
func TestRenderHelmChartsConfined(t *testing.T) {
	outside := writeTree(t, map[string]string{"leak.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: leaked\n"})
	dir := writeTree(t, helmTree("helmCharts:\n  - name: web\n", nil))
	if err := os.Symlink(filepath.Join(outside, "leak.yaml"), filepath.Join(dir, "o", "charts", "web", "templates", "leak.yaml")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
	require.NotContains(t, string(res.Documents[0].Content), "leaked")
}

// TestRenderHelmChartsAsKustomizeBuilds refuses what Kustomize and helm build
// differently: a chart whose own kubeVersion constraint the default version
// does not satisfy, a generator merging into an object only a chart makes, and
// an abandoned render that would go on inflating.
func TestRenderHelmChartsAsKustomizeBuilds(t *testing.T) {
	t.Run("the default version is checked against the chart's constraint", func(t *testing.T) {
		_, err := render(t, writeTree(t, helmTree("helmCharts:\n  - name: web\n",
			map[string]string{"o/charts/web/Chart.yaml": helmTestChart + "kubeVersion: '<1.20.0'\n"})), "o")
		var re *RenderError
		require.ErrorAs(t, err, &re)
		require.Equal(t, ReasonRenderError, re.Reason)
	})
	cm := map[string]string{"o/charts/web/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: made\n"}
	t.Run("a generator merging into a chart's object", func(t *testing.T) {
		_, err := render(t, writeTree(t, helmTree("helmCharts:\n  - name: web\nconfigMapGenerator:\n  - name: made\n    behavior: merge\n    literals:\n      - A=b\n", cm)), "o")
		var re *RenderError
		require.ErrorAs(t, err, &re)
		require.Equal(t, ReasonRenderError, re.Reason)
	})
	t.Run("a generator merging into the same name in another namespace renders", func(t *testing.T) {
		files := helmTree("resources:\n  - base.yaml\nhelmCharts:\n  - name: web\nconfigMapGenerator:\n  - name: made\n    namespace: blue\n    behavior: merge\n    literals:\n      - A=b\n", cm)
		files["o/base.yaml"] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: made\n  namespace: blue\n"
		_, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
	})
	t.Run("a generator merging into another object renders", func(t *testing.T) {
		files := helmTree("resources:\n  - base.yaml\nhelmCharts:\n  - name: web\nconfigMapGenerator:\n  - name: base\n    behavior: merge\n    literals:\n      - A=b\n", cm)
		files["o/base.yaml"] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: base\n"
		_, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
	})
	t.Run("an ended context starts no chart", func(t *testing.T) {
		dir := writeTree(t, helmTree("helmCharts:\n  - name: web\n", nil))
		k, err := decodeKustomization([]byte("helmCharts:\n  - name: web\n"))
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := NewRenderer(vfs.Default(), dir, 5<<20)
		a := &adapter{fsys: r.fsys, root: r.confine, cache: r.cache, reads: map[string]struct{}{}, ctx: ctx}
		_, err = a.inflateCharts(k, filepath.Join(dir, "o"), "")
		require.ErrorIs(t, err, errRefused)
		require.Equal(t, ReasonTimeout, a.reason)
	})
	t.Run("siblings of a chart keep their source document", func(t *testing.T) {
		files := helmTree("resources:\n  - own.yaml\nhelmCharts:\n  - name: web\n", nil)
		files["o/own.yaml"] = strings.Replace(deployment, "name: web", "name: own", 1)
		res, err := render(t, writeTree(t, files), "o")
		require.NoError(t, err)
		for _, d := range res.Documents {
			if d.Kustomize.RenderedName == "own" {
				require.GreaterOrEqual(t, d.SourceDocumentIndex, 0)
			}
		}
	})
}

// TestRenderHelmChartsLinkLoop fails a chart whose directory links back to
// itself at once, and leaves the renderer able to render the next root: the walk
// of such a chart never ends, and an abandoned render keeps the render lock.
func TestRenderHelmChartsLinkLoop(t *testing.T) {
	files := helmTree("helmCharts:\n  - name: web\n", nil)
	for p, c := range helmTree("helmCharts:\n  - name: web\n", nil) {
		files[strings.Replace(p, "o/", "q/", 1)] = c
	}
	dir := writeTree(t, files)
	templates := filepath.Join(dir, "o", "charts", "web", "templates")
	for _, name := range []string{"l1", "l2"} {
		if err := os.Symlink(".", filepath.Join(templates, name)); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
	}
	// A link above the chart is cut one level later, where it comes back to it.
	if err := os.Symlink(filepath.Join("..", "..", ".."), filepath.Join(templates, "up")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	r := NewRenderer(vfs.Default(), dir, 5<<20)
	start := time.Now()
	_, err := r.Render(context.Background(), filepath.Join(dir, "o"), nil)
	var re *RenderError
	require.ErrorAs(t, err, &re)
	require.Equal(t, ReasonRenderError, re.Reason)
	require.Less(t, time.Since(start), 10*time.Second)
	res, err := r.Render(context.Background(), filepath.Join(dir, "q"), nil)
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
}

// TestRenderHelmChartsIgnoredLink renders a chart that links to a directory
// above it which its .helmignore leaves out, as Helm does.
func TestRenderHelmChartsIgnoredLink(t *testing.T) {
	dir := writeTree(t, helmTree("helmCharts:\n  - name: web\n", map[string]string{"o/charts/web/.helmignore": "overlay\n"}))
	if err := os.Symlink(filepath.Join("..", ".."), filepath.Join(dir, "o", "charts", "web", "overlay")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	res, err := render(t, dir, "o")
	require.NoError(t, err)
	require.Len(t, res.Documents, 1)
}

// TestRenderBuiltinTransformerWriters maps an object under a builtin
// transformer configuration by the flag of the field it stands for: labels
// and annotations, images, replicas. One that may rename, or write a field its
// flag does not cover, may write anything.
func TestRenderBuiltinTransformerWriters(t *testing.T) {
	const head = "apiVersion: builtin\nmetadata:\n  name: t\n"
	for name, tc := range map[string]struct {
		config, kustomization string
		want                  model.KustomizeWriters
	}{
		"labels": {"kind: LabelTransformer\nlabels: {a: b}\nfieldSpecs:\n  - path: metadata/labels\n    create: true\n" +
			"  - path: spec/template/metadata/labels\n    kind: Deployment\n", "", model.KustomizeWriters{Metadata: true}},
		"labels, none":       {"kind: LabelTransformer\nfieldSpecs:\n  - path: metadata/name\n", "", model.KustomizeWriters{}},
		"labels elsewhere":   {"kind: LabelTransformer\nlabels: {a: b}\nfieldSpecs:\n  - path: spec/strategy\n    create: true\n", "", model.KustomizeWriters{Any: true}},
		"image tag":          {"kind: ImageTagTransformer\nimageTag: {name: nginx, newTag: v2}\n", "", model.KustomizeWriters{Images: true}},
		"replicas":           {"kind: ReplicaCountTransformer\nreplica: {name: web, count: 3}\nfieldSpecs:\n  - path: spec/replicas\n", "", model.KustomizeWriters{Replicas: true}},
		"replicas elsewhere": {"kind: ReplicaCountTransformer\nreplica: {name: web, count: 3}\nfieldSpecs:\n  - path: spec/paused\n", "", model.KustomizeWriters{Any: true}},
		// The labels entry set the value too, but is not the last writer.
		"after a labels entry": {"kind: LabelTransformer\nlabels: {a: b}\nfieldSpecs:\n  - path: metadata/labels\n",
			"labels:\n  - pairs: {a: b}\n", model.KustomizeWriters{Metadata: true}},
		"prefix": {"kind: PrefixTransformer\nprefix: x-\nfieldSpecs:\n  - path: metadata/name\n", "", model.KustomizeWriters{Any: true}},
		// A label an image is written to may change what patches select.
		"image tag in a label": {"kind: ImageTagTransformer\nimageTag: {name: nginx, newTag: v2}\nfieldSpecs:\n  - path: metadata/labels/image\n",
			"", model.KustomizeWriters{Images: true, Metadata: true}},
	} {
		t.Run(name, func(t *testing.T) {
			a := objectOf(t, map[string]string{
				"o/kustomization.yaml": "resources:\n  - deploy.yaml\ntransformers:\n  - t.yaml\n" + tc.kustomization,
				"o/t.yaml":             head + tc.config, "o/deploy.yaml": deployment,
			}, "Deployment")
			if tc.want.Any {
				require.True(t, a.Writers.Any)
				return
			}
			require.Equal(t, tc.want, a.Writers)
			require.Empty(t, a.Patches.Nodes, "no entry is followed under a transformer")
		})
	}
}
