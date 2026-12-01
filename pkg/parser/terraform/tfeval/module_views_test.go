/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package tfeval

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// notHidden copies every entry without a hidden element.
type notHidden struct{}

func (notHidden) Copies(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func (notHidden) Traverses(rel string) bool { return notHidden{}.Copies(rel) }

// viewFixture is a root calling one module twice, as a and b, and a directory
// of files that join the module for a only.
type viewFixture struct {
	root, mod, unit string
	view            vfs.FS
}

func newViewFixture(t *testing.T) viewFixture {
	root := t.TempDir()
	mod := writeModule(t, root, "mod", map[string]string{
		"main.tf": `
resource "terraform_data" "base" { input = var.name }
resource "terraform_data" "loc" { input = local.tag }
resource "terraform_data" "file" { input = file("${path.module}/data.txt") }
`,
		"variables.tf": `variable "name" { default = "base" }`,
		"locals.tf":    `locals { tag = "base" }`,
		"data.txt":     "base-data",
	})
	unit := writeModule(t, root, "unit", map[string]string{
		"variables.tf": `variable "name" { default = "unit" }`,
		"locals.tf": `
locals { tag = "unit" }
resource "terraform_data" "fromlocals" { input = "l" }
`,
		"extra.tf":   `resource "terraform_data" "extra" { input = "x" }`,
		"data.txt":   "unit-data",
		".hidden.tf": `resource "terraform_data" "hidden" { input = "h" }`,
	})
	writeModule(t, root, ".", map[string]string{"main.tf": `
module "a" { source = "./mod" }
module "b" { source = "./mod" }
`})
	return viewFixture{
		root: root, mod: mod, unit: unit,
		view: vfs.NewWorkingCopy(vfs.DiskFS{}, mod, unit, notHidden{}, "unit-view"),
	}
}

// hook gives the view to module a, and nothing to the others.
func (f viewFixture) hook(calls *[]string) ModuleViews {
	return func(rootDir, callAddr, moduleDir string) vfs.FS {
		if calls != nil {
			*calls = append(*calls, rootDir+"|"+callAddr+"|"+moduleDir)
		}
		if callAddr == "module.a" && moduleDir == f.mod {
			return f.view
		}
		return nil
	}
}

func inputsOf(t *testing.T, resources []ResolvedResource, module string) map[string]string {
	out := map[string]string{}
	for _, r := range resources {
		if r.ModuleAddress != module {
			continue
		}
		if !r.Attributes["input"].IsKnown() {
			out[r.Name] = "<unknown>"
			continue
		}
		out[r.Name] = r.Attributes["input"].AsString()
	}
	return out
}

func TestModuleViews_ModuleSeesTheExtraDirectory(t *testing.T) {
	f := newViewFixture(t)
	e := New()
	e.SetModuleViews(f.hook(nil))
	resources, _, _, err := e.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)

	require.Equal(t, map[string]string{
		"base":       "unit",      // the unit's variables.tf shadows the module's
		"loc":        "unit",      // and its locals.tf
		"file":       "unit-data", // file() reads through the view
		"extra":      "x",
		"fromlocals": "l",
	}, inputsOf(t, resources, "module.a"))

	// Locations name the real files.
	at := map[string]string{}
	for _, r := range resources {
		if r.ModuleAddress == "module.a" {
			at[r.Name] = r.DefinedIn
		}
	}
	require.Equal(t, map[string]string{
		"base":       filepath.Join(f.mod, "main.tf"),
		"loc":        filepath.Join(f.mod, "main.tf"),
		"file":       filepath.Join(f.mod, "main.tf"),
		"extra":      filepath.Join(f.unit, "extra.tf"),
		"fromlocals": filepath.Join(f.unit, "locals.tf"),
	}, at)
}

func TestModuleViews_AnotherCallerOfTheModuleIsUnaffected(t *testing.T) {
	f := newViewFixture(t)
	for name, order := range map[string][]string{"view first": {"module.a", "module.b"}, "view last": {"module.b", "module.a"}} {
		t.Run(name, func(t *testing.T) {
			e := New()
			e.SetModuleViews(f.hook(nil))
			// Evaluate each caller alone in a root of its own so the order is the test's.
			var resources []ResolvedResource
			for _, call := range order {
				name := strings.TrimPrefix(call, "module.")
				src := `module "` + name + `" { source = "../mod" }`
				dir := writeModule(t, f.root, "root-"+name, map[string]string{"main.tf": src})
				got, _, _, err := e.EvaluateModule(t.Context(), dir, nil)
				require.NoError(t, err)
				resources = append(resources, got...)
			}
			// file() is not checked: this root does not contain the unit directory.
			a, b := inputsOf(t, resources, "module.a"), inputsOf(t, resources, "module.b")
			require.Equal(t, "unit", a["base"])
			require.Equal(t, "unit", a["loc"])
			require.Equal(t, "x", a["extra"])
			require.Equal(t, "base", b["base"])
			require.Equal(t, "base", b["loc"])
			require.Equal(t, "base-data", b["file"])
			require.NotContains(t, b, "extra")
		})
	}
}

func TestModuleViews_BothCallersInOneRoot(t *testing.T) {
	f := newViewFixture(t)
	e := New()
	e.SetModuleViews(f.hook(nil))
	resources, _, _, err := e.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"base": "base", "loc": "base", "file": "base-data"}, inputsOf(t, resources, "module.b"))
	for _, r := range resources {
		require.NotEqual(t, "hidden", r.Name, "a hidden file is not copied")
		if r.ModuleAddress == "module.b" {
			require.Equal(t, filepath.Join(f.mod, "main.tf"), r.DefinedIn)
		}
	}
	for _, r := range resources {
		if r.ModuleAddress == "module.b" {
			require.NotEqual(t, "extra", r.Name)
		}
	}
	// The caches keep the two views apart.
	keys := map[string]int{}
	for key := range e.dirCache {
		keys[key]++
	}
	require.Contains(t, keys, f.mod+"\x00.\x00"+vfs.ViewID(f.view), "the view's parse has its own key")
	require.Contains(t, keys, f.mod+"\x00.", "and the plain parse another")
}

func TestModuleViews_HookReceivesTheCall(t *testing.T) {
	f := newViewFixture(t)
	var calls []string
	e := New()
	e.SetModuleViews(f.hook(&calls))
	_, _, _, err := e.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Contains(t, calls, f.root+"|module.a|"+f.mod)
	require.Contains(t, calls, f.root+"|module.b|"+f.mod)
	for _, c := range calls {
		require.NotContains(t, c, f.root+"||", "the root is not a module call")
	}
}

func TestModuleViews_ForkInheritsTheHook(t *testing.T) {
	f := newViewFixture(t)
	e := New()
	e.SetModuleViews(f.hook(nil))
	resources, _, _, err := e.Fork().EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Equal(t, "unit", inputsOf(t, resources, "module.a")["base"])
}

func TestModuleViews_WithoutAViewNothingChanges(t *testing.T) {
	f := newViewFixture(t)
	plain := New()
	resources, _, _, err := plain.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"base": "base", "loc": "base", "file": "base-data"}, inputsOf(t, resources, "module.a"))

	// A hook that never answers behaves as no hook.
	nilHook := New()
	nilHook.SetModuleViews(func(string, string, string) vfs.FS { return nil })
	other, _, _, err := nilHook.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Equal(t, inputsOf(t, resources, "module.a"), inputsOf(t, other, "module.a"))
	require.Equal(t, len(plain.dirCache), len(nilHook.dirCache))
	require.Equal(t, plain.EvalCacheSize(), nilHook.EvalCacheSize())
	for key := range nilHook.dirCache {
		require.Equal(t, 1, strings.Count(key, "\x00"), "no view in the key: %q", key)
	}
	for key := range nilHook.cache {
		require.Empty(t, key.view)
	}
	require.Empty(t, nilHook.viewFuncFS)
}

func TestModuleViews_FilesOfTheViewAreNamedBySource(t *testing.T) {
	f := newViewFixture(t)
	e := NewWithFS(f.view)
	dp := e.parseDir(t.Context(), f.mod, "")
	require.NoError(t, dp.err)
	require.Contains(t, dp.sources, filepath.Join(f.unit, "extra.tf"))
	require.Contains(t, dp.sources, filepath.Join(f.unit, "variables.tf"), "a shadowing file is named by the file that is read")
	require.Contains(t, dp.sources, filepath.Join(f.mod, "main.tf"))
	require.NotContains(t, dp.sources, filepath.Join(f.mod, "extra.tf"))
	require.NotContains(t, dp.sources, filepath.Join(f.mod, "variables.tf"))
	for _, body := range dp.bodies {
		require.NotContains(t, body.SrcRange.Filename, "hidden")
		require.NotEqual(t, filepath.Join(f.mod, "extra.tf"), body.SrcRange.Filename)
	}
}

func TestModuleViews_RootParseNamesFilesBySource(t *testing.T) {
	f := newViewFixture(t)
	dp := NewWithFS(f.view).parseRootDirForModules(t.Context(), f.mod, "")
	require.NoError(t, dp.err)
	require.Contains(t, dp.sources, filepath.Join(f.unit, "variables.tf"))
	require.Contains(t, dp.sources, filepath.Join(f.unit, "locals.tf"))
	require.NotContains(t, dp.sources, filepath.Join(f.mod, "variables.tf"))
}

// certPEM returns a self-signed certificate expiring on the given year.
func certPEM(t *testing.T, year int) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "view"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(year, 6, 15, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestModuleViews_CertificateEnrichmentReadsThroughTheModulesView(t *testing.T) {
	root := t.TempDir()
	mod := writeModule(t, root, "mod", map[string]string{
		"main.tf":         `resource "aws_iam_server_certificate" "c" { certificate_body = "certificate.pem" }`,
		"certificate.pem": certPEM(t, 2031),
	})
	unit := writeModule(t, root, "unit", map[string]string{"certificate.pem": certPEM(t, 2033)})
	writeModule(t, root, ".", map[string]string{"main.tf": `
module "a" { source = "./mod" }
module "b" { source = "./mod" }
`})
	view := vfs.NewWorkingCopy(vfs.DiskFS{}, mod, unit, notHidden{}, "cert-view")
	e := New()
	e.SetModuleViews(func(_, addr, dir string) vfs.FS {
		if addr == "module.a" && dir == mod {
			return view
		}
		return nil
	})
	resources, _, _, err := e.EvaluateModule(t.Context(), root, nil)
	require.NoError(t, err)

	expires := map[string]interface{}{}
	for _, r := range resources {
		if r.Name != "c" {
			continue
		}
		doc := AttributesToDocumentWithContext(t.Context(), &r)
		info, ok := doc["certificate_body"].(map[string]interface{})
		require.True(t, ok, "%s: certificate_body is enriched: %v", r.ModuleAddress, doc["certificate_body"])
		expires[r.ModuleAddress] = info["expiration_date"]
	}
	require.Equal(t, map[string]interface{}{
		"module.a": [3]int{2033, 6, 15}, // the unit's certificate replaces the module's
		"module.b": [3]int{2031, 6, 15},
	}, expires)
}

func TestModuleViews_PlainChildViewOfAnEvaluatorOnAViewReadsItsOwnFiles(t *testing.T) {
	f := newViewFixture(t)
	e := NewWithFS(f.view)
	e.SetModuleViews(func(_, addr, dir string) vfs.FS {
		if addr == "module.a" && dir == f.mod {
			return vfs.DiskFS{}
		}
		return nil
	})
	resources, _, _, err := e.EvaluateModule(t.Context(), f.root, nil)
	require.NoError(t, err)
	require.Equal(t, "base-data", inputsOf(t, resources, "module.a")["file"], "file() reads the plain view, not the evaluator's")
	require.Equal(t, "unit-data", inputsOf(t, resources, "module.b")["file"], "a call without a view keeps the evaluator's")
}

func TestModuleViews_LocalChildOnlyInTheViewIsResolvedThroughIt(t *testing.T) {
	root := t.TempDir()
	mod := writeModule(t, root, "mod", map[string]string{"main.tf": `module "sub" { source = "./sub" }`})
	unit := writeModule(t, root, "unit", nil)
	writeModule(t, unit, "sub", map[string]string{"main.tf": `resource "terraform_data" "copied" { input = "c" }`})
	writeModule(t, root, ".", map[string]string{"main.tf": `
module "a" { source = "./mod" }
module "b" { source = "./mod" }
`})
	view := vfs.NewWorkingCopy(vfs.DiskFS{}, mod, unit, notHidden{}, "unit-view")
	e := New()
	e.SetModuleViews(func(_, addr, dir string) vfs.FS {
		if strings.HasPrefix(addr, "module.a") && strings.HasPrefix(dir, mod) {
			return view
		}
		return nil
	})
	resources, _, _, err := e.EvaluateModule(t.Context(), root, nil)
	require.NoError(t, err)
	require.Equal(t, "c", inputsOf(t, resources, "module.a.module.sub")["copied"], "the caller's view resolves ./sub")
	require.Empty(t, inputsOf(t, resources, "module.b.module.sub"), "without the view, ./sub does not exist")
}

func TestModuleViews_LocalSourceOnlyInTheViewSkipsTheEnvironmentsFallback(t *testing.T) {
	root := t.TempDir()
	envs := writeModule(t, root, "environments", nil)
	mod := writeModule(t, envs, "mod", map[string]string{"main.tf": `module "sub" { source = "./sub" }`})
	// Without ./sub, a caller under environments/ falls back to <parent>/sub.
	writeModule(t, root, "sub", map[string]string{"main.tf": `resource "terraform_data" "fallback" { input = "f" }`})
	unit := writeModule(t, root, "unit", nil)
	writeModule(t, unit, "sub", map[string]string{"main.tf": `resource "terraform_data" "copied" { input = "c" }`})
	writeModule(t, root, ".", map[string]string{"main.tf": `module "a" { source = "./environments/mod" }`})
	view := vfs.NewWorkingCopy(vfs.DiskFS{}, mod, unit, notHidden{}, "unit-view")
	e := New()
	e.SetModuleViews(func(_, _, dir string) vfs.FS {
		if strings.HasPrefix(dir, mod) {
			return view
		}
		return nil
	})
	resources, _, _, err := e.EvaluateModule(t.Context(), root, nil)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"copied": "c"}, inputsOf(t, resources, "module.a.module.sub"), "./sub exists in the caller's view")
}
