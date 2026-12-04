/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

func TestFileFunctionsConfined(t *testing.T) {
	t.Parallel()

	root := "mod"
	fsys := vfs.NewMemFS(map[string][]byte{
		"mod/note.txt":        []byte("hello"),
		"mod/a.txt":           []byte("a"),
		"mod/b.txt":           []byte("b"),
		"mod/sub/a.txt":       []byte("inner"),
		"mod/tmpl.tftpl":      []byte("hi ${name}"),
		"mod/files/hello.txt": []byte("h"),
		"mod/files/world.txt": []byte("w"),
		"outside/secret":      []byte("nope"),
		"mod/bin.dat":         {0xff, 0xfe},
	})
	funcs := EvalFuncs(root, fsys)

	got, err := funcs["file"].Call([]cty.Value{cty.StringVal("note.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("hello")) {
		t.Fatalf("file = %#v", got)
	}

	got, err = funcs["fileexists"].Call([]cty.Value{cty.StringVal("note.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.True) {
		t.Fatalf("fileexists = %#v", got)
	}

	got, err = funcs["fileexists"].Call([]cty.Value{cty.StringVal("missing.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.False) {
		t.Fatalf("fileexists missing = %#v", got)
	}

	requireRefused(t, funcs["file"], cty.StringVal("../outside/secret"))
	requireRefused(t, funcs["fileexists"], cty.StringVal("../outside/secret"))

	if _, err = funcs["file"].Call([]cty.Value{cty.StringVal("bin.dat")}); err == nil {
		t.Fatal("file non-utf8: expected error")
	}
	got, err = funcs["filebase64"].Call([]cty.Value{cty.StringVal("bin.dat")})
	if err != nil {
		t.Fatal(err)
	}
	if got.AsString() == "" {
		t.Fatal("filebase64 empty")
	}

	got, err = funcs["fileset"].Call([]cty.Value{cty.StringVal("."), cty.StringVal("*.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !setHas(got, "note.txt") {
		t.Fatalf("fileset *.txt = %#v", got)
	}
	if setHas(got, "sub/a.txt") {
		t.Fatalf("fileset *.txt should not include nested: %#v", got)
	}

	got, err = funcs["fileset"].Call([]cty.Value{cty.StringVal("."), cty.StringVal("**/*.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !setHas(got, "note.txt") || !setHas(got, "sub/a.txt") {
		t.Fatalf("fileset **/*.txt = %#v", got)
	}

	got, err = funcs["fileset"].Call([]cty.Value{cty.StringVal("."), cty.StringVal("**/[ab].txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !setHas(got, "a.txt") || !setHas(got, "b.txt") || !setHas(got, "sub/a.txt") {
		t.Fatalf("fileset **/[ab].txt = %#v", got)
	}
	if setHas(got, "note.txt") {
		t.Fatalf("fileset **/[ab].txt should not include note.txt: %#v", got)
	}

	got, err = funcs["fileset"].Call([]cty.Value{cty.StringVal("."), cty.StringVal("files/{hello,world}.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !setHas(got, "files/hello.txt") || !setHas(got, "files/world.txt") {
		t.Fatalf("fileset files/{hello,world}.txt = %#v", got)
	}

	got, err = funcs["abspath"].Call([]cty.Value{cty.StringVal("note.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if got.AsString() != "mod/note.txt" {
		t.Fatalf("abspath = %q", got.AsString())
	}
	got, err = funcs["file"].Call([]cty.Value{got})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("hello")) {
		t.Fatalf("file(abspath) = %#v", got)
	}

	got, err = funcs["filemd5"].Call([]cty.Value{cty.StringVal("note.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("5d41402abc4b2a76b9719d911017c592")) {
		t.Fatalf("filemd5 = %#v", got)
	}

	got, err = funcs["templatefile"].Call([]cty.Value{
		cty.StringVal("tmpl.tftpl"),
		cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("world")}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("hi world")) {
		t.Fatalf("templatefile = %#v", got)
	}
}

func TestConfinePath(t *testing.T) {
	t.Parallel()

	fsys := vfs.NewMemFS(map[string][]byte{"mod/note.txt": []byte("x")})
	got, err := confinePath("mod", "mod", fsys, "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.ToSlash(got) != "mod/note.txt" {
		t.Fatalf("confinePath = %q", got)
	}
	if _, err = confinePath("mod", "mod", fsys, "../outside"); err == nil {
		t.Fatal("expected escape error")
	}
	if _, err = confinePath("mod", "mod", fsys, filepath.Join(os.TempDir(), "passwd")); err == nil {
		t.Fatal("expected absolute escape error")
	}
}

func TestFileRejectsSymlinkEscape(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	funcs := EvalFuncs(root, vfs.DiskFS{})
	requireRefused(t, funcs["file"], cty.StringVal("link.txt"))
	requireRefused(t, funcs["fileexists"], cty.StringVal("link.txt"))
}

// requireRefused checks a refused read is unknown, as Terraform would read the file.
func requireRefused(t *testing.T, fn function.Function, args ...cty.Value) {
	t.Helper()
	got, err := fn.Call(args)
	if err != nil {
		t.Fatalf("refused read: %v, want an unknown result", err)
	}
	if got.IsKnown() {
		t.Fatalf("refused read = %#v, want unknown", got)
	}
	if got.Type() == cty.DynamicPseudoType {
		return
	}
	// The file functions never return null in Terraform.
	if isNull := got.Equals(cty.NullVal(got.Type())); !isNull.IsKnown() || isNull.True() {
		t.Fatalf("refused read: comparison with null = %#v, want a known false", isNull)
	}
}

func TestRefusedReadsAreUnknownAndMissingFilesErrors(t *testing.T) {
	t.Parallel()

	fsys := vfs.NewMemFS(map[string][]byte{
		"mod/note.txt":   []byte("hello"),
		"outside/secret": []byte("nope"),
	})
	funcs := EvalFuncs("mod", fsys)
	vars := cty.EmptyObjectVal
	for _, name := range []string{
		"file", "filebase64", "filemd5", "filesha1", "filesha256", "filesha512", "filebase64sha256", "filebase64sha512",
	} {
		requireRefused(t, funcs[name], cty.StringVal("../outside/secret"))
		requireRefused(t, funcs[name], cty.StringVal(filepath.Join(os.TempDir(), "passwd")))
		if _, err := funcs[name].Call([]cty.Value{cty.StringVal("missing.txt")}); err == nil {
			t.Fatalf("%s of a missing file: want an error, as in Terraform", name)
		}
	}
	requireRefused(t, funcs["fileexists"], cty.StringVal("../outside/secret"))
	requireRefused(t, funcs["fileset"], cty.StringVal("../outside"), cty.StringVal("*"))
	requireRefused(t, funcs["templatefile"], cty.StringVal("../outside/secret"), vars)
	if _, err := funcs["templatefile"].Call([]cty.Value{cty.StringVal("missing.tftpl"), vars}); err == nil {
		t.Fatal("templatefile of a missing file: want an error, as in Terraform")
	}
}

func TestFileFollowsInternalSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "note.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	funcs := EvalFuncs(root, vfs.DiskFS{})
	got, err := funcs["file"].Call([]cty.Value{cty.StringVal("link.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("hello")) {
		t.Fatalf("file internal symlink = %#v", got)
	}
}

func matchGlob(pattern, name string) (bool, error) {
	matchers, err := compileGlob(pattern)
	if err != nil {
		return false, err
	}
	return matchCompiledGlob(matchers, name)
}

func TestMatchGlobCharacterClass(t *testing.T) {
	t.Parallel()

	ok, err := matchGlob("**/[ab].txt", "sub/a.txt")
	if err != nil || !ok {
		t.Fatalf("**/[ab].txt vs sub/a.txt: ok=%v err=%v", ok, err)
	}
	ok, err = matchGlob("**/[ab].txt", "note.txt")
	if err != nil || ok {
		t.Fatalf("**/[ab].txt vs note.txt: ok=%v err=%v", ok, err)
	}
	ok, err = matchGlob("[ab].txt", "a.txt")
	if err != nil || !ok {
		t.Fatalf("[ab].txt vs a.txt: ok=%v err=%v", ok, err)
	}
	ok, err = matchGlob("files/{hello,world}.txt", "files/hello.txt")
	if err != nil || !ok {
		t.Fatalf("{hello,world} vs hello: ok=%v err=%v", ok, err)
	}
	ok, err = matchGlob("example/path**/file.tf", "example/pathX/file.tf")
	if err != nil || !ok {
		t.Fatalf("path** should behave like path*: ok=%v err=%v", ok, err)
	}
	ok, err = matchGlob("example/path**/file.tf", "example/pathX/nested/file.tf")
	if err != nil || ok {
		t.Fatalf("path** should not recurse: ok=%v err=%v", ok, err)
	}
}

func TestMatchGlobBraceContext(t *testing.T) {
	t.Parallel()

	// Escaped braces are literals, not alternation groups.
	ok, err := matchGlob(`\{a}.txt`, `{a}.txt`)
	if err != nil || !ok {
		t.Fatalf(`\{a}.txt vs {a}.txt: ok=%v err=%v`, ok, err)
	}
	ok, err = matchGlob(`\{a}.txt`, `a.txt`)
	if err != nil || ok {
		t.Fatalf(`\{a}.txt should not match a.txt: ok=%v err=%v`, ok, err)
	}
	// Braces and commas inside a bracket class are literals.
	ok, err = matchGlob(`[{a]bc}.txt`, `abc}.txt`)
	if err != nil || !ok {
		t.Fatalf(`[{a]bc}.txt vs abc}.txt: ok=%v err=%v`, ok, err)
	}
	ok, err = matchGlob(`[{a]bc}.txt`, `{bc}.txt`)
	if err != nil || !ok {
		t.Fatalf(`[{a]bc}.txt vs {bc}.txt: ok=%v err=%v`, ok, err)
	}
	ok, err = matchGlob(`[{,}].txt`, `,.txt`)
	if err != nil || !ok {
		t.Fatalf(`[{,}].txt vs ,.txt: ok=%v err=%v`, ok, err)
	}
	// Unmatched braces are literals.
	ok, err = matchGlob(`{a.txt`, `{a.txt`)
	if err != nil || !ok {
		t.Fatalf(`{a.txt vs {a.txt: ok=%v err=%v`, ok, err)
	}
	// Escaped commas do not split alternation.
	ok, err = matchGlob(`{a\,b,c}.txt`, `a,b.txt`)
	if err != nil || !ok {
		t.Fatalf(`{a\,b,c}.txt vs a,b.txt: ok=%v err=%v`, ok, err)
	}
	ok, err = matchGlob(`{a\,b,c}.txt`, `c.txt`)
	if err != nil || !ok {
		t.Fatalf(`{a\,b,c}.txt vs c.txt: ok=%v err=%v`, ok, err)
	}
	// Escapes still work in double-star patterns.
	ok, err = matchGlob(`**/\{a}.txt`, `sub/{a}.txt`)
	if err != nil || !ok {
		t.Fatalf(`**/\{a}.txt vs sub/{a}.txt: ok=%v err=%v`, ok, err)
	}
}

func TestCompileGlobIsPrecomputed(t *testing.T) {
	t.Parallel()

	matchers, err := compileGlob(`files/{hello,world}/**/*.txt`)
	if err != nil {
		t.Fatalf("compileGlob: %v", err)
	}
	if len(matchers) != 2 {
		t.Fatalf("expected 2 expanded alternatives, got %d", len(matchers))
	}
	for _, m := range matchers {
		if m.re == nil {
			t.Fatalf("double-star alternative %q should be precompiled", m.pattern)
		}
	}
	ok, err := matchCompiledGlob(matchers, "files/hello/sub/note.txt")
	if err != nil || !ok {
		t.Fatalf("precompiled matchers vs files/hello/sub/note.txt: ok=%v err=%v", ok, err)
	}
	ok, err = matchCompiledGlob(matchers, "files/other/note.txt")
	if err != nil || ok {
		t.Fatalf("precompiled matchers should not match files/other: ok=%v err=%v", ok, err)
	}
}

func TestEvalFuncsWithoutFS(t *testing.T) {
	t.Parallel()

	if _, ok := EvalFuncs("", nil)["file"]; ok {
		t.Fatal("static map should not include file")
	}
	if _, ok := EvalFuncs("", nil)["templatestring"]; !ok {
		t.Fatal("static map should include templatestring")
	}
}

func setHas(v cty.Value, s string) bool {
	for it := v.ElementIterator(); it.Next(); {
		_, ev := it.Element()
		if ev.AsString() == s {
			return true
		}
	}
	return false
}

// Not parallel: it changes the working directory.
func TestFileReadsOverlayOnlyFileUnderRelativeRoot(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	overlay, err := vfs.NewOverlay(vfs.DiskFS{}, map[string][]byte{"generated.txt": []byte("g")})
	if err != nil {
		t.Fatal(err)
	}
	got, err := EvalFuncs(".", overlay)["file"].Call([]cty.Value{cty.StringVal("generated.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("g")) {
		t.Fatalf("file = %#v", got)
	}
}

type copyAll struct{}

func (copyAll) Copies(string) bool    { return true }
func (copyAll) Traverses(string) bool { return true }

func TestConfinePathAcceptsFilesAViewServesFromElsewhere(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mod, unit, secret := filepath.Join(root, "mod"), filepath.Join(root, "unit"), filepath.Join(root, "secret.txt")
	for _, d := range []string{mod, unit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(unit, "acl.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(mod, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	fsys := NewScanFS(vfs.NewWorkingCopy(nil, mod, unit, copyAll{}, "unit"))

	got, err := confinePath(mod, mod, fsys, "acl.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(mod, "acl.txt") {
		t.Fatalf("confinePath = %q", got)
	}
	if _, err = confinePath(mod, mod, fsys, "link.txt"); err == nil {
		t.Fatal("a module's own symlink still may not leave it")
	}
}

func TestFileReadsACopiedFileThroughAWorkingCopy(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mod, unit := filepath.Join(root, "mod"), filepath.Join(root, "unit")
	for _, d := range []string{mod, unit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(unit, "acl.txt"), []byte("copied"), 0o644); err != nil {
		t.Fatal(err)
	}
	funcs := EvalFuncs(mod, vfs.NewWorkingCopy(nil, mod, unit, copyAll{}, "unit"))
	got, err := funcs["file"].Call([]cty.Value{cty.StringVal("acl.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if !got.RawEquals(cty.StringVal("copied")) {
		t.Fatalf("file = %#v", got)
	}
}

func TestFileRefusesACopiedSymlinkLeavingTheExtraDir(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mod, unit := filepath.Join(root, "mod"), filepath.Join(root, "unit")
	for _, d := range []string{mod, unit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(unit, "leak.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	funcs := EvalFuncs(mod, vfs.NewWorkingCopy(nil, mod, unit, copyAll{}, "unit"))
	if _, err := funcs["file"].Call([]cty.Value{cty.StringVal("leak.txt")}); err == nil {
		t.Fatal("file on an escaping copied symlink: expected error")
	}
}

func TestFileRefusesACopiedDirectoryShadowingAnEscapingSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mod, unit := filepath.Join(root, "mod"), filepath.Join(root, "unit")
	for _, d := range []string{mod, filepath.Join(unit, "x")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unit, "x", "y.txt"), []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(mod, "x")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	funcs := EvalFuncs(mod, vfs.NewWorkingCopy(nil, mod, unit, copyAll{}, "unit"))
	if got, err := funcs["file"].Call([]cty.Value{cty.StringVal("x")}); err == nil {
		t.Fatalf("file read the shadowed symlink: %#v", got)
	}
}

func TestFileSetListsACopiedDirectoryReplacingABaseFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mod, unit := filepath.Join(root, "mod"), filepath.Join(root, "unit")
	for _, d := range []string{mod, filepath.Join(unit, "config")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(mod, "config"), []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unit, "config", "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	funcs := EvalFuncs(mod, vfs.NewWorkingCopy(nil, mod, unit, copyAll{}, "unit"))
	got, err := funcs["fileset"].Call([]cty.Value{cty.StringVal("."), cty.StringVal("config/*.json")})
	if err != nil {
		t.Fatal(err)
	}
	if !setHas(got, "config/settings.json") {
		t.Fatalf("fileset = %#v", got)
	}
}
