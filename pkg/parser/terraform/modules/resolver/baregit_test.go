/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
)

func TestSparseArchiveAcceptsRootDirectoryEntry(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	content := []byte("resource \"test\" \"example\" {}")
	if err := tw.WriteHeader(&tar.Header{
		Name: "main.tf", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(content)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	var extracted int64
	counter := NewResourceBudget(ResourceLimits{MaxPackageFiles: 2}).NewPackageCounter()
	if err := extractRegularFilesWithResourceBudget(&archive, dest, &extracted, counter, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "main.tf")); err != nil {
		t.Fatal(err)
	}
	if counter.Usage().Files != 1 {
		t.Fatalf("expected only the materialized file to be counted, got %+v", counter.Usage())
	}
}

func TestSparseArchiveCountsIgnoredEntryTypes(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "ignored", Typeflag: tar.TypeSymlink, Linkname: "target"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "also-ignored", Typeflag: tar.TypeSymlink, Linkname: "target"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var extracted int64
	counter := NewResourceBudget(ResourceLimits{MaxPackageFiles: 1}).NewPackageCounter()
	err := extractRegularFilesWithResourceBudget(&archive, t.TempDir(), &extracted, counter, nil)
	var budgetErr *BudgetExceededError
	if !errors.As(err, &budgetErr) || budgetErr.Limit != "package_file_count" {
		t.Fatalf("expected package file-count error, got %v", err)
	}
}

func TestResolveUsesCachedSHAArchiveWithoutDNS(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	r := NewBareGitResolver(t.TempDir(), "github.com")
	remote := r.getOrInitRemote("https://github.com/org/repo.git")
	dest := archiveCacheDir(remote.extractBase, sha)
	if err := os.MkdirAll(dest, dirPerm); err != nil {
		t.Fatal(err)
	}
	marker := archiveMarkerPath(remote.extractBase, sha, ".")
	if err := os.MkdirAll(filepath.Dir(marker), dirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, cacheFilePerms); err != nil {
		t.Fatal(err)
	}

	r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		t.Fatal("cached SHA extract must not resolve DNS")
		return nil, errors.New("offline")
	}

	res, err := r.Resolve(context.Background(), &tfmodules.ParsedModule{
		Source: "git::https://github.com/org/repo.git?ref=" + sha,
	})
	if err != nil {
		t.Fatalf("expected a cache hit without DNS, got %v", err)
	}
	if res.PackageRoot != dest {
		t.Fatalf("PackageRoot = %q, want %q", res.PackageRoot, dest)
	}
}

func TestResolveUsesCachedTagArchiveWithoutDNS(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	r := NewBareGitResolver(t.TempDir(), "github.com")
	remote := r.getOrInitRemote("https://github.com/org/repo.git")
	remote.refCache["v1.2.3"] = bareRefEntry{SHA: sha}
	dest := archiveCacheDir(remote.extractBase, sha)
	marker := archiveMarkerPath(remote.extractBase, sha, "modules/app")
	if err := os.MkdirAll(filepath.Dir(marker), dirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dest, "modules", "app"), dirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, cacheFilePerms); err != nil {
		t.Fatal(err)
	}
	r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		t.Fatal("cached tag extract must not resolve DNS")
		return nil, errors.New("offline")
	}

	res, err := r.Resolve(context.Background(), &tfmodules.ParsedModule{
		Source: "git::https://github.com/org/repo.git//modules/app?ref=v1.2.3",
	})
	if err != nil {
		t.Fatalf("expected a cache hit without DNS, got %v", err)
	}
	if res.PackageRoot != dest || res.ResolvedRef != sha {
		t.Fatalf("resolution = %+v, want package %q at %s", res, dest, sha)
	}

	remote.refCache["HEAD"] = bareRefEntry{SHA: sha}
	r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("offline")
	}
	if _, err := r.Resolve(context.Background(), &tfmodules.ParsedModule{
		Source: "git::https://github.com/org/repo.git//modules/app?ref=HEAD",
	}); err == nil {
		t.Fatal("HEAD moves and must not be served from the ref cache")
	}
}

func TestResolveRefreshesExpiredBranchButServesItOffline(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	r := NewBareGitResolver(t.TempDir(), "github.com")
	remote := r.getOrInitRemote("https://github.com/org/repo.git")
	marker := archiveMarkerPath(remote.extractBase, sha, ".")
	if err := os.MkdirAll(filepath.Dir(marker), dirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(archiveCacheDir(remote.extractBase, sha), dirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, cacheFilePerms); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		lookups++
		return nil, errors.New("offline")
	}
	mod := &tfmodules.ParsedModule{Source: "git::https://github.com/org/repo.git?ref=main"}

	remote.refCache["main"] = bareRefEntry{SHA: sha, Moving: true, Resolved: time.Now()}
	if _, err := r.Resolve(t.Context(), mod); err != nil || lookups != 0 {
		t.Fatalf("a fresh branch entry must be served without the network: err=%v lookups=%d", err, lookups)
	}

	remote.refCache["main"] = bareRefEntry{SHA: sha, Moving: true, Resolved: time.Now().Add(-2 * movingRefTTL)}
	res, err := r.Resolve(t.Context(), mod)
	if lookups == 0 {
		t.Fatal("an expired branch entry must try the network before reusing the cached commit")
	}
	if err != nil || res.ResolvedRef != sha {
		t.Fatalf("an unreachable remote must fall back to the cached commit: res=%+v err=%v", res, err)
	}
}

func TestBareRefCacheRoundTripsAndReadsLegacyEntries(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	path := filepath.Join(t.TempDir(), "refs.json")
	if err := os.WriteFile(path, []byte(`{"v1.0.0":"`+sha+`","broken":"not-a-sha"}`), cacheFilePerms); err != nil {
		t.Fatal(err)
	}
	legacy := loadBareRefCache(path)
	if len(legacy) != 1 || legacy["v1.0.0"].SHA != sha || !legacy["v1.0.0"].Moving || legacy["v1.0.0"].fresh(time.Now()) {
		t.Fatalf("legacy entries must load as stale moving refs, got %+v", legacy)
	}

	resolved := time.Now().UTC().Truncate(time.Second)
	repo := &bareRepo{refCachePath: path, refCache: map[string]bareRefEntry{}}
	repo.storeRef("v2.0.0", bareRefEntry{SHA: sha, Resolved: resolved})
	repo.storeRef("main", bareRefEntry{SHA: sha, Moving: true, Resolved: resolved})
	reloaded := loadBareRefCache(path)
	if !reloaded["v2.0.0"].fresh(time.Now().Add(24*time.Hour)) || reloaded["main"].fresh(resolved.Add(movingRefTTL)) {
		t.Fatalf("tags stay fresh and branches expire after the TTL, got %+v", reloaded)
	}
	leftovers, err := filepath.Glob(path + ".*.tmp")
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("temporary ref cache files left behind: %v %v", leftovers, err)
	}
}

func TestReadFetchHeadRecordsWhetherTheRefCanMove(t *testing.T) {
	src := t.TempDir()
	runGit(t, src, "init", "-q", "-b", "main")
	runGit(t, src, "commit", "-q", "--allow-empty", "-m", "initial")
	runGit(t, src, "tag", "-a", "v1.0.0", "-m", "release")
	commit := runGit(t, src, "rev-parse", "HEAD")
	bare := filepath.Join(t.TempDir(), "repo.git")
	runGit(t, filepath.Dir(bare), "init", "-q", "--bare", bare)
	rem := &bareRemote{bareRepo: &bareRepo{barePath: bare}}

	for ref, moving := range map[string]bool{"main": true, "v1.0.0": false, "refs/tags/v1.0.0": false} {
		runGit(t, bare, "fetch", "-q", "file://"+src, ref)
		entry, err := rem.readFetchHead(t.Context(), ref)
		if err != nil {
			t.Fatal(err)
		}
		if entry.SHA != commit || entry.Moving != moving {
			t.Fatalf("ref %s: got %+v, want commit %s moving=%v", ref, entry, commit, moving)
		}
	}
}

func TestImmutableLocalRevServesOnlyTagsAndCommits(t *testing.T) {
	for ref, want := range map[string]string{
		"v1.2.3":           "refs/tags/v1.2.3",
		"refs/tags/v1.2.3": "refs/tags/v1.2.3",
		"abc1234":          "abc1234",
		"main":             "refs/tags/main",
		"refs/heads/main":  "",
		"refs/pull/1/head": "",
		"HEAD":             "",
	} {
		got, ok := immutableLocalRev(ref, ref)
		if got != want || ok != (want != "") {
			t.Errorf("immutableLocalRev(%q) = %q, %v; want %q", ref, got, ok, want)
		}
	}
}

func TestHasLocalBranchFindsHexNamedBranchesOfTheClone(t *testing.T) {
	src := t.TempDir()
	runGit(t, src, "init", "-q", "-b", "main")
	runGit(t, src, "commit", "-q", "--allow-empty", "-m", "initial")
	runGit(t, src, "branch", "20240115")
	runGit(t, src, "tag", "deadbeef")
	bare := filepath.Join(t.TempDir(), "repo.git")
	runGit(t, filepath.Dir(bare), "clone", "-q", "--bare", src, bare)
	rem := &bareRemote{bareRepo: &bareRepo{barePath: bare}}

	if !rem.hasLocalBranch(t.Context(), "20240115") {
		t.Fatal("a branch whose name reads like an abbreviated commit must be detected")
	}
	if rem.hasLocalBranch(t.Context(), "deadbeef") {
		t.Fatal("a tag is not a branch")
	}
}

func TestGitVersionAtLeast(t *testing.T) {
	for output, want := range map[string]bool{
		"git version 2.44.0\n":                   true,
		"git version 2.53.0":                     true,
		"git version 3.0.1":                      true,
		"git version 2.43.5":                     false,
		"git version 2.39.3 (Apple Git-146)":     false,
		"git version 2.45.1.windows.1":           true,
		"not git":                                false,
		"git version":                            false,
		"git version unknown.release.candidate1": false,
	} {
		if got := gitVersionAtLeast(output, minNoLazyFetchVersion); got != want {
			t.Errorf("gitVersionAtLeast(%q) = %v, want %v", output, got, want)
		}
	}
}

func TestBareGitResolverRejectsDisallowedHost(t *testing.T) {
	r := NewBareGitResolver(t.TempDir(), "allowed.example")
	_, err := r.Resolve(context.Background(), &tfmodules.ParsedModule{
		Source: "git::https://disallowed.example/org/repo.git?ref=main",
	})
	if err == nil || !strings.Contains(err.Error(), `module host "disallowed.example" is not in --module-host-allowlist`) {
		t.Fatalf("expected host allowlist error, got %v", err)
	}
}

func TestBareGitResolverRejectsUnpinnableTransport(t *testing.T) {
	r := NewBareGitResolver(t.TempDir())
	for _, source := range []string{
		"git::http://modules.example/org/repo.git?ref=main",
		"git::git://modules.example/org/repo.git?ref=main",
	} {
		t.Run(source, func(t *testing.T) {
			_, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{Source: source})
			if err == nil || !strings.Contains(err.Error(), "destination cannot be pinned") {
				t.Fatalf("expected unpinnable transport rejection, got %v", err)
			}
			var unresolved *tfmodules.UnresolvedError
			if !errors.As(err, &unresolved) || !unresolved.NotApplicable {
				t.Fatalf("expected transport pre-condition failure to be not applicable, got %v", err)
			}
		})
	}
}

func TestBareGitResolverRejectsSSHWithoutPinnedHostKey(t *testing.T) {
	t.Setenv(knownHostsEnvVar, writeKnownHosts(t, ""))
	r := NewBareGitResolver(t.TempDir())
	for _, source := range []string{
		"git::ssh://git@modules.example/org/repo.git?ref=main",
		"git@modules.example:org/repo.git?ref=main",
	} {
		t.Run(source, func(t *testing.T) {
			_, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{Source: source})
			if err == nil || !strings.Contains(err.Error(), "is not pinned in known_hosts") {
				t.Fatalf("expected unpinned host key rejection, got %v", err)
			}
			var unresolved *tfmodules.UnresolvedError
			if !errors.As(err, &unresolved) || !unresolved.NotApplicable {
				t.Fatalf("expected SSH pre-condition failure to be not applicable, got %v", err)
			}
		})
	}
}

func TestBareGitResolverRejectsSSHPasswordInSource(t *testing.T) {
	t.Setenv(knownHostsEnvVar, writeKnownHosts(t, ""))
	r := NewBareGitResolver(t.TempDir())
	_, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{
		Source: "git::ssh://git:secret@modules.example/org/repo.git?ref=main",
	})
	if err == nil || !strings.Contains(err.Error(), "does not accept a password") {
		t.Fatalf("expected embedded password rejection, got %v", err)
	}
}

func TestBareGitResolverRejectsHTTPSCredentialsInSource(t *testing.T) {
	r := NewBareGitResolver(t.TempDir())
	_, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{
		Source: "git::https://user:secret@modules.example/org/repo.git?ref=main",
	})
	if err == nil || !strings.Contains(err.Error(), "does not accept credentials embedded") {
		t.Fatalf("expected embedded credential rejection, got %v", err)
	}
}

func TestBareGitResolverRejectsPrivateHTTPSDestination(t *testing.T) {
	r := NewBareGitResolver(t.TempDir())
	r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254")}, nil
	}
	_, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{
		Source: "git::https://modules.example/org/repo.git?ref=main",
	})
	if err == nil || !strings.Contains(err.Error(), "not a public unicast destination") {
		t.Fatalf("expected private destination rejection, got %v", err)
	}
}

func TestNormalizeGitRepoURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"https with .git", "https://github.com/org/repo.git", "github.com/org/repo"},
		{"https without .git", "https://github.com/org/repo", "github.com/org/repo"},
		{"scp form", "git@github.com:org/repo.git", "github.com/org/repo"},
		{"ssh form", "ssh://git@github.com/org/repo.git", "github.com/org/repo"},
		{"git getter prefix", "git::https://github.com/org/repo.git", "github.com/org/repo"},
		{"with subdir", "https://github.com/org/repo.git//modules/child", "github.com/org/repo"},
		{"with subdir and query", "git::https://github.com/org/repo.git//mods/x?ref=v1.0", "github.com/org/repo"},
		{"trailing slash", "https://github.com/org/repo/", "github.com/org/repo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeGitRepoURL(tc.in); got != tc.want {
				t.Errorf("normalizeGitRepoURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestNormalizeGitRepoURLSchemeMatchesSCP guards the regression where an https
// source and an SCP-form remote for the same repo normalized to different keys
// (the "//" in "https://" was wrongly treated as the subdir separator),
// causing every self-referential git module to miss the local checkout.
func TestNormalizeGitRepoURLSchemeMatchesSCP(t *testing.T) {
	https := normalizeGitRepoURL("https://github.com/org/repo.git")
	scp := normalizeGitRepoURL("git@github.com:org/repo.git")
	if https != scp {
		t.Fatalf("https form %q must normalize equal to scp form %q", https, scp)
	}
}

// TestGetOrInitRemoteSeparatesStorePerTransport pins the transport into the cache
// identity. A shared store measured much slower on a large repository: extraction
// serializes on a per-(clone, sha) lock, so two spellings of one repository queue
// behind each other rather than materializing concurrently.
func TestGetOrInitRemoteSeparatesStorePerTransport(t *testing.T) {
	r := NewBareGitResolver(t.TempDir(), "github.com")
	https := r.getOrInitRemote("https://github.com/org/repo.git")
	ssh := r.getOrInitRemote("ssh://git@github.com/org/repo")

	if https.barePath == ssh.barePath {
		t.Errorf("transports must not share a bare clone, both used %q", https.barePath)
	}
	if https.transport != httpsScheme || ssh.transport != sshScheme {
		t.Errorf("transports = %q, %q; want https, ssh", https.transport, ssh.transport)
	}
	if https.cloneURL == ssh.cloneURL {
		t.Errorf("each transport needs its own remote URL, both were %q", https.cloneURL)
	}
}

// TestGetOrInitRemoteReusesStorePerTransport checks the same spelling still resolves
// to one store, so repeated sources in a repository do not re-clone.
func TestGetOrInitRemoteReusesStorePerTransport(t *testing.T) {
	r := NewBareGitResolver(t.TempDir(), "github.com")
	first := r.getOrInitRemote("https://github.com/org/repo.git//a?ref=v1")
	second := r.getOrInitRemote("https://github.com/org/repo.git//b?ref=v1")
	if first.bareRepo != second.bareRepo {
		t.Fatal("two sources in one repository must share a bare clone")
	}
}

// TestCloneErrorIsScopedToTransport keeps an https failure (no credentials, say) from
// poisoning the ssh attempt that would have worked for the same repo.
func TestCloneErrorIsScopedToTransport(t *testing.T) {
	r := NewBareGitResolver(t.TempDir(), "github.com")
	const sentinel = "https clone failed for want of credentials"

	https := r.getOrInitRemote("https://github.com/org/repo.git")
	https.cloneErrs = map[string]error{https.transport: errors.New(sentinel)}
	if err := https.ensureClone(context.Background()); err == nil || !strings.Contains(err.Error(), sentinel) {
		t.Fatalf("https should see its own memoized failure, got %v", err)
	}

	ssh := r.getOrInitRemote("ssh://git@github.com/org/repo")
	// Reject the destination so the attempt fails locally rather than reaching out.
	ssh.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254")}, nil
	}
	err := ssh.ensureClone(context.Background())
	if err == nil {
		t.Fatal("expected the ssh attempt to fail on its own terms")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Errorf("ssh inherited the https failure: %v", err)
	}
}

func TestGitCloneRetryable(t *testing.T) {
	transient := errors.New("exit status 128")
	cases := []struct {
		name string
		out  string
		err  error
		want bool
	}{
		{name: "success", err: nil, want: true},
		{name: "transient network", out: "unable to access 'https://github.com/org/repo.git/'", err: transient, want: true},
		{
			name: "missing username",
			out:  "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
			err:  transient,
			want: false,
		},
		{name: "authentication failed", out: "fatal: Authentication failed for 'https://github.com/org/repo.git/'", err: transient, want: false},
		{name: "invalid password", out: "remote: Invalid username or password", err: transient, want: false},
		{
			name: "ssh key rejected",
			out:  "git@140.82.121.4: Permission denied (publickey).\r\nfatal: Could not read from remote repository.",
			err:  transient,
			want: false,
		},
		{name: "ssh host key mismatch", out: "Host key verification failed.", err: transient, want: false},
		{name: "ssh connection dropped", out: "fatal: Could not read from remote repository.", err: transient, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gitCloneRetryable([]byte(tc.out), tc.err); got != tc.want {
				t.Fatalf("gitCloneRetryable(%q, %v) = %v, want %v", tc.out, tc.err, got, tc.want)
			}
		})
	}
}

func TestParseGitGetterSourcePreservesHTTPS(t *testing.T) {
	in := "git::https://github.com/DataDog/vault-platform.git//terraform/aws/external-iam?ref=v1.9.4-17"
	repoURL, subdir, ref, ok := parseGitGetterSource(in)
	if !ok {
		t.Fatal("expected ok")
	}
	if repoURL != "https://github.com/DataDog/vault-platform.git" {
		t.Errorf("repoURL = %q, want HTTPS URL", repoURL)
	}
	if subdir != "terraform/aws/external-iam" {
		t.Errorf("subdir = %q", subdir)
	}
	if ref != "v1.9.4-17" {
		t.Errorf("ref = %q", ref)
	}
}

func TestParseGitGetterSourceTrimsExtraSubdirSlashes(t *testing.T) {
	in := "git::https://github.com/DataDog/cloud-inventory///terraform-modules/aws--helper?ref=aws--helper_v2.0.6"
	repoURL, subdir, ref, ok := parseGitGetterSource(in)
	if !ok {
		t.Fatal("expected ok")
	}
	if repoURL != "https://github.com/DataDog/cloud-inventory" {
		t.Errorf("repoURL = %q", repoURL)
	}
	if subdir != "terraform-modules/aws--helper" {
		t.Errorf("subdir = %q, want a path relative to the package root", subdir)
	}
	if ref != "aws--helper_v2.0.6" {
		t.Errorf("ref = %q", ref)
	}
}

func TestNormalizeSCPGitSource(t *testing.T) {
	in := "git@github.com:DataDog/vault-platform//terraform/aws/external-iam?ref=v1.8.2-17"
	got, ok := normalizeSCPGitSource(in)
	if !ok {
		t.Fatal("expected ok")
	}
	want := "git::ssh://git@github.com/DataDog/vault-platform//terraform/aws/external-iam?ref=v1.8.2-17"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeSCPGitSourceAcceptsGitPrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{
			"git::git@github.com:org/terraform-modules.git//modules/infra/pipeline?ref=infra-pipeline-v1.0.0",
			"git::ssh://git@github.com/org/terraform-modules.git//modules/infra/pipeline?ref=infra-pipeline-v1.0.0",
		},
		{"git::username@example.com:storage.git", "git::ssh://username@example.com/storage.git"},
		{"git::deploy_bot.ci-1@git.example.com:org/repo.git?ref=v1", "git::ssh://deploy_bot.ci-1@git.example.com/org/repo.git?ref=v1"},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			got, ok := normalizeSCPGitSource(c.in)
			if !ok || got != c.want {
				t.Fatalf("normalizeSCPGitSource(%q) = %q, %v; want %q", c.in, got, ok, c.want)
			}
			unprefixed, ok := normalizeSCPGitSource(strings.TrimPrefix(c.in, "git::"))
			if !ok || unprefixed != got {
				t.Fatalf("prefixed and unprefixed forms must normalize alike: %q vs %q", got, unprefixed)
			}
		})
	}
}

func TestNormalizeSCPGitSourceTreatsLeadingPathSlashAsSeparator(t *testing.T) {
	const want = "git::ssh://git@github.com/org/repo.git?ref=v1"
	for _, in := range []string{
		"git@github.com:org/repo.git?ref=v1",
		"git@github.com:/org/repo.git?ref=v1",
		"git::git@github.com:org/repo.git?ref=v1",
		"git::git@github.com:/org/repo.git?ref=v1",
	} {
		got, ok := normalizeSCPGitSource(in)
		if !ok || got != want {
			t.Fatalf("normalizeSCPGitSource(%q) = %q, %v; want %q", in, got, ok, want)
		}
		repoURL, subdir, ref, ok := parseGitGetterSource(in)
		if !ok || repoURL != "ssh://git@github.com/org/repo.git" || subdir != "" || ref != "v1" {
			t.Fatalf("parseGitGetterSource(%q) = %q, %q, %q, %v", in, repoURL, subdir, ref, ok)
		}
	}
}

func TestSSHRemoteHostSafeAllowsOnlyIPv6LiteralColons(t *testing.T) {
	for host, want := range map[string]bool{
		"github.com":   true,
		"2606:50c0::1": true,
		"fe80::1%eth0": false,
		"a:80":         false,
		"a/b":          false,
		"a%2Fb":        false,
		"-oFoo":        false,
	} {
		if got := sshRemoteHostSafe(host); got != want {
			t.Errorf("sshRemoteHostSafe(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestNormalizeSCPGitSourceLeavesURLFormsAlone(t *testing.T) {
	for _, source := range []string{
		"git::ssh://git@github.com/org/repo.git?ref=v1",
		"git::ssh://git@github.com:2222/org/repo.git?ref=v1",
		"git::https://github.com/org/repo.git//sub?ref=v1",
		"git::https://evil.example/x@github.com:org/repo.git?ref=v1",
		"ssh://git@github.com:2222/org/repo.git?ref=v1",
		"hg::git@github.com:org/repo",
		"git::git::git@github.com:org/repo",
	} {
		t.Run(source, func(t *testing.T) {
			if got, ok := normalizeSCPGitSource(source); ok {
				t.Fatalf("expected %q to be left alone, got %q", source, got)
			}
		})
	}
}

// unsafeSCPGitSources have the SCP shape but a user or host that could be read
// as a git or ssh option, carry whitespace or control characters, or would move
// the host once written as an ssh:// URL.
var unsafeSCPGitSources = []string{
	"-oProxyCommand=touch /tmp/pwned@modules.example:org/repo.git?ref=v1",
	"-oProxyCommand=id@modules.example:org/repo.git?ref=v1",
	"git@-oProxyCommand=id:org/repo.git?ref=v1",
	"%2DoProxyCommand=id@modules.example:org/repo.git?ref=v1",
	"a%0Ab@modules.example:org/repo.git?ref=v1",
	"a%20b@modules.example:org/repo.git?ref=v1",
	"git user@modules.example:org/repo.git?ref=v1",
	"git\tuser@modules.example:org/repo.git?ref=v1",
	"git\nuser@modules.example:org/repo.git?ref=v1",
	"git@modules.example :org/repo.git?ref=v1",
	"git@modules\x00.example:org/repo.git?ref=v1",
	"evil.example/x@modules.example:org/repo.git?ref=v1",
	"@modules.example:org/repo.git?ref=v1",
	"git@:org/repo.git?ref=v1",
}

func TestNormalizeSCPGitSourceRejectsUnsafeUserOrHost(t *testing.T) {
	for _, source := range unsafeSCPGitSources {
		for _, form := range []string{source, "git::" + source} {
			t.Run(form, func(t *testing.T) {
				if got, ok := normalizeSCPGitSource(form); ok {
					t.Fatalf("expected %q to be rejected, got %q", form, got)
				}
				if bareGitOwnsSource(form) {
					t.Fatalf("BareGitResolver must not own %q", form)
				}
			})
		}
	}
}

func TestBareGitResolverAdmitsSCPSourceWithOrWithoutGitPrefix(t *testing.T) {
	const host = "modules.example"
	t.Setenv(knownHostsEnvVar, writeKnownHosts(t, knownHostsLineFor(t, host)))
	r := NewBareGitResolver(t.TempDir(), host)

	const scp = "git@" + host + ":org/terraform-modules.git//modules/infra/pipeline?ref=infra-pipeline-v1.0.0"
	plain, err := r.admit(t.Context(), &tfmodules.ParsedModule{Source: scp})
	if err != nil {
		t.Fatalf("admitting %q: %v", scp, err)
	}
	prefixed, err := r.admit(t.Context(), &tfmodules.ParsedModule{Source: "git::" + scp})
	if err != nil {
		t.Fatalf("admitting git::%s: %v", scp, err)
	}
	if prefixed.repoURL != plain.repoURL || prefixed.subdir != plain.subdir || prefixed.ref != plain.ref {
		t.Fatalf("git:: prefix changed the admitted source: %+v vs %+v", prefixed, plain)
	}
	if plain.repoURL != "ssh://git@"+host+"/org/terraform-modules.git" ||
		plain.subdir != "modules/infra/pipeline" || plain.ref != "infra-pipeline-v1.0.0" {
		t.Fatalf("unexpected admitted source %+v", plain)
	}
}

func TestBareGitResolverAppliesHostPolicyToPrefixedSCPSource(t *testing.T) {
	const host = "modules.example"
	t.Setenv(knownHostsEnvVar, writeKnownHosts(t, knownHostsLineFor(t, host)))
	const scp = "git@" + host + ":org/repo.git?ref=v1"

	for _, source := range []string{scp, "git::" + scp} {
		t.Run(source, func(t *testing.T) {
			denied := NewBareGitResolver(t.TempDir(), "allowed.example")
			_, err := denied.Resolve(t.Context(), &tfmodules.ParsedModule{Source: source})
			if err == nil || !strings.Contains(err.Error(), `module host "modules.example" is not in --module-host-allowlist`) {
				t.Fatalf("expected host allowlist error, got %v", err)
			}

			r := NewBareGitResolver(t.TempDir(), host)
			var looked []string
			r.policy.lookupNetIP = func(_ context.Context, _, name string) ([]net.IP, error) {
				looked = append(looked, name)
				return []net.IP{net.ParseIP("169.254.169.254")}, nil
			}
			_, err = r.Resolve(t.Context(), &tfmodules.ParsedModule{Source: source})
			if err == nil || !strings.Contains(err.Error(), "not a public unicast destination") {
				t.Fatalf("expected private destination rejection, got %v", err)
			}
			if len(looked) != 1 || looked[0] != host {
				t.Fatalf("expected the destination policy to check %q, got %v", host, looked)
			}
		})
	}
}

func TestBareGitResolverRejectsUnsafeSSHUserOrHost(t *testing.T) {
	const host = "modules.example"
	t.Setenv(knownHostsEnvVar, writeKnownHosts(t, knownHostsLineFor(t, host)))
	sources := []string{
		"git::ssh://-oProxyCommand=id@" + host + "/org/repo.git?ref=v1",
		"git::ssh://%2DoProxyCommand=id@" + host + "/org/repo.git?ref=v1",
		"git::ssh://a%0Ab@" + host + "/org/repo.git?ref=v1",
		"git::ssh://a%20b@" + host + "/org/repo.git?ref=v1",
		"git::ssh://a%09b@" + host + "/org/repo.git?ref=v1",
		"git::ssh://git@-oProxyCommand=id/org/repo.git?ref=v1",
		// Git decodes these before splitting, so the name it dials differs from
		// the one url.Parse reports.
		"git::ssh://169.254.169.254%3A80%2Fx@" + host + "/org/repo.git?ref=v1",
		"git::ssh://evil.example%2Fx@" + host + "/org/repo.git?ref=v1",
		"git::ssh://a%40b@" + host + "/org/repo.git?ref=v1",
		"git::ssh://a%25b@" + host + "/org/repo.git?ref=v1",
	}
	for _, source := range unsafeSCPGitSources {
		sources = append(sources, source, "git::"+source)
	}
	for _, source := range sources {
		t.Run(source, func(t *testing.T) {
			r := NewBareGitResolver(t.TempDir())
			r.policy.lookupNetIP = func(context.Context, string, string) ([]net.IP, error) {
				t.Fatal("an unsafe source must be rejected before any destination lookup")
				return nil, errors.New("unreachable")
			}
			if _, err := r.Resolve(t.Context(), &tfmodules.ParsedModule{Source: source}); err == nil {
				t.Fatal("expected the source to be rejected")
			}
		})
	}
}

func TestBareGitResolverChecksAllowlistAgainstFetchedHost(t *testing.T) {
	r := NewBareGitResolver(t.TempDir(), "github.com")
	err := r.Screen(t.Context(), &tfmodules.ParsedModule{
		Source: "git::https://evil.example/x@github.com:org/repo.git?ref=v1",
	})
	if err == nil || !strings.Contains(err.Error(), `module host "evil.example" is not in --module-host-allowlist`) {
		t.Fatalf("expected the allowlist to check the host the remote is fetched from, got %v", err)
	}
}

func TestNormalizeImplicitGitHubSource(t *testing.T) {
	in := "github.com/oracle-quickstart/terraform-oci-cis-landing-zone-iam//identity-domains?ref=release-0.3.0"
	got, ok := normalizeImplicitGitHubSource(in)
	if !ok {
		t.Fatal("expected ok")
	}
	want := "git::https://github.com/oracle-quickstart/terraform-oci-cis-landing-zone-iam//identity-domains?ref=release-0.3.0"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	_, ok = normalizeImplicitGitHubSource("aws-ia/eks-blueprints-addon/aws")
	if ok {
		t.Error("registry short form should not match")
	}
}

func TestNormalizeGitModuleSourceForGetterPreservesHTTPS(t *testing.T) {
	https := "git::https://github.com/DataDog/vault-platform.git//terraform/aws/external-iam?ref=v1.9.4-17"
	if got, ok := normalizeGitModuleSourceForGetter(https); ok {
		t.Fatalf("getter normalization must not rewrite git::https, got %q", got)
	}
	full, ok := normalizeGitModuleSource(https)
	if ok || full != https {
		t.Fatalf("baregit resolver must preserve HTTPS, got %q ok=%v", full, ok)
	}
}

func TestNormalizeGitModuleSource(t *testing.T) {
	scp := "git@github.com:DataDog/vault-platform//terraform/aws/external-iam?ref=v1.8.2-17"
	got, ok := normalizeGitModuleSource(scp)
	if !ok {
		t.Fatal("expected scp normalization")
	}
	if !strings.HasPrefix(got, "git::ssh://git@github.com/DataDog/vault-platform") {
		t.Errorf("scp: got %q", got)
	}

	https := "git::https://github.com/DataDog/vault-platform.git//terraform/aws/external-iam?ref=v1.9.4-17"
	got, ok = normalizeGitModuleSource(https)
	if ok || got != https {
		t.Fatalf("expected HTTPS to remain unchanged, got %q ok=%v", got, ok)
	}
	_, subdir, ref, ok := parseGitGetterSource(https)
	if !ok || ref != "v1.9.4-17" || subdir != "terraform/aws/external-iam" {
		t.Fatalf("parse after https: ok=%v subdir=%q ref=%q", ok, subdir, ref)
	}
}

func TestCanonicalHTTPSCloneURL(t *testing.T) {
	got := canonicalHTTPSCloneURL("https://github.com:8443/DataDog/vault-platform.git?ref=v1#fragment")
	if got != "https://github.com:8443/DataDog/vault-platform.git" {
		t.Fatalf("canonical clone URL = %q", got)
	}
	if got := canonicalHTTPSCloneURL("https://user:token@github.com/DataDog/vault-platform.git"); got != "" {
		t.Fatalf("clone URL with embedded credentials must be rejected, got %q", got)
	}
	if got := canonicalHTTPSCloneURL("ssh://git@github.com/DataDog/vault-platform.git"); got != "" {
		t.Fatalf("SSH clone URL must be rejected, got %q", got)
	}
}

func TestBareRepoRejectsUnsafeCachedConfig(t *testing.T) {
	root := t.TempDir()
	barePath := root + "/repo.git"
	runGit(t, root, "init", "--bare", barePath)
	repo := &bareRepo{barePath: barePath}
	if !repo.cachedConfigIsSafe(t.Context()) {
		t.Fatal("standard bare repository config must be accepted")
	}
	runGit(t, root, "--git-dir", barePath, "config", "http.https://modules.example.proxy", "")
	if repo.cachedConfigIsSafe(t.Context()) {
		t.Fatal("URL-specific proxy config must invalidate the cache")
	}
}

func TestStaleRefFallbackOnlyCoversTransientFailures(t *testing.T) {
	rem := &bareRemote{cloneURL: "https://github.com/org/repo"}
	stale := bareRefEntry{SHA: strings.Repeat("a", 40)}

	sha, err := rem.staleRefFallback(context.Background(), "main", stale,
		errors.New("git fetch https://github.com/org/repo main: exit status 128\nfatal: unable to access: Connection reset by peer"))
	if err != nil || sha != stale.SHA {
		t.Fatalf("a dropped connection serves the cached commit, got %q, %v", sha, err)
	}

	for _, permanent := range []string{
		"fatal: couldn't find remote ref main",
		"remote: Repository not found.",
		"git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository.",
		"fatal: Authentication failed for 'https://github.com/org/repo/'",
	} {
		refreshErr := errors.New("git fetch https://github.com/org/repo main: exit status 128\n" + permanent)
		if sha, err := rem.staleRefFallback(context.Background(), "main", stale, refreshErr); err == nil {
			t.Errorf("%q must not serve the cached commit %q", permanent, sha)
		}
	}
}

// TestGitCommandFailureReporting checks what a failed network git command
// reports: a short reason, the code of the output git printed last, and the
// command with its output as the detail. The error text itself is unchanged.
func TestGitCommandFailureReporting(t *testing.T) {
	const remote = "https://github.com/acme/repo"
	exit := errors.New("exit status 128")
	tests := []struct {
		name      string
		operation string
		output    string
		reason    string
		code      string
	}{
		{"missing credentials", "clone --bare",
			"fatal: could not read Username for 'https://github.com': terminal prompts disabled",
			"git clone --bare failed: authentication required", FailureGitAuthRequired},
		{"rejected ssh key", "clone --bare",
			"git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository.",
			"git clone --bare failed: authentication required", FailureGitAuthRequired},
		{"missing repository", "clone --bare",
			"remote: Repository not found.\nfatal: repository 'https://github.com/acme/gone/' not found",
			"git clone --bare failed: no such repository", FailureGitRepoNotFound},
		{"missing branch or tag", "fetch",
			"fatal: couldn't find remote ref release-2024-11-05",
			"git fetch failed: ref not found", FailureGitRefNotFound},
		{"other output has no code", "fetch",
			"fatal: unable to access 'https://github.com/acme/repo/': Connection reset by peer",
			"git fetch failed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := "git " + tt.operation + " " + remote + ": " + exit.Error() + "\n" + tt.output
			gitErr := newGitFailure(msg, tt.operation, []byte(tt.output+"\n"), exit)
			require.Equal(t, msg, gitErr.Error())
			require.ErrorIs(t, gitErr, exit)

			err := unresolvedResourceError(gitErr)
			var unresolved *tfmodules.UnresolvedError
			require.ErrorAs(t, err, &unresolved)
			require.Equal(t, tt.reason, unresolved.Reason)
			require.Equal(t, tt.code, unresolved.Code)
			require.Equal(t, tfmodules.FailureDetail(msg), unresolved.Detail)
			require.NotContains(t, unresolved.Reason, remote, "the reason carries no URL or output")
		})
	}

	t.Run("the output of the last attempt decides the code", func(t *testing.T) {
		gitErr := newGitFailure("git fetch "+remote+" main: first\nsecond", "fetch",
			[]byte("fatal: connection reset by peer\n"), exit)
		var unresolved *tfmodules.UnresolvedError
		require.ErrorAs(t, unresolvedResourceError(gitErr), &unresolved)
		require.Empty(t, unresolved.Code)
	})
}

// CalledLocalModuleDirs follows local module calls from the seeds, through
// HCL and JSON, transitively, and ignores remote sources, calls outside the
// root and directories no one calls.
func TestCalledLocalModuleDirs(t *testing.T) {
	files := map[string][]byte{
		"case/positive.tf":       []byte(`module "a" { source = "../mods/a" }`),
		"mods/a/main.tf":         []byte(`module "b" { source = "../b" }`),
		"mods/b/main.tf.json":    []byte(`{"module": {"c": {"source": "./c"}}}`),
		"mods/b/c/main.tf":       []byte(`resource "x" "y" {}`),
		"mods/unused/main.tf":    []byte(`resource "x" "y" {}`),
		"case/remote.tf":         []byte(`module "r" { source = "terraform-aws-modules/vpc/aws" }`),
		"case/outside.tf":        []byte(`module "o" { source = "../../elsewhere" }`),
		"case/not_config.tfvars": []byte(`source = "./x"`),
	}
	got := CalledLocalModuleDirs([]string{"case/positive.tf", "case/remote.tf", "case/outside.tf", "case/not_config.tfvars"}, files)
	require.Equal(t, map[string]bool{"mods/a": true, "mods/b": true, "mods/b/c": true}, got)
}
