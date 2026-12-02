/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"golang.org/x/sync/singleflight"
)

// dirPerm is the permission mode used for all directories created by resolvers.
const dirPerm = 0o750

var (
	errArchiveMaterialization = errors.New("archive materialization failed")
	errArchivePathMissing     = errors.New("archive path unavailable")
	errArchiveCommandExit     = errors.New("running git archive")
)

// BareGitResolver keeps one bare clone per repo and extracts refs via git archive.
type BareGitResolver struct {
	// Defaults to <user-cache-dir>/datadog-iac-scanner/git-bare.
	CacheDir string
	Budget   *ModuleCacheBudget

	hostAllowlist []string
	policy        *httpDestinationPolicy
	mu            sync.Mutex
	repos         map[string]*bareRepo
}

const bareCloneAttempts = 3

type bareRepo struct {
	barePath     string // path to the bare clone on disk
	extractBase  string // base dir for per-(sha,subdir) extracted trees
	refCachePath string // path to the persistent ref→SHA JSON file
	policy       *httpDestinationPolicy

	cloneOK   atomic.Bool
	cloneMu   sync.Mutex       // serializes clone attempts against barePath
	cloneErrs map[string]error // transport → clone failure, guarded by cloneMu
	networkMu sync.RWMutex     // isolates transactional fetches from lazy object writes

	fetchSF   singleflight.Group
	extractSF singleflight.Group
	// writes counts operations that may have changed the clone on disk, so the
	// resolver knows when the cache budget must measure the entry again.
	writes atomic.Uint64

	refMu    sync.RWMutex
	refCache map[string]bareRefEntry // named ref → resolved commit (warm from disk on init)
	saveMu   sync.Mutex              // orders refs.json writes so the newest snapshot lands last
}

// movingRefTTL bounds how long a branch, or any other ref that is not a tag,
// is served from the ref cache before it is fetched again.
const movingRefTTL = 10 * time.Minute

// bareRefEntry records the commit a named ref resolved to. Only tags are
// immutable; a moving entry is refreshed once it is older than movingRefTTL.
type bareRefEntry struct {
	SHA      string    `json:"sha"`
	Moving   bool      `json:"moving,omitempty"`
	Resolved time.Time `json:"resolved"`
}

func (e bareRefEntry) fresh(now time.Time) bool {
	if !looksLikeSHA(e.SHA) {
		return false
	}
	age := now.Sub(e.Resolved)
	return !e.Moving || age >= 0 && age < movingRefTTL
}

// bareRemote binds a bare clone to the transport one module source requires.
// Transport is part of the cache identity so an https spelling and an ssh
// spelling never share a remote or a clone failure.
type bareRemote struct {
	*bareRepo
	transport string // https or ssh; selects how network commands reach the remote
	cloneURL  string // canonical remote URL, by hostname rather than address
}

// sfKey namespaces a singleflight key by transport so that a network failure on
// one transport is never handed to a caller that asked for the other.
func (rem *bareRemote) sfKey(key string) string {
	return rem.transport + "\x00" + key
}

func NewBareGitResolver(cacheDir string, hostAllowlist ...string) *BareGitResolver {
	return &BareGitResolver{
		CacheDir:      cacheDir,
		hostAllowlist: hostAllowlist,
		policy:        newHTTPDestinationPolicy(hostAllowlist),
		repos:         make(map[string]*bareRepo),
	}
}

func (r *BareGitResolver) effectiveCacheDir() string {
	if r.CacheDir != "" {
		return r.CacheDir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "datadog-iac-scanner", "git-bare")
}

// getOrInitRemote returns the bare clone backing repoURL, bound to the transport
// repoURL asks for. Transport is part of the identity: sharing one store between an
// https and an scp-form spelling of the same repository costs more than the duplicate
// clone saves, because extraction serializes on a per-(clone, sha) lock and the two
// spellings then queue behind each other instead of materializing in parallel.
func (r *BareGitResolver) getOrInitRemote(repoURL string) *bareRemote {
	transport := gitModuleTransportKey(repoURL)
	key := transport + "\x00" + normalizeGitRepoURL(repoURL)
	remote := &bareRemote{
		transport: transport,
		cloneURL:  canonicalGitCloneURL(repoURL),
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if repo, ok := r.repos[key]; ok {
		remote.bareRepo = repo
		return remote
	}
	base := filepath.Join(r.effectiveCacheDir(), repoURLKey(key))
	refCachePath := filepath.Join(base, "refs.json")
	repo := &bareRepo{
		barePath:     filepath.Join(base, "repo.git"),
		extractBase:  filepath.Join(base, "extracted"),
		refCachePath: refCachePath,
		policy:       r.policy,
		refCache:     loadBareRefCache(refCachePath),
	}
	r.repos[key] = repo
	remote.bareRepo = repo
	return remote
}

// loadBareRefCache reads the persistent ref map for a bare clone. Entries from
// the earlier ref→SHA format carry no ref kind, so they load as moving and
// stale: the next resolution refreshes them, and an offline one still uses them.
func loadBareRefCache(path string) map[string]bareRefEntry {
	refs := make(map[string]bareRefEntry)
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return refs
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return refs
	}
	for ref, value := range raw {
		var entry bareRefEntry
		if err := json.Unmarshal(value, &entry); err != nil {
			var legacySHA string
			if json.Unmarshal(value, &legacySHA) != nil {
				continue
			}
			entry = bareRefEntry{SHA: legacySHA, Moving: true}
		}
		if looksLikeSHA(entry.SHA) {
			refs[ref] = entry
		}
	}
	return refs
}

func (repo *bareRepo) refEntry(ref string) (bareRefEntry, bool) {
	repo.refMu.RLock()
	defer repo.refMu.RUnlock()
	entry, ok := repo.refCache[ref]
	return entry, ok
}

func (repo *bareRepo) storeRef(ref string, entry bareRefEntry) {
	repo.refMu.Lock()
	repo.refCache[ref] = entry
	repo.refMu.Unlock()
	repo.saveBareRefCache()
}

// saveBareRefCache replaces refs.json through a private temporary file, so
// concurrent writers in this process or another never interleave their bytes.
func (repo *bareRepo) saveBareRefCache() {
	repo.saveMu.Lock()
	defer repo.saveMu.Unlock()
	repo.refMu.RLock()
	data, err := json.Marshal(repo.refCache)
	repo.refMu.RUnlock()
	if err != nil {
		return
	}
	dir := filepath.Dir(repo.refCachePath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(repo.refCachePath)+".*.tmp")
	if err != nil {
		return
	}
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil || closeErr != nil || os.Chmod(tmp.Name(), cacheFilePerms) != nil ||
		os.Rename(tmp.Name(), repo.refCachePath) != nil {
		_ = os.Remove(tmp.Name())
	}
}

func (r *BareGitResolver) admitGitEntry(repoEntry string) error {
	if r == nil || r.Budget == nil {
		return nil
	}
	if err := r.Budget.EnsureEntryFits(repoEntry); err != nil {
		return err
	}
	r.Budget.Admit(repoEntry)
	return nil
}

// resolveCachedArchive serves a pinned SHA, or a named ref already mapped to
// one, from an extracted archive without touching the network. allowStale also
// serves a moving ref past movingRefTTL, for when the remote is unreachable.
func (r *BareGitResolver) resolveCachedArchive(
	ctx context.Context, remote *bareRemote, repoEntry, ref, subdir string, allowStale bool,
) (Resolution, bool, error) {
	sha, ok := remote.cachedSHA(ref, allowStale)
	if !ok {
		return Resolution{}, false, nil
	}
	packageRoot, ok := cachedArchiveDir(remote.extractBase, sha, subdir)
	if !ok {
		return Resolution{}, false, nil
	}
	release := r.Budget.Lease(repoEntry)
	if err := r.Budget.EnsureEntryFits(repoEntry); err != nil {
		release()
		return Resolution{}, true, unresolvedResourceError(err)
	}
	resolution, err := ConfineResolution(ctx, &Resolution{
		LocalPath:   filepath.Join(packageRoot, filepath.FromSlash(subdir)),
		PackageRoot: packageRoot,
		Usage:       archiveUsageHint(packageRoot),
		ResolvedRef: sha,
		Origin:      "git",
	})
	if err != nil {
		release()
		return Resolution{}, true, err
	}
	return withResolutionCleanup(&resolution, release), true, nil
}

func (rem *bareRemote) cachedSHA(ref string, allowStale bool) (string, bool) {
	if looksLikeSHA(ref) {
		return ref, true
	}
	if mutableGitRef(ref) {
		return "", false
	}
	entry, ok := rem.refEntry(ref)
	if !ok || !looksLikeSHA(entry.SHA) {
		return "", false
	}
	return entry.SHA, allowStale || entry.fresh(time.Now())
}

func (r *BareGitResolver) resolveRemoteArchive(
	ctx context.Context, remote *bareRemote, repoEntry, repoURL, ref, subdir string,
) (Resolution, error) {
	contextLogger := logger.FromContext(ctx)
	release := r.Budget.Lease(repoEntry)
	writes := remote.writes.Load()
	invalidateIfWritten := func() {
		if remote.writes.Load() != writes {
			r.Budget.Invalidate(repoEntry)
		}
	}
	if err := remote.ensureClone(ctx); err != nil {
		invalidateIfWritten()
		release()
		return Resolution{}, unresolvedResourceError(err)
	}

	sha, err := remote.fetchRef(ctx, ref)
	if err != nil {
		invalidateIfWritten()
		release()
		contextLogger.Warn().Err(err).Msgf("BareGitResolver: ref %q not reachable from %s", ref, repoURL)
		return Resolution{}, unresolvedResourceError(err)
	}

	packageRoot, err := remote.extract(ctx, sha, subdir)
	if err != nil {
		invalidateIfWritten()
		release()
		contextLogger.Warn().Err(err).Msgf("BareGitResolver: archive %s:%s failed", sha, subdir)
		return Resolution{}, unresolvedResourceError(err)
	}
	invalidateIfWritten()
	if err := r.admitGitEntry(repoEntry); err != nil {
		release()
		return Resolution{}, unresolvedResourceError(err)
	}

	resolution, err := ConfineResolution(ctx, &Resolution{
		LocalPath:   filepath.Join(packageRoot, filepath.FromSlash(subdir)),
		PackageRoot: packageRoot,
		Usage:       archiveUsageHint(packageRoot),
		ResolvedRef: sha,
		Origin:      "git",
	})
	if err != nil {
		release()
		return Resolution{}, err
	}
	return withResolutionCleanup(&resolution, release), nil
}

// bareGitSource is a git:: source BareGitResolver has admitted: parsed, on an
// allowed transport, and on an allowed host.
type bareGitSource struct {
	repoURL, subdir, ref string
	parsed               *url.URL
}

func (r *BareGitResolver) admit(ctx context.Context, mod *tfmodules.ParsedModule) (bareGitSource, error) {
	repoURL, subdir, ref, ok := parseGitGetterSource(mod.Source)
	if !ok {
		return bareGitSource{}, notApplicable("BareGitResolver: not a git:: source")
	}
	if ref == "" {
		ref = defaultGitRef
	}
	parsedRepo, parseErr := url.Parse(repoURL)
	if parseErr != nil || parsedRepo.Hostname() == "" {
		return bareGitSource{}, &tfmodules.UnresolvedError{
			Reason: "git module source is not a valid remote URL",
		}
	}
	if err := checkGitTransportAllowed(ctx, parsedRepo); err != nil {
		return bareGitSource{}, err
	}
	// The host the remote is fetched from, not one read back from the source text.
	if err := checkHostnameAllowlist(parsedRepo.Hostname(), r.hostAllowlist); err != nil {
		return bareGitSource{}, err
	}
	return bareGitSource{repoURL: repoURL, subdir: subdir, ref: ref, parsed: parsedRepo}, nil
}

func (r *BareGitResolver) Screen(ctx context.Context, mod *tfmodules.ParsedModule) error {
	_, err := r.admit(ctx, mod)
	return err
}

// Resolve implements Resolver for pinnable git:: sources. A missing ref uses HEAD.
func (r *BareGitResolver) Resolve(ctx context.Context, mod *tfmodules.ParsedModule) (Resolution, error) {
	source, err := r.admit(ctx, mod)
	if err != nil {
		return Resolution{}, err
	}
	remote := r.getOrInitRemote(source.repoURL)
	repoEntry := filepath.Dir(remote.barePath)

	if resolution, ok, err := r.resolveCachedArchive(ctx, remote, repoEntry, source.ref, source.subdir, false); ok {
		return resolution, err
	}

	if _, err := r.policy.resolveHost(ctx, source.parsed.Hostname()); err != nil {
		// A stale commit only stands in for an unreachable host; a destination
		// the policy denies stays denied even when an older copy is cached.
		if !isDestinationDenied(err) {
			if resolution, ok, cachedErr := r.resolveCachedArchive(
				ctx, remote, repoEntry, source.ref, source.subdir, true,
			); ok {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Warn().Err(err).Msgf(
					"BareGitResolver: %s is unreachable; using the cached commit for ref %q",
					source.parsed.Hostname(), source.ref,
				)
				return resolution, cachedErr
			}
		}
		return Resolution{}, &tfmodules.UnresolvedError{Reason: err.Error()}
	}

	return r.resolveRemoteArchive(ctx, remote, repoEntry, source.repoURL, source.ref, source.subdir)
}
