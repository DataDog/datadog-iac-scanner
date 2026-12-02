/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/ctyutil"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// maxArchiveExtractBytes caps cumulative bytes read from a single git archive
// tar stream unless a larger package limit applies.
const maxArchiveExtractBytes = 200 * 1024 * 1024

func archiveCacheKey(sha string) string {
	h := sha256.Sum256([]byte("sparse-package-v2\x00" + sha))
	// sha[:8] prefix makes the directory human-readable during debugging.
	return sha[:8] + "-" + fmt.Sprintf("%x", h[:4])
}

func archiveCacheDir(extractBase, sha string) string {
	return filepath.Join(extractBase, archiveCacheKey(sha))
}

func archiveMarkerPath(extractBase, sha, subdir string) string {
	h := sha256.Sum256([]byte(filepath.ToSlash(filepath.Clean(subdir))))
	return filepath.Join(extractBase, ".sparse-state", archiveCacheKey(sha), fmt.Sprintf("%x", h[:8]))
}

func cachedArchiveDir(extractBase, sha, subdir string) (string, bool) {
	dest := archiveCacheDir(extractBase, sha)
	info, err := os.Stat(dest)
	if err != nil || !info.IsDir() {
		return "", false
	}
	_, err = os.Stat(archiveMarkerPath(extractBase, sha, subdir))
	return dest, err == nil
}

var archiveMaterializeLocks sync.Map

func archiveMaterializeLock(gitDir, sha string) *sync.Mutex {
	key := filepath.Clean(gitDir) + "\x00" + sha
	lock, _ := archiveMaterializeLocks.LoadOrStore(key, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

type archivePrep struct {
	cmd     *exec.Cmd
	cleanup func()
}

func (p archivePrep) close() {
	if p.cleanup != nil {
		p.cleanup()
	}
}

// archiveCommandFunc prepares git archive invocations against a specific clone.
// SSH may return one command per validated address so a dead first answer can fail over.
type archiveCommandFunc func(ctx context.Context, args []string) ([]archivePrep, error)

// localCloneArchiveCommand reads from the scanned checkout. Lazy fetches are
// disabled so a partial checkout falls through to BareGitResolver, which applies
// the destination policy, instead of reaching the checkout's own remote.
func localCloneArchiveCommand(gitDir string) archiveCommandFunc {
	return func(ctx context.Context, args []string) ([]archivePrep, error) {
		return []archivePrep{{cmd: gitLocalInDir(ctx, gitDir, args...)}}, nil
	}
}

// archiveExtract materializes the selected module and its local-module closure
// into a sparse directory whose layout matches the repository at the given SHA.
// It returns the bytes it added under extractBase.
func archiveExtract(
	ctx context.Context, gitDir, extractBase, sha, subdir string, runArchive archiveCommandFunc,
	objectMu *sync.RWMutex,
) (int64, error) {
	cleanSubdir, err := cleanArchiveSubdir(subdir)
	if err != nil {
		return 0, err
	}
	// A marker is only written once its whole closure is on disk, so a hit does
	// not have to wait behind another subdirectory being materialized.
	if _, ok := cachedArchiveDir(extractBase, sha, cleanSubdir); ok {
		return 0, nil
	}

	lock := archiveMaterializeLock(gitDir, sha)
	lock.Lock()
	defer lock.Unlock()

	dest := archiveCacheDir(extractBase, sha)
	if _, ok := cachedArchiveDir(extractBase, sha, cleanSubdir); ok {
		return 0, nil
	}
	if _, err := os.Stat(dest); errors.Is(err, os.ErrNotExist) {
		forgetArchiveUsage(dest)
	}
	if err := os.MkdirAll(dest, dirPerm); err != nil {
		return 0, err
	}

	budget := ResourceBudgetFromContext(ctx)
	usage, err := archiveBaselineUsage(ctx, dest, budget.Limits())
	if err != nil {
		return 0, err
	}
	// Only clones owned by the resolver fetch objects lazily; guarding any other
	// repository would scan, and on rollback delete from, a store we do not own.
	var guard *gitObjectGuard
	if objectMu != nil {
		guard, err = newGitObjectGuard(ctx, gitDir, budget)
		if err != nil {
			return 0, err
		}
	}
	archive := &sparseArchive{
		runArchive:  runArchive,
		gitDir:      gitDir,
		sha:         sha,
		dest:        dest,
		extractBase: extractBase,
		counter:     &PackageCounter{limits: budget.Limits(), usage: usage},
		objectMu:    objectMu,
		guard:       guard,
		visited:     map[string]bool{},
	}
	if err := archive.materialize(ctx, cleanSubdir); err != nil {
		archive.discard()
		return 0, err
	}
	storeArchiveUsage(dest, PackageUsage{
		Bytes: usage.Bytes + archive.written.usage.Bytes,
		Files: usage.Files + archive.written.usage.Files,
	})
	return archive.written.usage.Bytes + archive.markers.usage.Bytes, nil
}

func archiveBaselineUsage(ctx context.Context, dest string, limits ResourceLimits) (PackageUsage, error) {
	if usage, ok := knownArchiveUsage(dest); ok {
		return usage, CheckPackageUsage(usage, limits)
	}
	return MeasurePackage(ctx, dest, limits)
}

// sparseArchive is one archiveExtract call materializing a module closure into
// the shared per-SHA tree. It records everything it creates so a failure undoes
// exactly its own writes.
type sparseArchive struct {
	runArchive   archiveCommandFunc
	gitDir       string
	sha          string
	dest         string
	extractBase  string
	counter      *PackageCounter
	objectMu     *sync.RWMutex
	guard        *gitObjectGuard
	extracted    int64
	visited      map[string]bool
	materialized map[string]error
	unmarked     []string
	written      archiveWrites
	markers      archiveWrites
}

func (a *sparseArchive) materialize(ctx context.Context, subdir string) error {
	if err := a.materializeClosure(ctx, subdir); err != nil {
		return err
	}
	for _, extracted := range a.unmarked {
		marker := archiveMarkerPath(a.extractBase, a.sha, extracted)
		if err := a.markers.mkdirAll(filepath.Dir(marker)); err != nil {
			return fmt.Errorf("creating sparse archive state: %w", err)
		}
		a.markers.addFile(marker, 0)
		if err := os.WriteFile(marker, nil, cacheFilePerms); err != nil {
			return fmt.Errorf("marking sparse archive path %q: %w", extracted, err)
		}
	}
	return nil
}

// discard undoes this call's writes. If that fails the tree no longer matches
// its markers, so the whole cache entry is dropped instead.
func (a *sparseArchive) discard() {
	// Markers go first so none outlives the files it vouches for. Files are only
	// renamed into place complete, so whatever cannot be removed is still correct
	// for this commit and stays for other modules sharing the tree; only the
	// recorded usage no longer matches the disk.
	if err := a.markers.rollback(); err != nil {
		forgetArchiveUsage(a.dest)
		return
	}
	if err := a.written.rollback(); err != nil {
		forgetArchiveUsage(a.dest)
	}
}

func cleanArchiveSubdir(subdir string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(subdir))
	if clean == "." {
		return clean, nil
	}
	if !filepath.IsLocal(clean) {
		return "", fmt.Errorf("module subdirectory %q is not a local path", subdir)
	}
	return clean, nil
}

func (a *sparseArchive) materializeClosure(ctx context.Context, subdir string) error {
	if a.visited[subdir] {
		return nil
	}
	a.visited[subdir] = true

	if _, err := os.Stat(archiveMarkerPath(a.extractBase, a.sha, subdir)); err == nil {
		return nil
	}
	moduleDir, err := a.materializeModuleDirectory(ctx, subdir)
	if err != nil {
		if errors.Is(err, tfmodules.ErrSkippedLinkPlaceholder) && !errors.Is(err, errArchiveMaterialization) && ctx.Err() == nil {
			return nil
		}
		return err
	}
	a.unmarked = append(a.unmarked, subdir)
	children, err := a.localModuleArchiveSubdirs(ctx, moduleDir)
	if err != nil {
		return err
	}
	for _, child := range children {
		if err := a.materializeClosure(ctx, child); err != nil {
			return err
		}
	}
	return nil
}

func (a *sparseArchive) materializeModuleDirectory(ctx context.Context, subdir string) (string, error) {
	extractErr := a.extractSubdir(ctx, subdir)
	if subdir != "." && ctx.Err() == nil && errors.Is(extractErr, errArchiveCommandExit) {
		// A directory placeholder in the requested path can make git archive
		// fail before the confined walker reaches it. Query the tree only on
		// a process failure, keeping ordinary successful archives unchanged.
		exists, err := a.pathExists(ctx, subdir)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errArchiveMaterialization, err)
		}
		if !exists {
			extractErr = errArchivePathMissing
			a.materialized[subdir] = extractErr
		}
	}
	if errors.Is(extractErr, errArchiveMaterialization) {
		return "", extractErr
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	requestedDir := filepath.Join(a.dest, subdir)
	moduleDir, err := tfmodules.ResolveModuleDirWithMaterializer(ctx, vfs.DiskFS{}, a.dest, requestedDir, a.dest, a.materializeMissingPath)
	if err != nil {
		return "", err
	}
	if extractErr != nil && moduleDir == requestedDir {
		return "", extractErr
	}
	return moduleDir, nil
}

func (a *sparseArchive) extractSubdir(ctx context.Context, subdir string) error {
	if err, done := a.materialized[subdir]; done {
		return err
	}
	if a.materialized == nil {
		a.materialized = make(map[string]error)
	}
	err := a.extract(ctx, subdir)
	if err != nil {
		// Acquisition, extraction and resource-limit failures must abort and
		// roll back the closure; missing paths are checked separately.
		err = fmt.Errorf("%w: %w", errArchiveMaterialization, err)
	}
	a.materialized[subdir] = err
	return err
}

// materializeMissingPath is called only after placeholder walking has confined
// a missing component. Extracting its subtree lets the normal resolver handle
// the remaining components, including further directory and config links.
func (a *sparseArchive) materializeMissingPath(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := pathutil.EvalSymlinksCached(ctx, a.dest)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return fmt.Errorf("placeholder target %q escapes archive root", path)
	}
	for dir := rel; ; dir = filepath.Dir(dir) {
		if extractErr, done := a.materialized[dir]; done && extractErr == nil {
			// A complete subtree was already extracted. The missing component
			// is absent at this commit; retrying git archive cannot provide it.
			return os.ErrNotExist
		}
		if dir == "." {
			break
		}
	}
	if err, done := a.materialized[rel]; done {
		return err
	}
	exists, err := a.pathExists(ctx, rel)
	if err != nil {
		return fmt.Errorf("%w: %w", errArchiveMaterialization, err)
	}
	if !exists {
		if a.materialized == nil {
			a.materialized = make(map[string]error)
		}
		a.materialized[rel] = errArchivePathMissing
		return errArchivePathMissing
	}
	return a.extractSubdir(ctx, rel)
}

// pathExists distinguishes an absent link target from archive failures without
// depending on Git's diagnostics. Blob-filtered clones retain their trees, so
// this query never needs to acquire missing file contents.
func (a *sparseArchive) pathExists(ctx context.Context, subdir string) (bool, error) {
	release, err := acquireGitProc(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	archiveArg, err := gitSafeArg(a.sha)
	if err != nil {
		return false, err
	}
	if a.objectMu != nil {
		a.objectMu.RLock()
		defer a.objectMu.RUnlock()
	}
	output, err := gitLocalInDir(ctx, a.gitDir,
		"--literal-pathspecs", "ls-tree", "--name-only", "--full-tree", archiveArg, "--", filepath.ToSlash(subdir),
	).Output()
	if err != nil {
		return false, fmt.Errorf("listing git archive %s path %q: %w", archiveArg, subdir, err)
	}
	return len(output) != 0, nil
}

func (a *sparseArchive) extract(ctx context.Context, subdir string) error {
	release, err := acquireGitProc(ctx)
	if err != nil {
		return err
	}
	defer release()

	archiveArg, argErr := gitSafeArg(a.sha)
	if argErr != nil {
		return argErr
	}
	archiveArgs := []string{"archive", "--format=tar", archiveArg} //nolint:goconst
	if subdir != "." {
		archiveArgs = append(archiveArgs, "--", filepath.ToSlash(subdir))
	}
	preps, err := a.runArchive(ctx, archiveArgs)
	if err != nil {
		return fmt.Errorf("git archive %s path %q: %w", archiveArg, subdir, err)
	}
	var lastErr error
	for i, prep := range preps {
		usageBefore := a.counter.Usage()
		extractedBefore := a.extracted
		attempt := &archiveWrites{}
		if a.objectMu != nil {
			a.objectMu.RLock()
		}
		err := extractArchiveCommandWithResourceBudget(
			ctx, prep.cmd, a.dest, &a.extracted, a.counter.archiveStreamLimit(), a.counter, a.guard, attempt,
		)
		if a.objectMu != nil {
			a.objectMu.RUnlock()
		}
		prep.close()
		if err == nil {
			a.written.merge(attempt)
			return nil
		}
		var budgetErr *BudgetExceededError
		if errors.As(err, &budgetErr) && budgetErr.Limit == limitPackageBytes {
			rollbackGitObjects(a.guard, a.objectMu)
		}
		if rollbackErr := attempt.rollback(); rollbackErr != nil {
			a.written.merge(attempt)
			for _, remaining := range preps[i+1:] {
				remaining.close()
			}
			return fmt.Errorf("extracting git archive %s: %w (rollback: %v)", archiveArg, err, rollbackErr)
		}
		a.counter.usage = usageBefore
		a.extracted = extractedBefore
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("git archive %s path %q: no prepared command", archiveArg, subdir)
	}
	return fmt.Errorf("extracting git archive %s: %w", archiveArg, lastErr)
}

// rollbackGitObjects undoes objects fetched lazily by an aborted `git archive`.
// It upgrades to the clone's write lock so no concurrent reader is relying on
// the objects being removed.
func rollbackGitObjects(guard *gitObjectGuard, objectMu *sync.RWMutex) {
	if guard == nil {
		return
	}
	if objectMu != nil {
		objectMu.Lock()
		defer objectMu.Unlock()
	}
	guard.rollback()
}

func extractArchiveCommandWithResourceBudget(
	ctx context.Context, cmd *exec.Cmd, dest string, extracted *int64, maxBytes int64,
	counter *PackageCounter, guard *gitObjectGuard, written *archiveWrites,
) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("opening git archive stream: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting git archive: %w", err)
	}
	stopGuard := guard.watch(ctx, func() { _ = cmd.Process.Kill() })

	stream := &io.LimitedReader{R: stdout, N: maxBytes + 1}
	extractErr := extractRegularFilesWithResourceBudget(stream, dest, extracted, counter, written)
	if extractErr == nil {
		_, extractErr = io.Copy(io.Discard, stream)
	}
	if extractErr != nil || stream.N == 0 {
		_ = stdout.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if budgetErr := stopGuard(); budgetErr != nil {
			return budgetErr
		}
		if stream.N == 0 {
			return fmt.Errorf("git archive exceeds %d byte limit", maxBytes)
		}
		return extractErr
	}
	waitErr := cmd.Wait()
	if budgetErr := stopGuard(); budgetErr != nil {
		return budgetErr
	}
	if waitErr != nil {
		return fmt.Errorf("%w: %w", errArchiveCommandExit, waitErr)
	}
	return nil
}

func snapshotTree(root string) (map[string]bool, error) {
	paths := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, _ os.DirEntry, walkErr error) error {
		if errors.Is(walkErr, os.ErrNotExist) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		paths[filepath.Clean(path)] = true
		return nil
	})
	return paths, err
}

func rollbackTree(root string, existing map[string]bool) {
	var added []string
	err := filepath.WalkDir(root, func(path string, _ os.DirEntry, walkErr error) error {
		if errors.Is(walkErr, os.ErrNotExist) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if !existing[filepath.Clean(path)] {
			added = append(added, path)
		}
		return nil
	})
	if err != nil {
		_ = os.RemoveAll(root)
		return
	}
	sort.Slice(added, func(i, j int) bool {
		return len(added[i]) > len(added[j])
	})
	for _, path := range added {
		if err := os.RemoveAll(path); err != nil {
			_ = os.RemoveAll(root)
			return
		}
	}
}

func extractRegularFilesWithResourceBudget(
	r io.Reader, dest string, extracted *int64, counter *PackageCounter, written *archiveWrites,
) error {
	tr := tar.NewReader(r)
	limit := counter.archiveContentLimit()
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}
		if *extracted > limit {
			return fmt.Errorf("git archive exceeds %d byte limit", limit)
		}
		name := filepath.Clean(header.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("tar entry %q is not a local path", header.Name)
		}
		if err := extractTarEntry(tr, header, dest, name, extracted, counter, written); err != nil {
			return err
		}
	}
}

func extractTarEntry(
	tr *tar.Reader, header *tar.Header, dest, name string, extracted *int64, counter *PackageCounter,
	written *archiveWrites,
) error {
	switch header.Typeflag {
	case tar.TypeXHeader, tar.TypeXGlobalHeader:
		return countArchiveMetadataEntry(counter)
	case tar.TypeDir:
		path := filepath.Join(dest, name)
		if err := countImplicitParentDirs(dest, name, counter); err != nil {
			return err
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			if err := countArchiveMetadataEntry(counter); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := written.mkdirAll(path); err != nil {
			return fmt.Errorf("creating directory for tar entry %q: %w", header.Name, err)
		}
		return nil
	case tar.TypeReg:
		return extractTarRegularFile(tr, header, dest, name, extracted, counter, written)
	case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeCont:
		return countArchiveMetadataEntry(counter)
	default:
		return fmt.Errorf("tar entry %q has unsupported type %d", header.Name, header.Typeflag)
	}
}

func countArchiveMetadataEntry(counter *PackageCounter) error {
	if counter == nil {
		return nil
	}
	return counter.AddEntry(0)
}

// countImplicitParentDirs charges directories that only exist because a nested
// entry needs them. Archives may omit explicit directory entries, so without
// this the file count would understate what is written to disk.
func countImplicitParentDirs(dest, name string, counter *PackageCounter) error {
	if counter == nil {
		return nil
	}
	parent := filepath.Dir(name)
	if parent == "." || parent == name {
		return nil
	}
	if err := countImplicitParentDirs(dest, parent, counter); err != nil {
		return err
	}
	_, err := os.Lstat(filepath.Join(dest, parent))
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return counter.AddEntry(0)
}

func extractTarRegularFile(
	tr *tar.Reader, header *tar.Header, dest, name string, extracted *int64, counter *PackageCounter,
	written *archiveWrites,
) error {
	path := filepath.Join(dest, name)
	if limit := counter.archiveContentLimit(); header.Size > limit-*extracted {
		return fmt.Errorf("git archive exceeds %d byte limit", limit)
	}
	if _, err := os.Lstat(path); err == nil {
		_, discardErr := io.CopyN(io.Discard, tr, header.Size)
		return discardErr
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := countImplicitParentDirs(dest, name, counter); err != nil {
		return err
	}
	if counter != nil {
		if err := counter.AddEntry(header.Size); err != nil {
			return err
		}
	}
	if err := written.mkdirAll(filepath.Dir(path)); err != nil {
		return fmt.Errorf("creating parent for tar entry %q: %w", header.Name, err)
	}
	// Other modules may read the shared tree without the lock, so an entry only
	// appears under its name once it is complete.
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.partial")
	if err != nil {
		return fmt.Errorf("creating tar entry %q: %w", header.Name, err)
	}
	_, copyErr := io.CopyN(temp, tr, header.Size)
	writeErr := errors.Join(copyErr, temp.Close())
	if writeErr == nil {
		writeErr = os.Chmod(temp.Name(), header.FileInfo().Mode().Perm())
	}
	if writeErr == nil {
		writeErr = os.Rename(temp.Name(), path)
	}
	if writeErr != nil {
		_ = os.Remove(temp.Name())
		return fmt.Errorf("writing tar entry %q: %w", header.Name, writeErr)
	}
	written.addFile(path, header.Size)
	*extracted += header.Size
	return nil
}

func (a *sparseArchive) localModuleArchiveSubdirs(ctx context.Context, moduleDir string) ([]string, error) {
	entries, err := os.ReadDir(moduleDir)
	if err != nil {
		return nil, fmt.Errorf("reading materialized module %q: %w", moduleDir, err)
	}
	seen := make(map[string]bool)
	var children []string
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	maxConfigBytes := tfmodules.MaxConfigFileBytesFromContext(ctx)
	for _, name := range tfpath.Select(names, tfpath.IsConfig) {
		path := filepath.Join(moduleDir, name)
		if tfmodules.ConfigFileTooLarge(vfs.DiskFS{}, path, maxConfigBytes) {
			continue
		}
		src, readErr := tfmodules.ReadConfigFileWithMaterializer(ctx, vfs.DiskFS{}, path, a.dest, a.materializeMissingPath)
		if readErr != nil {
			if errors.Is(readErr, errArchiveMaterialization) || ctx.Err() != nil {
				return nil, readErr
			}
			continue
		}
		for _, source := range configModuleSources(src, path) {
			rel, ok := localArchiveSubdir(moduleDir, a.dest, source)
			if !ok || seen[rel] {
				continue
			}
			seen[rel] = true
			children = append(children, rel)
		}
	}
	return children, nil
}

// configModuleSources returns the literal module sources a configuration file
// declares, in native or JSON syntax.
func configModuleSources(src []byte, path string) []string {
	if tfpath.IsJSONConfig(path) {
		return jsonModuleSources(src)
	}
	return localModuleSources(src, path)
}

// jsonModuleSources reads the "module" object of a JSON configuration file.
// Sources with template sequences are not literal, as in native syntax.
func jsonModuleSources(src []byte) []string {
	var root struct {
		Module map[string]json.RawMessage `json:"module"`
	}
	if json.Unmarshal(src, &root) != nil {
		return nil
	}
	sources := make([]string, 0, len(root.Module))
	for _, body := range root.Module {
		var attrs struct {
			Source string `json:"source"`
		}
		if json.Unmarshal(body, &attrs) != nil || attrs.Source == "" || strings.Contains(attrs.Source, "${") {
			continue
		}
		sources = append(sources, strings.TrimSpace(attrs.Source))
	}
	sort.Strings(sources)
	return sources
}

func localModuleSources(src []byte, path string) []string {
	file, diags := hclsyntax.ParseConfig(src, path, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	var sources []string
	for _, block := range body.Blocks {
		if block.Type != "module" {
			continue
		}
		attr := block.Body.Attributes["source"]
		if attr == nil {
			continue
		}
		value, valueDiags := attr.Expr.Value(nil)
		if valueDiags.HasErrors() {
			continue
		}
		source, ok := ctyutil.ConcreteString(value)
		if !ok {
			continue
		}
		sources = append(sources, strings.TrimSpace(source))
	}
	return sources
}

func localArchiveSubdir(moduleDir, packageRoot, source string) (string, bool) {
	if !tfmodules.LooksLikeLocalModuleSource(source) ||
		filepath.IsAbs(source) || strings.HasPrefix(source, "file://") {
		return "", false
	}
	childPath := filepath.Clean(filepath.Join(moduleDir, filepath.FromSlash(source)))
	rel, err := filepath.Rel(packageRoot, childPath)
	if err != nil || pathutil.PathEscapesDir(rel) || rel == "." {
		return "", false
	}
	return rel, true
}

func (rem *bareRemote) extract(ctx context.Context, sha, subdir string) (string, error) {
	key := archiveCacheKey(sha) + "\x00" + filepath.Clean(subdir)
	_, err, _ := rem.extractSF.Do(rem.sfKey(key), func() (interface{}, error) {
		written, extractErr := archiveExtract(
			ctx, rem.barePath, rem.extractBase, sha, subdir, rem.archiveCommand,
			&rem.networkMu,
		)
		// Extraction can also fetch missing blobs into the clone, whose size is
		// not reported, so any write marks the whole entry for measurement.
		if written != 0 || extractErr != nil {
			rem.writes.Add(1)
		}
		return nil, extractErr
	})
	if err != nil {
		return "", err
	}
	dest := archiveCacheDir(rem.extractBase, sha)
	return dest, nil
}
