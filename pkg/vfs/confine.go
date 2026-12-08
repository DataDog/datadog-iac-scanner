/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package vfs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ErrOutsideRoot marks a path that a scanned file names but that resolves
// outside the directory its reads are confined to.
var ErrOutsideRoot = errors.New("outside the scan root")

// Confine resolves rel against baseDir (preserving paths already prefixed with
// baseDir or rootDir, as produced by Terraform's path.module/path.root
// interpolation) and returns the joined path when it stays within baseDir or
// rootDir. On the host disk the check also follows symlinks, so a link inside
// the tree cannot point outside it.
func Confine(fsys FS, baseDir, rootDir, rel string) (string, error) {
	base := filepath.Clean(baseDir)
	root := filepath.Clean(rootDir)
	if rootDir == "" {
		root = base
	}
	joined := JoinUnderRoots(base, root, rel)
	if err := checkConfined(fsys, base, root, joined); err != nil {
		return "", fmt.Errorf("path %q is %w", rel, ErrOutsideRoot)
	}
	return joined, nil
}

// checkConfined verifies that an already-resolved target path stays within
// base or root (including after resolving symlinks on disk).
func checkConfined(fsys FS, base, root, target string) error {
	checkBase := filepath.Clean(base)
	checkRoot := filepath.Clean(root)
	if root == "" {
		checkRoot = checkBase
	}
	checkTarget := filepath.Clean(target)
	if !IsInMemory(fsys) {
		checkBase = AbsOrClean(fsys, checkBase)
		checkRoot = AbsOrClean(fsys, checkRoot)
		checkTarget = AbsOrClean(fsys, checkTarget)
	}
	for _, allowed := range []string{checkBase, checkRoot} {
		relToRoot, err := filepath.Rel(allowed, checkTarget)
		if err == nil && WithinRel(relToRoot) && verifyResolvedConfined(fsys, allowed, checkTarget) == nil {
			return nil
		}
	}
	return fmt.Errorf("path %q is %w", target, ErrOutsideRoot)
}

// JoinUnderRoots joins rel to base, keeping an absolute rel and a relative rel
// that already starts with base or root as they are (cleaned).
func JoinUnderRoots(base, root, rel string) string {
	if filepath.IsAbs(rel) {
		return filepath.Clean(rel)
	}
	cleaned := filepath.Clean(rel)
	for _, allowed := range []string{base, root} {
		if cleaned == allowed || strings.HasPrefix(cleaned, allowed+string(filepath.Separator)) {
			return cleaned
		}
	}
	return filepath.Clean(filepath.Join(base, rel))
}

// WithinRel reports whether a filepath.Rel result stays inside its base.
func WithinRel(rel string) bool {
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func verifyResolvedConfined(fsys FS, root, joined string) error {
	if IsInMemory(fsys) || Source(fsys, joined) != filepath.Clean(joined) {
		// A view serving the path from another file has confined that file (Source).
		return nil
	}
	realRoot := root
	if resolved, err := RealPath(fsys, root); err == nil {
		realRoot = resolved
	}
	candidate := filepath.Clean(joined)
	rootClean := filepath.Clean(root)
	for {
		if resolved, err := RealPath(fsys, candidate); err == nil {
			rel, err := filepath.Rel(realRoot, resolved)
			if err != nil || !WithinRel(rel) {
				return fmt.Errorf("path %q is outside the configuration directory", joined)
			}
			return nil
		}
		if candidate == rootClean {
			return nil
		}
		relToRoot, err := filepath.Rel(rootClean, candidate)
		if err != nil || !WithinRel(relToRoot) {
			return nil
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			return nil
		}
		candidate = parent
	}
}

type readRootKey struct{}

// WithReadRoot sets the directory that the files a scanned file references
// must stay within: the repository, or the input of a custom scan. Each
// scanned file under root is confined to it.
func WithReadRoot(ctx context.Context, root string) context.Context {
	if root == "" {
		return ctx
	}
	return context.WithValue(ctx, readRootKey{}, filepath.Clean(root))
}

// ReadRoot returns the directory that reads on behalf of a scanned file in dir
// must stay within: the context's read root when dir lies under it, else the
// repository holding dir, else dir itself. It reports false only for an
// in-memory filesystem with neither: such a filesystem serves only the files
// it was given and never reads the host disk.
func ReadRoot(ctx context.Context, fsys FS, dir string) (string, bool) {
	dir = filepath.Clean(dir)
	if !IsInMemory(fsys) {
		dir = AbsOrClean(fsys, dir)
	}
	if root, _ := ctx.Value(readRootKey{}).(string); root != "" {
		checkRoot := root
		if !IsInMemory(fsys) {
			checkRoot = AbsOrClean(fsys, checkRoot)
		}
		if rel, err := filepath.Rel(checkRoot, dir); err == nil && WithinRel(rel) {
			return checkRoot, true
		}
	}
	if root, ok := RepositoryRoot(fsys, dir); ok {
		return root, true
	}
	if IsInMemory(fsys) {
		return "", false
	}
	return dir, true
}

// ConfineRead verifies that target, an already-resolved path that a scanned
// file in baseDir is about to read, stays within the file's read root (see
// ReadRoot). Unlike Confine, it does not re-join target to baseDir.
func ConfineRead(ctx context.Context, fsys FS, baseDir, target string) error {
	if checkConfined(fsys, baseDir, baseDir, target) == nil {
		return nil
	}
	root, ok := ReadRoot(ctx, fsys, baseDir)
	if !ok {
		return nil
	}
	return checkConfined(fsys, baseDir, root, target)
}
