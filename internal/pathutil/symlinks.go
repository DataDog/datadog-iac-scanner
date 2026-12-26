package pathutil

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type resolvedPathCacheKey struct{}

// WithResolvedPathCache attaches a scan-scoped EvalSymlinks cache to ctx.
// Nested calls reuse the existing cache so graph walking and evaluation share hits.
func WithResolvedPathCache(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if resolvedPathCacheFrom(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, resolvedPathCacheKey{}, &sync.Map{})
}

func resolvedPathCacheFrom(ctx context.Context) *sync.Map {
	if ctx == nil {
		return nil
	}
	cache, _ := ctx.Value(resolvedPathCacheKey{}).(*sync.Map)
	return cache
}

func EvalSymlinksCached(ctx context.Context, path string) (string, error) {
	clean := filepath.Clean(path)
	cache := resolvedPathCacheFrom(ctx)
	if cache == nil {
		return filepath.EvalSymlinks(clean)
	}
	return resolveCached(cache, clean)
}

// lstat is os.Lstat, which a test counts.
var lstat = os.Lstat

// resolveCached is filepath.EvalSymlinks of clean, a clean path, through
// cache: the parent of clean is resolved through the cache, then the last
// element alone is read, so the directories of one parent cost a read each,
// not one per element of their path. That matters when many workers resolve
// the root modules of one repository at once: the reads of the elements they
// share wait on each other. An absolute path's elements are resolved this
// way; a relative one, and a last element that is a link, as
// filepath.EvalSymlinks resolves them. So is every path on Windows, where
// filepath.EvalSymlinks also expands the short names and fixes the case of
// the elements, which a read of the last element alone does not.
func resolveCached(cache *sync.Map, clean string) (string, error) {
	if v, ok := cache.Load(clean); ok {
		return v.(string), nil
	}
	parent, base := filepath.Dir(clean), filepath.Base(clean)
	var resolved string
	var err error
	if runtime.GOOS == "windows" || !filepath.IsAbs(clean) || parent == clean {
		resolved, err = filepath.EvalSymlinks(clean)
	} else {
		resolved, err = resolveLast(cache, parent, base, clean)
	}
	if err != nil {
		return "", err
	}
	cache.Store(clean, resolved)
	return resolved, nil
}

// resolveLast resolves clean, base in parent, from the resolved parent.
func resolveLast(cache *sync.Map, parent, base, clean string) (string, error) {
	realParent, err := resolveCached(cache, parent)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(realParent, base)
	info, err := lstat(joined)
	if err != nil {
		return "", &fs.PathError{Op: "lstat", Path: clean, Err: errors.Unwrap(err)}
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return filepath.EvalSymlinks(joined)
	}
	return joined, nil
}

func PathEscapesDir(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// StatWithin stats path's real location, or errors if it is not under root's real path.
func StatWithin(root, path string) (fs.FileInfo, error) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(resolvedRoot, resolved); err != nil || PathEscapesDir(rel) {
		return nil, fmt.Errorf("path %q resolves outside %q", path, root)
	}
	return os.Stat(resolved)
}
