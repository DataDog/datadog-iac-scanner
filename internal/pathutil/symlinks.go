package pathutil

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
	if cache := resolvedPathCacheFrom(ctx); cache != nil {
		if v, ok := cache.Load(clean); ok {
			return v.(string), nil
		}
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	if cache := resolvedPathCacheFrom(ctx); cache != nil {
		cache.Store(clean, resolved)
	}
	return resolved, nil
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
