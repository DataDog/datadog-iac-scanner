/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"sync"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// ScanFS serves the filesystem functions of one scan. The files a scan reads do
// not change under it, so each path's symlinks are resolved once instead of on
// every call that confines a path to its module, and the large documents they
// read are decoded once (see decodeMemo).
type ScanFS struct {
	vfs.Wrapper

	mu       sync.Mutex
	resolved map[string]resolvedPath
	decodes  decodeMemo
}

type resolvedPath struct {
	path string
	err  error
}

func NewScanFS(fsys vfs.FS) *ScanFS {
	return &ScanFS{Wrapper: vfs.Wrapper{FS: fsys}, resolved: make(map[string]resolvedPath)}
}

// RealPathWith is the wrapped FS's real path, remembered for the life of the scan.
func (s *ScanFS) RealPathWith(path string, evalSymlinks func(string) (string, error)) (string, error) {
	s.mu.Lock()
	cached, ok := s.resolved[path]
	s.mu.Unlock()
	if ok {
		return cached.path, cached.err
	}
	resolved, err := vfs.RealPathWith(s.FS, path, evalSymlinks)
	s.mu.Lock()
	s.resolved[path] = resolvedPath{path: resolved, err: err}
	s.mu.Unlock()
	return resolved, err
}

var (
	_ vfs.RealPather          = (*ScanFS)(nil)
	_ vfs.InMemoryFS          = (*ScanFS)(nil)
	_ vfs.UnrecordedReadDirer = (*ScanFS)(nil)
)
