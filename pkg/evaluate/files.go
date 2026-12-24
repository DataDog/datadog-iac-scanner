/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

package evaluate

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ReadFileIn reads the file rel of dir, for files the repository or its
// programs wrote: only a regular file that resolves into dir is read, never a
// link out of it nor a device or pipe that would block. A missing file is
// fs.ErrNotExist.
func ReadFileIn(dir, rel string) ([]byte, error) {
	resolved, err := FileIn(dir, rel)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(resolved) //nolint:gosec // a regular file inside dir
}

// FileIn returns the real path of the file rel of dir if it is a regular file
// that resolves into dir, as ReadFileIn reads it.
func FileIn(dir, rel string) (string, error) {
	resolved, info, err := resolveIn(dir, rel)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", rel)
	}
	return resolved, nil
}

func resolveIn(dir, rel string) (resolved string, info os.FileInfo, err error) {
	if !filepath.IsLocal(rel) {
		return "", nil, fmt.Errorf("%s is outside %s", rel, dir)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", nil, err
	}
	resolved, err = filepath.EvalSymlinks(filepath.Join(dir, rel))
	if err != nil {
		return "", nil, err
	}
	if r, err := filepath.Rel(realDir, resolved); err != nil || !filepath.IsLocal(r) {
		return "", nil, fmt.Errorf("%s is outside %s", rel, dir)
	}
	info, err = os.Stat(resolved)
	return resolved, info, err
}

// OpenRegularIn opens the regular file name of root, for files a program
// wrote: root, opened before the program ran, holds on to its directory
// whatever the program renames or links, and refuses a path that leaves it.
// Only a regular file is opened, never a device or pipe that would block.
func OpenRegularIn(root *os.Root, name string) (*os.File, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return root.Open(name)
}

// ReadRegularIn reads the file OpenRegularIn opens.
func ReadRegularIn(root *os.Root, name string) ([]byte, error) {
	f, err := OpenRegularIn(root, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}
