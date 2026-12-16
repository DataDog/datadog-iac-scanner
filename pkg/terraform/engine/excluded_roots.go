/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"path/filepath"
	"slices"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/scope"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// withoutExcludedRoots leaves out of module evaluation the folders whose configuration files are
// all excluded and that no other folder reaches. Such a folder is a root no finding can come from,
// and a module it alone calls is evaluated as a root of its own, as if the folder were not there.
// A folder an in-scope one reaches stays: its files are context for that evaluation.
func withoutExcludedRoots(
	ctx context.Context, files model.FileMetadatas, repoPath string, fsys vfs.FS,
	resolver tfeval.RemoteResolver, s *scope.Scope,
) model.FileMetadatas {
	if s == nil {
		return files
	}
	byDir, live := configDirs(files, repoPath, s.Excludes)
	if len(live) == len(byDir) {
		return files
	}
	if fsys == nil {
		fsys = vfs.Default()
	}
	reached, ok := reachedDirs(ctx, byDir, live, repoPath, fsys, resolver)
	if !ok {
		return files
	}
	kept := make(model.FileMetadatas, 0, len(files))
	for _, f := range files {
		if f != nil && tfpath.IsConfig(f.FilePath) && !reached[filepath.Dir(absPath(f.FilePath, repoPath))] {
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

// configDirs groups the configuration files by folder, and lists the folders holding a file
// excluded does not exclude.
func configDirs(files model.FileMetadatas, repoPath string, excluded func(...string) bool) (
	byDir map[string][]*model.FileMetadata, live []string,
) {
	byDir = make(map[string][]*model.FileMetadata)
	inScope := make(map[string]bool)
	for _, f := range files {
		if f == nil || !tfpath.IsConfig(f.FilePath) {
			continue
		}
		dir := filepath.Dir(absPath(f.FilePath, repoPath))
		byDir[dir] = append(byDir[dir], f)
		if !inScope[dir] && !excluded(f.FilePath) {
			inScope[dir] = true
			live = append(live, dir)
		}
	}
	return byDir, live
}

// reachedDirs returns the folders live reach through module calls, live included. ok is false when
// a call cannot be read from the documents: it may reach any folder.
func reachedDirs(
	ctx context.Context, byDir map[string][]*model.FileMetadata, live []string, repoPath string,
	fsys vfs.FS, resolver tfeval.RemoteResolver,
) (reached map[string]bool, ok bool) {
	reached = make(map[string]bool, len(byDir))
	for _, dir := range live {
		reached[dir] = true
	}
	queue := slices.Clone(live)
	for len(queue) > 0 {
		dir := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		called, ok := calledModuleDirsFromDocuments(ctx, fsys, byDir[dir], repoPath, resolver)
		if !ok {
			return nil, false
		}
		for _, c := range called {
			if !reached[c] {
				reached[c] = true
				queue = append(queue, c)
			}
		}
	}
	return reached, true
}
