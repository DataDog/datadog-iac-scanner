/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package analyzer

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/DataDog/datadog-iac-scanner/internal/metrics"
	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

const (
	cdkTf         = "cdkTf"
	yml           = ".yml"
	yaml          = ".yaml"
	json          = ".json"
	arm           = "azureresourcemanager"
	kubernetes    = platforms.Kubernetes
	terraform     = platforms.Terraform
	gdm           = "googledeploymentmanager"
	ansible       = platforms.Ansible
	grpc          = platforms.GRPC
	dockercompose = platforms.DockerCompose
	dockerfile    = platforms.Dockerfile
	crossplane    = "crossplane"
	knative       = "knative"
	cicd          = platforms.CICD
	dependabot    = "dependabot"
	githubAction  = "githubAction"
	sizeMb        = 1048576
)

type analyzerInfo struct {
	typesFlag       []string
	filePath        string
	maxFileSize     int
	filePlatformMap *sync.Map
	tooLargeMap     *sync.Map
	contentCache    *sync.Map
	helmCache       *sync.Map
	// scanFiles is the analyzer's walked candidate set (slash paths); scopes
	// the Docker Compose override guard to bases that are part of this scan.
	scanFiles map[string]struct{}
}

// Analyzer keeps all the relevant info for the function Analyze
type Analyzer struct {
	RepoPath          string
	Paths             []string
	Types             []string
	Exc               []string
	Only              []string
	GitIgnoreFileName string
	ExcludeGitIgnore  bool
	MaxFileSize       int
	// SizeExemption lists the files MaxFileSize does not apply to.
	SizeExemption *utils.SizeExemption
	NumWorkers    int
	// CollectKustomizeRoots records the directories holding a kustomization
	// file in AnalyzedPaths.KustomizeRoots.
	CollectKustomizeRoots bool
}

// nolint:gocyclo
// Analyze will go through the slice paths given and determine what type of queries should be loaded
// should be loaded based on the extension of the file and the content
func Analyze(ctx context.Context, a *Analyzer) (model.AnalyzedPaths, error) {
	contextLogger := logger.FromContext(ctx)
	// start metrics for file analyzer
	metrics.Metric.Start("file_type_analyzer")
	defer metrics.Metric.Stop()
	returnAnalyzedPaths := model.AnalyzedPaths{
		Types:       make([]string, 0),
		Exc:         make([]string, 0),
		ExpectedLOC: 0,
	}

	gitPath := filepath.Join(a.RepoPath, ".git")

	var err error
	var files []string
	var chartRoots []string
	var kustomizeRoots []string
	var totalFiles int
	// results is the channel shared by the workers that contains the types found
	results := make(chan string)
	locCount := make(chan int)
	ignoreFiles := make([]string, 0)
	projectConfigFiles := make([]string, 0)
	hasGitIgnoreFile, gitIgnore := shouldConsiderGitIgnoreFile(ctx, a.RepoPath, a.GitIgnoreFileName, a.ExcludeGitIgnore)
	if a.Exc, err = expandPaths(a.Exc); err != nil {
		return returnAnalyzedPaths, fmt.Errorf("failed to expand ignore-paths: %w", err)
	}
	if a.Only, err = expandPaths(a.Only); err != nil {
		return returnAnalyzedPaths, fmt.Errorf("failed to expand only-paths: %w", err)
	}
	excMatcher := pathutil.NewMatcher(a.Exc)
	var onlyMatcher *pathutil.Matcher
	if a.Only != nil {
		onlyMatcher = &pathutil.Matcher{}
		for _, p := range a.Only {
			onlyMatcher.AddLiteral(p)
		}
	}
	isIncluded := func(p string) bool {
		return onlyMatcher == nil || onlyMatcher.Match(p)
	}
	// get all the files inside the given paths
	for _, path := range a.Paths {
		pathInfo, statErr := os.Stat(path)
		if statErr != nil {
			return returnAnalyzedPaths, fmt.Errorf("failed to analyze path: %w", statErr)
		}
		singleFilePath := !pathInfo.IsDir()
		walkRootDirChecked := false
		if err := filepath.WalkDir(path, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == gitPath {
				norm := filepath.ToSlash(path)
				a.Exc = append(a.Exc, norm)
				excMatcher.AddLiteral(norm)
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			trimmedPath, relErr := filepath.Rel(a.RepoPath, path)
			insideRepo := relErr == nil &&
				trimmedPath != ".." &&
				!strings.HasPrefix(trimmedPath, ".."+string(os.PathSeparator))

			// One scope predicate shared by the file inventory and the
			// Kustomize root collector: gitignore (with the single-file
			// parent check the walk cannot do itself), exclude and only.
			gitIgnored := func(trimmed string) bool {
				return insideRepo && hasGitIgnoreFile &&
					(gitIgnore.MatchesPath(trimmed) ||
						(singleFilePath && gitIgnore.MatchesParentDir(trimmed)))
			}
			inScope := func(p string, ignored bool) bool {
				return !ignored && !excMatcher.Match(p) && isIncluded(p)
			}

			if d.IsDir() {
				if provider.IsTerraformCacheDir(path) {
					return filepath.SkipDir
				}
				// When the walk root starts below an ignored ancestor, git never
				// enters that ancestor so MatchesDir on the root basename is not
				// enough. One parent check per WalkDir root preserves pruning
				// without re-testing every file or directory in the tree.
				if insideRepo && hasGitIgnoreFile && !walkRootDirChecked {
					walkRootDirChecked = true
					if gitIgnore.MatchesParentDir(trimmedPath) {
						norm := filepath.ToSlash(path)
						ignoreFiles = append(ignoreFiles, norm)
						a.Exc = append(a.Exc, norm)
						excMatcher.AddLiteral(norm)
						return filepath.SkipDir
					}
				}
				// Pruning the subtree is cheaper than testing every file below
				// it, and it is what makes an ignored directory final: git
				// cannot re-include a file whose parent is excluded, so the
				// files under it must never be considered at all. The directory
				// itself is recorded as excluded so downstream walks skip it too.
				if insideRepo && hasGitIgnoreFile && gitIgnore.MatchesDir(trimmedPath) {
					norm := filepath.ToSlash(path)
					ignoreFiles = append(ignoreFiles, norm)
					a.Exc = append(a.Exc, norm)
					excMatcher.AddLiteral(norm)
					return filepath.SkipDir
				}
				return nil
			}

			totalFiles++

			if d.Type()&fs.ModeSymlink != 0 {
				if _, statErr := os.Stat(path); statErr != nil {
					norm := filepath.ToSlash(path)
					ignoreFiles = append(ignoreFiles, norm)
					a.Exc = append(a.Exc, norm)
					excMatcher.AddExactFile(norm)
					return nil
				}
			}

			// Before the extension filter: "Kustomization" has none.
			if a.CollectKustomizeRoots && isKustomizationFile(filepath.Base(path)) &&
				inScope(path, gitIgnored(trimmedPath)) {
				kustomizeRoots = append(kustomizeRoots, filepath.ToSlash(filepath.Dir(path)))
			}

			if filepath.Base(path) == "Chart.yaml" {
				chartRoots = append(chartRoots, filepath.ToSlash(filepath.Dir(path)))
			}

			ext := utils.ExtensionFromPath(path)
			if !utils.IsSupportedFileType(ext) {
				return nil
			}

			if isConfigFile(path, defaultConfigSuffixes) {
				norm := filepath.ToSlash(path)
				projectConfigFiles = append(projectConfigFiles, norm)
				a.Exc = append(a.Exc, norm)
				excMatcher.AddExactFile(norm)
				return nil
			}

			if gitIgnored(trimmedPath) {
				norm := filepath.ToSlash(path)
				ignoreFiles = append(ignoreFiles, norm)
				a.Exc = append(a.Exc, norm)
				excMatcher.AddExactFile(norm)
				return nil
			}

			if excMatcher.Match(path) || !isIncluded(path) {
				return nil
			}

			files = append(files, filepath.ToSlash(path))
			return nil
		}); err != nil {
			contextLogger.Error().Msgf("failed to analyze path %s: %s", path, err)
		}
	}

	// unwanted is the channel shared by the workers that contains the unwanted files that the parser will ignore
	unwanted := make(chan string, len(files))

	typesFlag := typesLower(a.Types)

	// The walked candidate set: a default compose base on disk but outside the
	// scan (targeted path, ignore-paths, only-paths) never consumes its
	// override file, so the override must not be dropped from classification
	// on its behalf. Workers read the set, never write it.
	scanFiles := make(map[string]struct{}, len(files))
	for _, f := range files {
		scanFiles[f] = struct{}{}
	}

	var filePlatformMap sync.Map
	var tooLargeMap sync.Map
	var contentCache sync.Map
	var helmCacheLocal sync.Map

	// Detect each file's type with a bounded worker pool. File-type detection
	// reads file content (I/O-bound), so it does not consume the shared CPU
	// budget and fans out wider than the core count (same [min,max] bounds as the
	// filesystem reader). Workers write into the results/unwanted/locCount
	// channels, which computeValues drains concurrently below; the channels are
	// closed once all files are processed.
	//
	// forEachErr is written by the goroutine before it closes the channels and
	// read only after computeValues has drained them to completion; the channel
	// close/receive ordering guarantees the write is visible here without a race.
	var forEachErr error
	go func() {
		forEachErr = utils.ForEach(ctx, files,
			utils.PoolOptions{Workers: a.NumWorkers, MinWorkers: utils.IOMinWorkers, MaxWorkers: utils.IOMaxWorkers},
			func(ctx context.Context, filePath string, _ int) error {
				analyzerInfo := &analyzerInfo{
					typesFlag:       typesFlag,
					filePath:        filePath,
					maxFileSize:     a.SizeExemption.MaxFileSize(filePath, a.MaxFileSize),
					filePlatformMap: &filePlatformMap,
					tooLargeMap:     &tooLargeMap,
					contentCache:    &contentCache,
					helmCache:       &helmCacheLocal,
					scanFiles:       scanFiles,
				}
				analyzerInfo.worker(ctx, results, unwanted, locCount)
				return nil
			})
		close(unwanted)
		close(results)
		close(locCount)
	}()

	availableTypes, unwantedPaths, loc := computeValues(results, unwanted, locCount)
	// A canceled scan must surface the cancellation rather than be reported as a
	// successful analysis with partial results.
	if forEachErr != nil {
		return returnAnalyzedPaths, forEachErr
	}
	multiPlatformTypeCheck(&availableTypes)
	unwantedPaths = append(unwantedPaths, ignoreFiles...)
	unwantedPaths = append(unwantedPaths, projectConfigFiles...)
	returnAnalyzedPaths.Types = availableTypes
	returnAnalyzedPaths.Exc = unwantedPaths
	returnAnalyzedPaths.ExpectedLOC = loc

	fp := make(map[string]string, len(files))
	filePlatformMap.Range(func(k, v interface{}) bool {
		fp[k.(string)] = v.(string)
		return true
	})
	returnAnalyzedPaths.FilePlatform = fp
	tooLarge := make(map[string]string)
	tooLargeMap.Range(func(k, v interface{}) bool {
		tooLarge[k.(string)] = v.(string)
		return true
	})
	returnAnalyzedPaths.TooLarge = tooLarge
	returnAnalyzedPaths.TotalFiles = totalFiles
	returnAnalyzedPaths.ChartRoots = chartRoots
	returnAnalyzedPaths.KustomizeRoots = kustomizeRoots

	unwantedSet := make(map[string]struct{}, len(unwantedPaths))
	for _, p := range unwantedPaths {
		unwantedSet[p] = struct{}{}
	}
	inventory := make([]string, 0, len(files))
	for _, f := range files {
		if _, skip := unwantedSet[f]; skip {
			continue
		}
		inventory = append(inventory, f)
	}
	returnAnalyzedPaths.Inventory = inventory

	cacheOut := make(map[string][]byte)
	contentCache.Range(func(k, v interface{}) bool {
		cacheOut[k.(string)] = v.([]byte)
		return true
	})
	returnAnalyzedPaths.ContentCache = cacheOut

	return returnAnalyzedPaths, nil
}

// worker determines the type of the file by ext (dockerfile and terraform)/content and
// writes the answer to the results channel
// if no types were found, the worker will write the path of the file in the unwanted channel
func (a *analyzerInfo) worker(ctx context.Context, results, unwanted chan<- string, locCount chan<- int) {
	ext := utils.ExtensionFromPath(a.filePath)
	if ext == "" {
		return
	}

	if utils.ContentCheckForFileType(ext) == utils.DockerfileContent && !a.isAvailableType(dockerfile) {
		unwanted <- a.filePath
		return
	}

	if a.maxFileSize >= 0 && !utils.NeedsContentCheck(ext) {
		if info, err := os.Stat(a.filePath); err == nil {
			if float64(info.Size())/float64(sizeMb) > float64(a.maxFileSize) {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Warn().Msgf(
					"file %s exceeds maximum file size of %d Mb", a.filePath, a.maxFileSize)
				a.recordTooLarge(ext)
				unwanted <- a.filePath
				return
			}
		}
	}

	content, ok, tooLarge := a.readClassifyContent(ctx, ext)
	if tooLarge || !ok {
		unwanted <- a.filePath
		return
	}

	platform := classifyFile(ctx, vfs.DiskFS{}, a.filePath, content, a.typesFlag, a.helmCache, a.scanFiles)
	if platform == "" {
		unwanted <- a.filePath
		return
	}
	if !a.isAvailableType(platform) {
		if utils.NeedsContentCheck(ext) {
			unwanted <- a.filePath
		}
		return
	}
	a.persistWorkerState(content, platform)
	results <- platform
	// Counted only once the file is known to be scanned, and from the content
	// read for classification when there is any, so the file is opened once.
	locCount <- a.countLines(ctx, content)
}

// recordTooLarge notes a file skipped for its size when its extension alone
// gives a platform the scan covers. A file classified by its content is not
// noted: unread, it is not known to be IaC.
func (a *analyzerInfo) recordTooLarge(ext string) {
	platform := utils.PlatformForFileType(ext)
	if platform == "" || a.tooLargeMap == nil || !a.isAvailableType(platform) {
		return
	}
	a.tooLargeMap.Store(a.filePath, platform)
}

func (a *analyzerInfo) countLines(ctx context.Context, content []byte) int {
	if content != nil {
		return utils.CountLines(content)
	}
	lineCount, err := utils.LineCounter(ctx, a.filePath)
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Err(err).Msgf("failed to count lines of '%s'", a.filePath)
	}
	return lineCount
}

func (a *analyzerInfo) readClassifyContent(ctx context.Context, ext string) (content []byte, ok, tooLarge bool) {
	if !utils.NeedsContentCheck(ext) {
		return nil, true, false
	}
	file, err := os.Open(filepath.Clean(a.filePath))
	if err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Msgf("failed to analyze file: %s", err)
		return nil, false, false
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Err(closeErr).Msgf("failed to close '%s'", a.filePath)
		}
	}()

	size := int64(-1)
	if info, statErr := file.Stat(); statErr == nil {
		size = info.Size()
		if a.maxFileSize >= 0 && float64(size)/float64(sizeMb) > float64(a.maxFileSize) {
			contextLogger := logger.FromContext(ctx)
			contextLogger.Warn().Msgf(
				"file %s exceeds maximum file size of %d Mb", a.filePath, a.maxFileSize)
			return nil, false, true
		}
	}

	// Sizing the buffer from the stat already taken above reads the file in one
	// pass. io.ReadAll would start at 512 bytes and repeatedly double, so every
	// classified file would cost a handful of allocations and copies instead.
	var buf bytes.Buffer
	if size > 0 && int64(int(size)) == size {
		buf.Grow(int(size) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(file); err != nil {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Msgf("failed to analyze file: %s", err)
		return nil, false, false
	}
	return buf.Bytes(), true, false
}

func (a *analyzerInfo) persistWorkerState(content []byte, platform string) {
	if a.contentCache != nil && len(content) > 0 {
		a.contentCache.Store(a.filePath, content)
	}
	if a.filePlatformMap != nil {
		a.filePlatformMap.Store(a.filePath, platform)
	}
}

// computeValues computes expected Lines of Code to be scanned from locCount channel
// and creates the types and unwanted slices from the channels removing any duplicates.
func computeValues(types, unwanted chan string, locCount chan int) (typesS, unwantedS []string, locTotal int) {
	var val int
	unwantedSet := make(map[string]struct{})
	typeSet := make(map[string]struct{})
	for locCount != nil || unwanted != nil || types != nil {
		select {
		case i, ok := <-locCount:
			if ok {
				val += i
			} else {
				locCount = nil
			}
		case i, ok := <-unwanted:
			if ok {
				unwantedSet[i] = struct{}{}
			} else {
				unwanted = nil
			}
		case i, ok := <-types:
			if ok {
				typeSet[i] = struct{}{}
			} else {
				types = nil
			}
		}
	}
	typeSlice := make([]string, 0, len(typeSet))
	for k := range typeSet {
		typeSlice = append(typeSlice, k)
	}
	unwantedSlice := make([]string, 0, len(unwantedSet))
	for k := range unwantedSet {
		unwantedSlice = append(unwantedSlice, k)
	}
	return typeSlice, unwantedSlice, val
}

// getKeysFromTypesFlag gets all the regexes keys related to the types flag
func getKeysFromTypesFlag(typesFlag []string) []string {
	ks := make([]string, 0, len(types))
	for i := range typesFlag {
		t := typesFlag[i]

		if regexes, ok := supportedRegexes[t]; ok {
			ks = append(ks, regexes...)
		}
	}
	return ks
}

// expandPaths expands a slice of path expressions (which may include globs) into concrete paths.
//
// The nil/empty distinction in the return value is intentional and meaningful:
//   - nil input (or empty input) → nil output: signals "no restriction configured"
//   - non-empty input → non-nil output (possibly []string{}): signals "restriction is in
//     effect", even if all glob patterns matched nothing. Callers must treat a non-nil
//     empty result as "restrict to zero files", not as "no restriction".
func expandPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	expanded := make([]string, 0, len(paths))
	for _, p := range paths {
		exp, err := provider.GetExcludePaths(p)
		if err != nil {
			return nil, err
		}
		expanded = append(expanded, exp...)
	}
	return expanded, nil
}

func isConfigFile(path string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if suffix != "" && strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

// shouldConsiderGitIgnoreFile verifies if the scan should exclude the files according to the .gitignore file
func shouldConsiderGitIgnoreFile(ctx context.Context, path, gitIgnore string, excludeGitIgnoreFile bool) (hasGitIgnoreFileRes bool,
	gitIgnoreRes *gitIgnoreMatcher) {
	contextLogger := logger.FromContext(ctx)
	gitIgnorePath := filepath.ToSlash(filepath.Join(path, gitIgnore))
	_, err := os.Stat(gitIgnorePath)

	if !excludeGitIgnoreFile && err == nil && gitIgnore != "" {
		gitIgnore, _ := compileGitIgnoreFile(gitIgnorePath)
		if gitIgnore != nil {
			contextLogger.Info().Msgf(".gitignore file was found in '%s' and it will be used to automatically exclude paths", path)
			return true, gitIgnore
		}
	}
	return false, nil
}

func multiPlatformTypeCheck(typesSelected *[]string) {
	if slices.Contains(*typesSelected, "serverlessfw") && !slices.Contains(*typesSelected, "cloudformation") {
		*typesSelected = append(*typesSelected, "cloudformation")
	}
	if slices.Contains(*typesSelected, "knative") && !slices.Contains(*typesSelected, "kubernetes") {
		*typesSelected = append(*typesSelected, "kubernetes")
	}
}

func (a *analyzerInfo) isAvailableType(typeName string) bool {
	// no flag is set
	if len(a.typesFlag) == 1 && a.typesFlag[0] == "" {
		return true
	}
	// type flag is set
	return slices.Contains(a.typesFlag, typeName)
}

func typesLower(types []string) []string {
	out := make([]string, len(types))
	for i := range types {
		out[i] = strings.ToLower(types[i])
	}
	return out
}
