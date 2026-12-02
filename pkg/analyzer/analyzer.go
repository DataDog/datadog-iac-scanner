/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package analyzer

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/DataDog/datadog-iac-scanner/internal/metrics"
	"github.com/DataDog/datadog-iac-scanner/internal/pathutil"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/moby/buildkit/frontend/dockerfile/command"
	dockerparser "github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/pkg/errors"
)

// move the openApi regex to public to be used on file.go
// openAPIRegex - Regex that finds OpenAPI defining property "openapi" or "swagger"
// openAPIRegexInfo - Regex that finds OpenAPI defining property "info"
// openAPIRegexPath - Regex that finds OpenAPI defining property "paths", "components", or "webhooks" (from 3.1.0)
// cloudRegex - Regex that finds CloudFormation defining property "Resources"
// k8sRegex - Regex that finds Kubernetes defining property "apiVersion"
// k8sRegexKind - Regex that finds Kubernetes defining property "kind"
// k8sRegexMetadata - Regex that finds Kubernetes defining property "metadata"
// k8sRegexSpec - Regex that finds Kubernetes defining property "spec"
var (
	OpenAPIRegex                                    = regexp.MustCompile(`("(openapi|swagger)"|(openapi|swagger))\s*:`)
	OpenAPIRegexInfo                                = regexp.MustCompile(`("info"|info)\s*:`)
	OpenAPIRegexPath                                = regexp.MustCompile(`("(paths|components|webhooks)"|(paths|components|webhooks))\s*:`)
	armRegexContentVersion                          = regexp.MustCompile(`"contentVersion"\s*:`)
	armRegexResources                               = regexp.MustCompile(`"resources"\s*:`)
	cloudRegex                                      = regexp.MustCompile(`("Resources"|Resources)\s*:`)
	k8sRegex                                        = regexp.MustCompile(`("apiVersion"|apiVersion)\s*:`)
	k8sRegexKind                                    = regexp.MustCompile(`("kind"|kind)\s*:`)
	tfPlanRegexPV                                   = regexp.MustCompile(`"planned_values"\s*:`)
	tfPlanRegexRC                                   = regexp.MustCompile(`"resource_changes"\s*:`)
	tfPlanRegexConf                                 = regexp.MustCompile(`"configuration"\s*:`)
	tfPlanRegexTV                                   = regexp.MustCompile(`"terraform_version"\s*:`)
	cdkTfRegexMetadata                              = regexp.MustCompile(`"metadata"\s*:`)
	cdkTfRegexStackName                             = regexp.MustCompile(`"stackName"\s*:`)
	cdkTfRegexTerraform                             = regexp.MustCompile(`"terraform"\s*:`)
	artifactsRegexKind                              = regexp.MustCompile(`("kind"|kind)\s*:`)
	artifactsRegexProperties                        = regexp.MustCompile(`("properties"|properties)\s*:`)
	artifactsRegexParametes                         = regexp.MustCompile(`("parameters"|parameters)\s*:`)
	policyAssignmentArtifactRegexPolicyDefinitionID = regexp.MustCompile(`("policyDefinitionId"|policyDefinitionId)\s*:`)
	roleAssignmentArtifactRegexPrincipalIds         = regexp.MustCompile(`("principalIds"|principalIds)\s*:`)
	roleAssignmentArtifactRegexRoleDefinitionID     = regexp.MustCompile(`("roleDefinitionId"|roleDefinitionId)\s*:`)
	templateArtifactRegexParametes                  = regexp.MustCompile(`("template"|template)\s*:`)
	blueprintpRegexTargetScope                      = regexp.MustCompile(`("targetScope"|targetScope)\s*:`)
	blueprintpRegexProperties                       = regexp.MustCompile(`("properties"|properties)\s*:`)
	buildahRegex                                    = regexp.MustCompile(`buildah\s*from\s*\w+`)
	crossPlaneRegex                                 = regexp.MustCompile(`"?apiVersion"?\s*:\s*(\w+\.)+crossplane\.io/v\w+\s*`)
	knativeRegex                                    = regexp.MustCompile(`"?apiVersion"?\s*:\s*(\w+\.)+knative\.dev/v\w+\s*`)
	rootAPIVersionRegex                             = regexp.MustCompile(`(?m)^["']?apiVersion["']?\s*:\s*["']?([^"'\s#]+)`)
	catalogAPIVersionRegex                          = regexp.MustCompile(`^(v3|backstage\.io/v\w+)$`)
	pulumiNameRegex                                 = regexp.MustCompile(`name\s*:`)
	pulumiRuntimeRegex                              = regexp.MustCompile(`runtime\s*:`)
	pulumiResourcesRegex                            = regexp.MustCompile(`resources\s*:`)
	serverlessServiceRegex                          = regexp.MustCompile(`service\s*:`)
	serverlessProviderRegex                         = regexp.MustCompile(`(^|\n)provider\s*:`)
	cicdOnRegex                                     = regexp.MustCompile(`on["']?\s*:`)
	cicdJobsRegex                                   = regexp.MustCompile(`jobs["']?\s*:`)
	githubActionManifestRunsRegex                   = regexp.MustCompile(`(^|\n)["']?runs["']?\s*:`)
	githubActionManifestUsingRegex                  = regexp.MustCompile(`\s*["']?using["']?\s*:\s*['"]?(composite|docker|node\d+)`)
	dependabotVersionRegex                          = regexp.MustCompile(`\s*version:\s*`)
	dependabotUpdatesRegex                          = regexp.MustCompile(`\s*updates:\s*`)
	dependabotPackageEcosystemRegex                 = regexp.MustCompile(`\s*package-ecosystem:\s*`)
)

var (
	listKeywordsGoogleDeployment = []string{"resources"}
	armRegexTypes                = []string{"blueprint", "templateArtifact", "roleAssignmentArtifact", "policyAssignmentArtifact"}
	supportedRegexes             = map[string][]string{
		"azureresourcemanager": append(armRegexTypes, arm),
		"buildah":              {"buildah"},
		"cicd":                 {"cicd", "dependabot", "githubAction"},
		"cloudformation":       {"cloudformation"},
		"crossplane":           {"crossplane"},
		"knative":              {"knative"},
		"kubernetes":           {"kubernetes"},
		"openapi":              {"openapi"},
		"terraform":            {"terraform", "cdkTf"},
		"pulumi":               {"pulumi"},
		"serverlessfw":         {"serverlessfw"},
	}
	listKeywordsAnsible = []string{"name", "gather_facts",
		"hosts", "tasks", "become", "with_items", "with_dict",
		"when", "become_pass", "become_exe", "become_flags"}
	playBooks               = "playbooks"
	ansibleHost             = []string{"all", "ungrouped"}
	listKeywordsAnsibleHots = []string{"hosts", "children"}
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
)

// regexSlice is a struct to contain a slice of regex
type regexSlice struct {
	regex []*regexp.Regexp
}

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
	// terragrunt: terragrunt.hcl units are scanned (--x-terragrunt).
	terragrunt bool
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
	// Terragrunt makes terragrunt.hcl units part of the inventory, as Terraform.
	Terragrunt bool
}

// types is a map that contains the regex by type
var types = map[string]regexSlice{
	"openapi": {
		regex: []*regexp.Regexp{
			OpenAPIRegex,
			OpenAPIRegexInfo,
			OpenAPIRegexPath,
		},
	},
	"kubernetes": {
		regex: []*regexp.Regexp{
			k8sRegex,
			k8sRegexKind,
		},
	},
	"crossplane": {
		regex: []*regexp.Regexp{
			crossPlaneRegex,
			k8sRegexKind,
		},
	},
	"knative": {
		regex: []*regexp.Regexp{
			knativeRegex,
			k8sRegexKind,
		},
	},
	"cloudformation": {
		regex: []*regexp.Regexp{
			cloudRegex,
		},
	},
	"azureresourcemanager": {
		[]*regexp.Regexp{
			armRegexContentVersion,
			armRegexResources,
		},
	},
	"terraform": {
		[]*regexp.Regexp{
			tfPlanRegexConf,
			tfPlanRegexPV,
			tfPlanRegexRC,
			tfPlanRegexTV,
		},
	},
	"cdkTf": {
		[]*regexp.Regexp{
			cdkTfRegexMetadata,
			cdkTfRegexStackName,
			cdkTfRegexTerraform,
		},
	},
	"policyAssignmentArtifact": {
		[]*regexp.Regexp{
			artifactsRegexKind,
			artifactsRegexProperties,
			artifactsRegexParametes,
			policyAssignmentArtifactRegexPolicyDefinitionID,
		},
	},
	"roleAssignmentArtifact": {
		[]*regexp.Regexp{
			artifactsRegexKind,
			artifactsRegexProperties,
			roleAssignmentArtifactRegexPrincipalIds,
			roleAssignmentArtifactRegexRoleDefinitionID,
		},
	},
	"templateArtifact": {
		[]*regexp.Regexp{
			artifactsRegexKind,
			artifactsRegexProperties,
			artifactsRegexParametes,
			templateArtifactRegexParametes,
		},
	},
	"blueprint": {
		[]*regexp.Regexp{
			blueprintpRegexTargetScope,
			blueprintpRegexProperties,
		},
	},
	"buildah": {
		[]*regexp.Regexp{
			buildahRegex,
		},
	},
	"pulumi": {
		[]*regexp.Regexp{
			pulumiNameRegex,
			pulumiRuntimeRegex,
			pulumiResourcesRegex,
		},
	},
	"serverlessfw": {
		[]*regexp.Regexp{
			serverlessServiceRegex,
			serverlessProviderRegex,
		},
	},
	// The regexes only discard the files that cannot be a workflow cheaply
	// (they also match condition:, runs-on: or "on":); matchesType then checks
	// that on and jobs are keys of the document root (see isWorkflow).
	"cicd": {
		[]*regexp.Regexp{
			cicdOnRegex,
			cicdJobsRegex,
		},
	},
	"dependabot": {
		[]*regexp.Regexp{
			dependabotVersionRegex,
			dependabotUpdatesRegex,
			dependabotPackageEcosystemRegex,
		},
	},
	"githubAction": {
		[]*regexp.Regexp{
			githubActionManifestRunsRegex,
			githubActionManifestUsingRegex,
		},
	},
}

var defaultConfigSuffixes = []string{"pnpm-lock.yaml"}

// Required substrings per platform; skip regex when none are present.
var contentHints = map[string][][]byte{
	"kubernetes":               {[]byte("apiVersion")},
	"crossplane":               {[]byte("crossplane.io")},
	"knative":                  {[]byte("knative.dev")},
	"cloudformation":           {[]byte("Resources")},
	"openapi":                  {[]byte("openapi"), []byte("swagger")},
	"azureresourcemanager":     {[]byte("contentVersion")},
	"terraform":                {[]byte("planned_values")},
	"cdkTf":                    {[]byte("stackName")},
	"policyAssignmentArtifact": {[]byte("policyDefinitionId")},
	"roleAssignmentArtifact":   {[]byte("principalIds")},
	"blueprint":                {[]byte("targetScope")},
	"buildah":                  {[]byte("buildah")},
	"dependabot":               {[]byte("package-ecosystem")},
	"githubAction":             {[]byte("using")},
	"cicd":                     {[]byte("jobs")},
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
	// declarations holds every manifest an Argo CD or Flux declaration may
	// live in, whatever the scan reports of it: classification and only-paths
	// decide what is scanned, not what deploys a base.
	var declarations []string
	var chartRoots []string
	var kustomizeRoots []string
	var fileTargets bool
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
			return returnAnalyzedPaths, errors.Wrap(statErr, "failed to analyze path")
		}
		singleFilePath := !pathInfo.IsDir()
		fileTargets = fileTargets || singleFilePath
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
			skipByScope := func(p, trimmed string) bool {
				if gitIgnored(trimmed) {
					norm := filepath.ToSlash(p)
					ignoreFiles = append(ignoreFiles, norm)
					a.Exc = append(a.Exc, norm)
					excMatcher.AddExactFile(norm)
					return true
				}
				return excMatcher.Match(p) || !isIncluded(p)
			}

			// only-paths selects files, not roots: a root outside it still
			// decides what a selected source looks like once rendered.
			inScope := func(p string, ignored bool) bool {
				return !ignored && !excMatcher.Match(p)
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
			// A single target walks no sibling: the kustomization beside a
			// source still decides what it looks like once rendered.
			if a.CollectKustomizeRoots && singleFilePath && isKustomizeSourceExt(path) && !isKustomizationFile(filepath.Base(path)) {
				for _, name := range kustomizationNames {
					sibling := filepath.Join(filepath.Dir(path), name)
					siblingTrimmed, relErr := filepath.Rel(a.RepoPath, sibling)
					if info, statErr := os.Stat(sibling); statErr == nil && info.Mode().IsRegular() && relErr == nil &&
						inScope(sibling, gitIgnored(siblingTrimmed)) {
						kustomizeRoots = append(kustomizeRoots, filepath.ToSlash(filepath.Dir(path)))
						break
					}
				}
			}

			if filepath.Base(path) == "Chart.yaml" {
				chartRoots = append(chartRoots, filepath.ToSlash(filepath.Dir(path)))
			}

			if a.CollectKustomizeRoots && isDeclarationExt(path) && inScope(path, gitIgnored(trimmedPath)) {
				declarations = append(declarations, path)
			}
			if a.CollectKustomizeRoots && skipByScope(path, trimmedPath) {
				return nil
			}

			ext := utils.ExtensionFromPath(path)
			isUnit := a.Terragrunt && ext == tfpath.TerragruntUnit
			if !isUnit && !utils.IsSupportedFileType(ext) {
				return nil
			}

			if isConfigFile(path, defaultConfigSuffixes) {
				norm := filepath.ToSlash(path)
				projectConfigFiles = append(projectConfigFiles, norm)
				a.Exc = append(a.Exc, norm)
				excMatcher.AddExactFile(norm)
				return nil
			}

			if !a.CollectKustomizeRoots && skipByScope(path, trimmedPath) {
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
	var deployedBaseCandidates sync.Map
	var deployedMap *sync.Map
	if a.CollectKustomizeRoots {
		deployedMap = &deployedBaseCandidates
	}

	if err := a.collectDeclarations(ctx, declarations, deployedMap); err != nil {
		return returnAnalyzedPaths, err
	}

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
					terragrunt:      a.Terragrunt,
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
	returnAnalyzedPaths.Ignored = ignoreFiles
	if hasGitIgnoreFile {
		returnAnalyzedPaths.GitIgnored = gitIgnoredFunc(a.RepoPath, gitIgnore)
	}
	// True scope rules only: the walk's own exclusions (gitignore, exclude,
	// config files), never the content a parser could not classify.
	returnAnalyzedPaths.ScopeExcludes = append([]string(nil), a.Exc...)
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
	returnAnalyzedPaths.KustomizeFileTargets = fileTargets
	returnAnalyzedPaths.DeployedBaseCandidates = collectSyncMapKeys(&deployedBaseCandidates)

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

// collectSyncMapKeys returns the sorted keys of a sync.Map.
func collectSyncMapKeys(m *sync.Map) []string {
	if m == nil {
		return nil
	}
	var out []string
	m.Range(func(k, _ interface{}) bool {
		out = append(out, k.(string))
		return true
	})
	sort.Strings(out)
	return out
}

// isDeclarationExt reports whether Argo CD and Flux read a file with this
// name as it is: only YAML and JSON files by extension. A file named otherwise
// reaches them only through a kustomization that lists it, which may rewrite
// it, so it never proves a deployment.
func isDeclarationExt(path string) bool {
	return filepath.Ext(path) != "" && isKustomizeSourceExt(path)
}

// normalizeJSON returns the content of a JSON file with its string escapes
// resolved, so a marker spelled "argoproj.io\/v1" is found as what it says.
// Anything else, or JSON that does not parse, is returned as it is.
func normalizeJSON(path string, content []byte) []byte {
	if !strings.EqualFold(filepath.Ext(path), json) {
		return content
	}
	var v interface{}
	if err := stdjson.Unmarshal(content, &v); err != nil {
		return content
	}
	if out, err := stdjson.Marshal(v); err == nil {
		return out
	}
	return content
}

// collectDeclarations records the files that mention an Argo CD or Flux
// object. They are read within the same size limit, apart from classification
// and only-paths: what a scan reports does not decide what deploys a base.
func (a *Analyzer) collectDeclarations(ctx context.Context, paths []string, into *sync.Map) error {
	if into == nil || len(paths) == 0 {
		return nil
	}
	// The repository is the scan's, or its first path, as for rendering. A
	// candidate is opened through it, so the system refuses one that leads
	// outside, a symlink included.
	repo := a.RepoPath
	if repo == "" && len(a.Paths) > 0 {
		repo = a.Paths[0]
	}
	repoAbs, err := filepath.Abs(repo)
	if err != nil || repo == "" {
		return nil
	}
	root, err := os.OpenRoot(repoAbs)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	return utils.ForEach(ctx, paths,
		utils.PoolOptions{Workers: a.NumWorkers, MinWorkers: utils.IOMinWorkers, MaxWorkers: utils.IOMaxWorkers},
		func(_ context.Context, filePath string, _ int) error {
			limit := utils.MaxFileBytes(a.SizeExemption.MaxFileSize(filePath, a.MaxFileSize))
			if content, ok := readDeclaration(root, repoAbs, filePath, limit); ok &&
				containsAny(normalizeJSON(filePath, content), deployedBaseMarkers) {
				into.Store(filepath.ToSlash(filePath), struct{}{})
			}
			return nil
		})
}

// readDeclaration reads the regular file filePath through root, within limit
// bytes; false when it lies outside root, is no regular file or is larger.
func readDeclaration(root *os.Root, repoAbs, filePath string, limit int64) ([]byte, bool) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, false
	}
	rel, err := filepath.Rel(repoAbs, absPath)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, false
	}
	// Stat before opening: opening a FIFO would block.
	if info, err := root.Stat(rel); err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	// Read no more than the size the file had, so one that grows is cut.
	content, err := io.ReadAll(io.LimitReader(f, info.Size()))
	if err != nil {
		return nil, false
	}
	return content, true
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
			if info.Size() > utils.MaxFileBytes(a.maxFileSize) {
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

	var platform string
	if ext == tfpath.TerragruntUnit {
		if !a.terragrunt {
			return
		}
		platform = terraform
	} else {
		platform = classifyFile(ctx, vfs.DiskFS{}, a.filePath, content, a.typesFlag, a.helmCache, a.scanFiles)
	}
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
		if a.maxFileSize >= 0 && size > utils.MaxFileBytes(a.maxFileSize) {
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

type contentValidator struct {
	platform string
	validate func(path string, content []byte) bool
}

var contentValidators = map[utils.ContentCheck]contentValidator{
	utils.DockerfileContent: {
		platform: dockerfile,
		validate: func(path string, content []byte) bool {
			return !isInsideAnsibleTemplatesDir(path) && isDockerfileContent(content)
		},
	},
	utils.AnsibleConfigContent: {
		platform: ansible,
		validate: func(_ string, content []byte) bool {
			return looksLikeAnsibleConfig(content)
		},
	},
	utils.AnsibleInventoryContent: {
		platform: ansible,
		validate: func(_ string, content []byte) bool {
			return looksLikeAnsibleInventory(content)
		},
	},
}

// isDockerfileContent reports whether content parses as a Dockerfile whose
// first non-ARG instruction is a FROM with an image or stage argument.
func isDockerfileContent(content []byte) bool {
	parsed, err := dockerparser.Parse(bytes.NewReader(content))
	if err != nil || parsed == nil || parsed.AST == nil {
		return false
	}
	for _, node := range parsed.AST.Children {
		if strings.EqualFold(node.Value, command.Arg) {
			continue
		}
		return strings.EqualFold(node.Value, command.From) && node.Next != nil
	}
	return false
}

// overrides k8s match when all regexs passes for azureresourcemanager key and extension is set to json
func needsOverride(check bool, returnType, key, ext string) bool {
	if check && returnType == kubernetes && key == arm && ext == json {
		return true
	} else if check && returnType == kubernetes && (key == knative || key == crossplane) && (ext == yaml || ext == yml) {
		return true
	}
	return false
}

// classifyByContent determines the platform of a content-detected file (yaml,
// yml, json, sh) using the type regexes and the post-processing in
// checkReturnType. It returns the platform string (lowercased) or "" when none
// matches or the file is a non-Terraform JSON (which the scanner does not scan).
// typesFlag restricts the candidate platforms; pass nil or [""] to consider all.
func classifyByContent(ctx context.Context, fsys vfs.FS, path string, content []byte, ext string,
	typesFlag []string, hc *sync.Map, scanFiles map[string]struct{}) string {
	if platform, matched := ciEntrypointPlatform(path, typesFlag); matched {
		return platform
	}
	returnType := ""

	// Sort map so that CloudFormation (type that as less requireds) goes last
	keys := make([]string, 0, len(types))
	for k := range types {
		keys = append(keys, k)
	}

	if len(typesFlag) > 0 && typesFlag[0] != "" {
		keys = getKeysFromTypesFlag(typesFlag)
	}

	sort.Sort(sort.Reverse(sort.StringSlice(keys)))

	for _, key := range keys {
		if hints, ok := contentHints[key]; ok && !containsAny(content, hints) {
			continue
		}
		check := matchesType(key, content)
		// If all regexs passed and there wasn't a type already assigned
		if check && returnType == "" {
			returnType = key
		} else if needsOverride(check, returnType, key, ext) {
			returnType = key
		}
	}

	endReturnType := checkReturnType(ctx, fsys, path, returnType, ext, content, typesFlag, hc, scanFiles)

	// Only process JSON files if they are Terraform plans
	// This will be the case until other platforms support json scanning
	if ext == json && (endReturnType != "terraform" || returnType == cdkTf) {
		return ""
	}

	return endReturnType
}

func matchesType(key string, content []byte) bool {
	for _, typeRegex := range types[key].regex {
		if !typeRegex.Match(content) {
			return false
		}
	}
	switch key {
	case kubernetes:
		return !isCatalogEntity(content)
	case cicd:
		return isWorkflow(content)
	}
	return true
}

// isWorkflow reports whether content is a GitHub Actions workflow: a mapping
// with on and jobs keys at its root. Any YAML with a jobs key (Azure Pipelines
// files, for instance) has keys that merely end in "on", such as condition:,
// and an on: can be nested (deployment hooks), so the root has to be read.
// A file that cannot be parsed (tabs, templating) stays a workflow candidate,
// so that its parse error is reported rather than the file being left out.
func isWorkflow(content []byte) bool {
	root, err := yamlDocumentRoot(content)
	if err != nil {
		return true
	}
	if !yamlRootIsMapping(root) {
		return false
	}
	return yamlMapKeyNode(root, "on") != nil && yamlMapKeyNode(root, "jobs") != nil
}

// isCatalogEntity reports whether every root apiVersion is a service catalog
// (Datadog v3 or Backstage) one: these share apiVersion/kind with Kubernetes
// but are not Kubernetes resources.
func isCatalogEntity(content []byte) bool {
	if !bytes.Contains(content, []byte("v3")) && !bytes.Contains(content, []byte("backstage.io/")) {
		return false
	}
	found := false
	for len(content) > 0 {
		m := rootAPIVersionRegex.FindSubmatchIndex(content)
		if m == nil {
			break
		}
		if !catalogAPIVersionRegex.Match(content[m[2]:m[3]]) {
			return false
		}
		found = true
		next := bytes.IndexByte(content[m[1]:], '\n')
		if next < 0 {
			break
		}
		content = content[m[1]+next+1:]
	}
	return found
}

// deployedBaseMarkers select the files that may declare a directory deployed
// by an in-repo Argo CD Application or Flux GitRepository/Kustomization.
// The Flux marker covers both kustomize.toolkit.fluxcd.io (Kustomization)
// and source.toolkit.fluxcd.io (GitRepository).
var deployedBaseMarkers = [][]byte{[]byte("argoproj.io/"), []byte("toolkit.fluxcd.io/")}

func containsAny(content []byte, needles [][]byte) bool {
	for _, needle := range needles {
		if bytes.Contains(content, needle) {
			return true
		}
	}
	return false
}

// ClassifyFile returns the platform a file would be classified as (lowercased,
// e.g. "ansible", "kubernetes", "terraform", "bicep"), or "" when undetermined.
// It mirrors the per-file detection used during analysis so callers (e.g. the
// parsing sink) can attribute each parsed document to its platform without
// re-running the full analyzer. content is the raw file bytes; typesFlag
// restricts candidate platforms (case-insensitive; pass nil to consider all).
// Passing the same platform set the analyzer used keeps the sink's
// classification consistent with the analyzer's. fsys is the filesystem used
// for extension detection; pass the in-memory FS for pushed content that never
// touches disk, or nil to default to the real disk.
func ClassifyFile(ctx context.Context, fsys vfs.FS, path string, content []byte, typesFlag []string) string {
	return classifyFile(ctx, fsys, path, content, typesFlag, nil, nil)
}

// classifyFile is the internal implementation; hc is the per-scan helm cache
// (nil disables caching, which is safe for the server/sink path). scanFiles is
// the analyzer's walked candidate set (slash paths) when known — it scopes the
// Docker Compose override guard to bases that are actually part of the scan;
// nil means unknown and falls back to checking the scan FS.
func classifyFile(ctx context.Context, fsys vfs.FS, path string, content []byte,
	typesFlag []string, hc *sync.Map, scanFiles map[string]struct{}) string {
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	typesFlag = typesLower(typesFlag)
	ext, err := utils.GetExtensionWithFS(ctx, fsys, path)
	if err != nil {
		return ""
	}
	check := utils.ContentCheckForFileType(ext)
	if v, ok := contentValidators[check]; ok {
		if content == nil {
			content, err = fsys.ReadFile(filepath.Clean(path))
			if err != nil {
				contextLogger := logger.FromContext(ctx)
				contextLogger.Error().Msgf("failed to analyze file: %s", err)
				return ""
			}
		}
		if v.validate(path, content) {
			return v.platform
		}
		return ""
	}
	switch check {
	case utils.YAMLContent, utils.PlatformContent:
		return classifyByContent(ctx, fsys, path, content, ext, typesFlag, hc, scanFiles)
	}
	return utils.PlatformForFileType(ext)
}

// ClassifyParsedFile attributes a parsed file to its platform for payload
// bucketing. FileKind overrides extension/content detection for unambiguous
// types (Helm rendered manifests are Kubernetes, etc.). Returns "" when
// undetermined. platforms is the scan's effective platform set, forwarded to
// ClassifyFile so the sink classifies ambiguous files with the same candidate
// set the analyzer used (e.g. a Crossplane file is "kubernetes" in a default
// scan, "crossplane" only when Crossplane is enabled). fsys is forwarded for
// extension detection so the server's in-memory pushed content (not on disk) is
// classified correctly.
func ClassifyParsedFile(ctx context.Context, fsys vfs.FS, enabled []string, kind model.FileKind, path string, content []byte) string {
	if platform, ok := PlatformForKind(kind); ok {
		return platform
	}
	return ClassifyFile(ctx, fsys, path, content, enabled)
}

// ExcludedByContent reports a file whose content rules out every platform, so
// it is not scanned at all: an invalid Dockerfile candidate, a .cfg, .conf or
// .ini that is not Ansible configuration or inventory, or service catalog YAML.
// The analyzer leaves these out of a CLI scan; pushed files skip them the same way.
func ExcludedByContent(path string, content []byte) bool {
	check := utils.ContentCheckForFileType(utils.ExtensionFromPath(path))
	if v, ok := contentValidators[check]; ok {
		return !v.validate(path, content)
	}
	if check == utils.YAMLContent {
		return isCatalogEntity(content)
	}
	return false
}

// isKustomizeSourceExt reports whether path may be a resource of a kustomization:
// Kustomize loads a listed file whatever its name, so no extension qualifies too.
func isKustomizeSourceExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case "", ".yaml", ".yml", ".json":
		return true
	}
	return false
}

// kustomizationNames are the file names Kustomize loads a directory from.
var kustomizationNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

func isKustomizationFile(base string) bool {
	return slices.Contains(kustomizationNames, base)
}

// PlatformForKind returns the fixed platform for kind when known.
func PlatformForKind(kind model.FileKind) (string, bool) {
	switch kind {
	case model.KindHELM, model.KindKUSTOMIZE:
		return kubernetes, true
	case model.KindTerraform, model.KindTerraformPlan:
		return terraform, true
	case model.KindDOCKER:
		return dockerfile, true
	case model.KindBICEP:
		return arm, true
	case model.KindPROTO:
		return grpc, true
	default:
		return "", false
	}
}

func checkReturnType(ctx context.Context, fsys vfs.FS, path, returnType, ext string,
	content []byte, typesFlag []string, hc *sync.Map, scanFiles map[string]struct{}) string {
	if returnType != "" {
		switch returnType {
		case cdkTf:
			return terraform
		case dependabot:
			return cicd
		case githubAction:
			return cicd
		}
		if slices.Contains(armRegexTypes, returnType) {
			return arm
		}
	} else if ext == yaml || ext == yml {
		if hasYAMLContent(content) && checkHelm(ctx, path, hc) {
			return kubernetes
		}
		platform := checkYamlPlatform(ctx, fsys, content, path, typesFlag, scanFiles)
		if platform != "" {
			return platform
		}
	}
	return returnType
}

// hasYAMLContent reports whether content has any line that is not blank, a
// comment or a document separator.
func hasYAMLContent(content []byte) bool {
	for len(content) > 0 {
		var line []byte
		if i := bytes.IndexByte(content, '\n'); i >= 0 {
			line, content = content[:i], content[i+1:]
		} else {
			line, content = content, nil
		}
		line = bytes.TrimSpace(line)
		if len(line) > 0 && line[0] != '#' && string(line) != "---" {
			return true
		}
	}
	return false
}

// checkHelm reports whether the file is part of the Helm structure of an
// ancestor chart (Chart.yaml, values*.yaml, templates/, crds/, charts/, ...),
// using the same rule the renderer uses. Other YAML under a chart root (lint
// values, ci/ values, deploy or fabric config) is classified by its content.
// hc is the scan-scoped cache; when nil the lookup always hits the filesystem.
func checkHelm(ctx context.Context, path string, hc *sync.Map) bool {
	roots := helmChartRoots(ctx, filepath.Dir(path), hc)
	return len(roots) > 0 && provider.IsHelmChartFile(path, roots)
}

// helmChartRoots returns the slash paths of every directory from dir up to the
// filesystem root that holds a Chart.yaml. Each walked directory is memoized so
// sibling subtrees reuse the answer and probes stay proportional to the number
// of directories rather than directories times depth.
func helmChartRoots(ctx context.Context, dir string, hc *sync.Map) []string {
	if hc != nil {
		if v, ok := hc.Load(dir); ok {
			return v.([]string)
		}
	}
	var parentRoots []string
	if parent := filepath.Dir(dir); parent != dir {
		parentRoots = helmChartRoots(ctx, parent, hc)
	}
	roots := parentRoots
	_, err := os.Stat(filepath.Join(dir, "Chart.yaml"))
	if err == nil {
		roots = append([]string{filepath.ToSlash(dir)}, parentRoots...)
	} else if !errors.Is(err, os.ErrNotExist) {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Error().Msgf("failed to check helm: %s", err)
	}
	if hc != nil {
		hc.Store(dir, roots)
	}
	return roots
}

func dockerComposeExplicitlyRequested(typesFlag []string) bool {
	return len(typesFlag) == 1 && strings.EqualFold(typesFlag[0], dockercompose)
}

func checkYamlPlatform(ctx context.Context, fsys vfs.FS, content []byte,
	path string, typesFlag []string, scanFiles map[string]struct{}) string {
	// Ansible 'templates/' directories contain Jinja2 files; {{ }} syntax is invalid YAML.
	if isInsideAnsibleTemplatesDir(path) {
		return ""
	}

	contextLogger := logger.FromContext(ctx)

	content = utils.DecryptAnsibleVault(ctx, content, utils.GetVaultPassword())

	// A still-encrypted file has no readable content to classify, so it stays
	// unclassified even when it sits in a path that otherwise implies Ansible.
	if utils.IsAnsibleVaultEncrypted(content) {
		return ""
	}

	if !yamlShouldParsePlatform(path, content) {
		return ""
	}
	ansibleVarsPath := checkForAnsibleByPaths(path)
	if yamlHasRootTemplateSyntax(content) {
		return ""
	}

	root, err := yamlDocumentRoot(content)
	if err != nil {
		if isYamlTemplatePath(path) || utils.IsTestFixturePath(path) || utils.HasYAMLBreakingTemplate(content) {
			contextLogger.Debug().Msgf("failed to parse yaml file (%s): %s", path, err)
		} else {
			contextLogger.Warn().Msgf("failed to parse yaml file (%s): %s", path, err)
		}
		return ""
	}
	if root == nil {
		return ""
	}
	if ansibleVarsPath {
		if yamlRootIsMapping(root) {
			return ansible
		}
		return ""
	}

	if dockerComposeFromYAMLNode(root, fsys, path, dockerComposeExplicitlyRequested(typesFlag), scanFiles) {
		return dockercompose
	}
	if yamlMapKeyNode(root, listKeywordsGoogleDeployment[0]) != nil {
		return gdm
	}
	if ansibleFromYAMLNode(root) {
		return ansible
	}
	return ""
}

func yamlShouldParsePlatform(path string, content []byte) bool {
	if checkForAnsibleByPaths(path) {
		return true
	}
	if isDockerComposeFileName(path) || yamlRootHasAnyKey(content, "services") {
		return true
	}
	return yamlRootHasAnyKey(content, yamlPlatformRootKeys...)
}

func checkForAnsibleByPaths(path string) bool {
	path = filepath.ToSlash(path)
	return strings.Contains(path, "/group_vars/") || strings.Contains(path, "/host_vars/")
}

// isInsideAnsibleTemplatesDir reports whether path is inside an Ansible templates directory.
// It requires a preceding "roles" or "ansible" path component to avoid false positives on
// non-Ansible repos that happen to have their own templates/ directories.
func isInsideAnsibleTemplatesDir(path string) bool {
	parts := strings.FieldsFunc(filepath.Clean(path), func(r rune) bool {
		if r > unicode.MaxLatin1 {
			return false
		}
		return os.IsPathSeparator(uint8(r))
	})
	seenSignal := false
	for _, part := range parts {
		if part == "ansible" || part == "roles" {
			seenSignal = true
		}
		if part == "templates" && seenSignal {
			return true
		}
	}
	return false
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

// gitIgnoredFunc reports whether the repository .gitignore ignores an absolute
// path, as discovery does: the path itself or a directory above it.
func gitIgnoredFunc(repoPath string, m *gitIgnoreMatcher) func(string) bool {
	repo, err := filepath.Abs(repoPath)
	if err != nil {
		return nil
	}
	return func(path string) bool {
		abs, err := filepath.Abs(filepath.FromSlash(path))
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(repo, abs)
		if err != nil || !filepath.IsLocal(rel) {
			return false
		}
		return m.MatchesPath(rel) || m.MatchesParentDir(rel)
	}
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
