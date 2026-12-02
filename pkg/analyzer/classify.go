/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package analyzer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/provider"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/moby/buildkit/frontend/dockerfile/command"
	dockerparser "github.com/moby/buildkit/frontend/dockerfile/parser"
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

//nolint:goconst // platform and keyword lookup tables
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

// regexSlice is a struct to contain a slice of regex
type regexSlice struct {
	regex []*regexp.Regexp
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

func isKustomizationFile(base string) bool {
	return base == "kustomization.yaml" || base == "kustomization.yml" || base == "Kustomization"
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
