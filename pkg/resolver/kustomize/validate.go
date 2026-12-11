package kustomize

import (
	"errors"
	"slices"
	"strings"

	"sigs.k8s.io/kustomize/api/provider"
	"sigs.k8s.io/kustomize/api/types"
)

// errRefused is returned for a kustomization that cannot be rendered safely.
// It never carries the offending value.
var errRefused = errors.New("kustomization refused")

// KustomizationFileNames are the file names Kustomize recognizes.
var KustomizationFileNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

// IsKustomizationFile reports whether base is a name Kustomize loads.
func IsKustomizationFile(base string) bool {
	for _, n := range KustomizationFileNames {
		if base == n {
			return true
		}
	}
	return false
}

// decodeKustomization decodes and normalizes a kustomization, then refuses it
// when it could reach the network, run git or a plugin, read a path that is not
// plain and local, or change global OpenAPI state.
func decodeKustomization(content []byte) (*types.Kustomization, error) {
	k, refused := decodeKustomizationForPlan(content)
	if refused || k == nil {
		return nil, errRefused
	}
	return k, nil
}

func decodeKustomizationForPlan(content []byte) (*types.Kustomization, bool) {
	var k types.Kustomization
	if err := k.Unmarshal(content); err != nil {
		return nil, true
	}
	k.FixKustomization()
	return &k, validateKustomization(&k) != nil
}

func validateKustomization(k *types.Kustomization) error {
	if len(k.OpenAPI) > 0 || runsPlugins(k) || len(k.HelmChartInflationGenerator) > 0 || k.HelmGlobals != nil {
		return errRefused
	}
	return validatePaths(k)
}

// validatePaths checks every path-bearing entry of the kustomization is a
// plain local path.
func validatePaths(k *types.Kustomization) error {
	for _, p := range kustomizationPaths(k) {
		if p != "" && !isPlainLocalPath(p) {
			return errRefused
		}
	}
	return nil
}

// kustomizationPaths lists every path-bearing entry of the kustomization, as
// written: resources, bases, components, CRDs, configurations, patch,
// replacement and generator files.
func kustomizationPaths(k *types.Kustomization) []string {
	refs := refsOf(k)
	return slices.Concat(refs.dependencies, k.Crds, refs.fragments, refs.generated)
}

var resourceFactory = provider.NewDefaultDepProvider().GetResourceFactory()

// IsInlinePatch reports whether Kustomize treats a patchesStrategicMerge entry
// as patch content: like PatchStrategicMergeTransformer, it first decodes the
// entry as resources and only loads it as a path when that fails.
func IsInlinePatch(entry string) bool {
	_, err := resourceFactory.SliceFromBytes([]byte(entry))
	return err == nil
}

// isPlainLocalPath accepts only relative paths that neither the HTTP loader nor
// the git repo-spec parser of Kustomize would treat as remote.
func isPlainLocalPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") {
		return false
	}
	if len(p) >= 2 && p[1] == ':' { // drive letter
		return false
	}
	if strings.ContainsAny(p, "@:?\\") || strings.Contains(p, "://") {
		return false
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "git::") {
		return false
	}
	first, _, _ := strings.Cut(lower, "/")
	return first != "github.com" && first != "gitlab.com" && first != "bitbucket.org"
}
