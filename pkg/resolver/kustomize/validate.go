package kustomize

import (
	"errors"
	"regexp"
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
	k, _, refusal := decodeKustomizationForPlan(content)
	if refusal != "" || k == nil {
		return nil, errRefused
	}
	return k, nil
}

// decodeKustomizationForPlan decodes and normalizes a kustomization and returns
// why it is refused (a skip* code), empty when it is not. It also returns the entries of the kustomization, as
// refsOf reads them: the planner reuses them, so each is decoded once. A file
// that does not decode has none.
func decodeKustomizationForPlan(content []byte) (*types.Kustomization, kustomizationRefs, string) {
	var k types.Kustomization
	if err := k.Unmarshal(content); err != nil {
		return nil, kustomizationRefs{}, skipInvalidKustomization
	}
	k.FixKustomization()
	refs := refsOf(&k)
	return &k, refs, validateKustomization(&k, refs)
}

// validateKustomization refuses k when it runs plugins, changes global OpenAPI
// state, reads CRD schemas, inflates a chart the renderer cannot, has an image
// name Kustomize cannot match or has a path that is not plain and local, where
// refs are k's entries, and returns why (a skip* code), empty when it does not.
// A CRD schema adds field specs, which may name the origin annotation (see
// kustomizeKeysRefusal).
func validateKustomization(k *types.Kustomization, refs kustomizationRefs) string {
	switch {
	case len(k.OpenAPI) > 0:
		return skipOpenAPI
	case len(k.Crds) > 0:
		return skipCRDs
	case runsPlugins(k):
		return skipPlugin
	case validateHelm(k) != nil:
		return skipHelmChart
	case validateImages(k) != nil:
		return skipImageName
	}
	return validatePaths(k, refs)
}

// validateImages refuses an images entry whose name is not a pattern.
// Kustomize builds a pattern of the name for every image it matches and drops
// the compile error, so matching then dereferences a nil *regexp.Regexp. A
// recovered hardware fault corrupts the heap on windows/amd64 hosts with a
// large exception context (https://go.dev/issue/81238), so the name is checked
// before Kustomize runs.
func validateImages(k *types.Kustomization) error {
	for i := range k.Images {
		if err := validImageName(k.Images[i].Name); err != nil {
			return err
		}
	}
	return nil
}

// validImageName refuses an image name image.IsImageMatched cannot compile
// into its pattern.
func validImageName(name string) error {
	if _, err := regexp.Compile("^" + name + "(:[a-zA-Z0-9_.{}-]*)?(@sha256:[a-zA-Z0-9_.{}-]*)?$"); err != nil {
		return errRefused
	}
	return nil
}

// validateHelm refuses a helmCharts entry the renderer cannot inflate as
// Kustomize would: a chart without a plain name, a name template, which makes
// the release name unknowable, a values merge Kustomize rejects, or a chart
// home or values file that is not a plain local path.
func validateHelm(k *types.Kustomization) error {
	if k.HelmGlobals != nil && k.HelmGlobals.ChartHome != "" && !isPlainLocalPath(k.HelmGlobals.ChartHome) {
		return errRefused
	}
	for i := range k.HelmCharts {
		c := &k.HelmCharts[i]
		if c.Name == "" || c.Name == "." || c.Name == ".." || strings.ContainsAny(c.Name, `/\`) || c.NameTemplate != "" {
			return errRefused
		}
		if !slices.Contains([]string{"", valuesMergeMerge, "override", valuesMergeReplace}, c.ValuesMerge) {
			return errRefused
		}
		for _, p := range append([]string{c.ValuesFile}, c.AdditionalValuesFiles...) {
			if p != "" && !isPlainLocalPath(p) {
				return errRefused
			}
		}
	}
	return nil
}

// validatePaths checks every path-bearing entry of the kustomization is a
// plain local path, and returns the pathRefusal of the first that is not. Its
// entries are refs, as refsOf reads them, with the CRDs of k, which the planner
// does not read.
func validatePaths(k *types.Kustomization, refs kustomizationRefs) string {
	for _, p := range slices.Concat(refs.dependencies, k.Crds, refs.fragments, refs.generated) {
		if p == "" {
			continue
		}
		if refusal := pathRefusal(p); refusal != "" {
			return refusal
		}
	}
	return ""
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
	return pathRefusal(p) == ""
}

// pathRefusal returns why isPlainLocalPath refuses p, empty when it accepts
// it: skipRemoteResource for what is plainly fetched (a URL, a git:: or git@
// spec, a ?ref= query or a path on a known git host), and skipNonLocalPath for
// anything else it refuses, an absolute path or a name with a character the
// remote parsers may read, which Kustomize may well load locally.
func pathRefusal(p string) string {
	lower := strings.ToLower(p)
	first, _, _ := strings.Cut(lower, "/")
	switch {
	case strings.Contains(p, "://") || strings.HasPrefix(lower, "git::") || strings.HasPrefix(lower, "git@") ||
		strings.Contains(lower, "?ref=") || first == "github.com" || first == "gitlab.com" || first == "bitbucket.org":
		return skipRemoteResource
	case p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.ContainsAny(p, "@:?\\"):
		// A colon also covers a drive letter.
		return skipNonLocalPath
	}
	return ""
}
