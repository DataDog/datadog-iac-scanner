package kustomize

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/kustomize/api/provider"
	"sigs.k8s.io/kustomize/kustomize/v5/commands/edit"
	"sigs.k8s.io/kustomize/kyaml/filesys"
	sigsyaml "sigs.k8s.io/yaml"
)

// argoSource is the part of an Argo CD ApplicationSource the build reads, with
// the field names of Argo CD's v1alpha1.ApplicationSource.
type argoSource struct {
	RepoURL        string         `json:"repoURL"`
	Path           string         `json:"path,omitempty"`
	TargetRevision string         `json:"targetRevision,omitempty"`
	Chart          string         `json:"chart,omitempty"`
	Kustomize      *argoKustomize `json:"kustomize,omitempty"`
	// An option set to null is unset, as in Argo CD's typed source.
	Helm      *json.RawMessage `json:"helm,omitempty"`
	Directory *json.RawMessage `json:"directory,omitempty"`
	Plugin    *json.RawMessage `json:"plugin,omitempty"`
}

// argoKustomize is v1alpha1.ApplicationSourceKustomize. Version, kubeVersion
// and apiVersions choose a binary or the versions a Helm chart is built for;
// they change nothing a kustomization without charts builds.
type argoKustomize struct {
	NamePrefix                string            `json:"namePrefix,omitempty"`
	NameSuffix                string            `json:"nameSuffix,omitempty"`
	Images                    []string          `json:"images,omitempty"`
	CommonLabels              map[string]string `json:"commonLabels,omitempty"`
	CommonAnnotations         map[string]string `json:"commonAnnotations,omitempty"`
	ForceCommonLabels         bool              `json:"forceCommonLabels,omitempty"`
	ForceCommonAnnotations    bool              `json:"forceCommonAnnotations,omitempty"`
	CommonAnnotationsEnvsubst bool              `json:"commonAnnotationsEnvsubst,omitempty"`
	Namespace                 string            `json:"namespace,omitempty"`
	Replicas                  []argoReplica     `json:"replicas,omitempty"`
	Patches                   []argoPatch       `json:"patches,omitempty"`
	Components                []string          `json:"components,omitempty"`
	IgnoreMissingComponents   bool              `json:"ignoreMissingComponents,omitempty"`
	LabelWithoutSelector      bool              `json:"labelWithoutSelector,omitempty"`
	LabelIncludeTemplates     bool              `json:"labelIncludeTemplates,omitempty"`
}

// argoReplica is v1alpha1.KustomizeReplica.
type argoReplica struct {
	Name  string             `json:"name"`
	Count intstr.IntOrString `json:"count"`
}

// intCount is v1alpha1.KustomizeReplica.GetIntCount.
func (r *argoReplica) intCount() (int, error) {
	if r.Count.Type == intstr.String {
		count, err := strconv.Atoi(r.Count.StrVal)
		if err != nil {
			return 0, fmt.Errorf("expected integer value for count. Received: %s", r.Count.StrVal)
		}
		return count, nil
	}
	return r.Count.IntValue(), nil
}

// argoPatch is v1alpha1.KustomizePatch.
type argoPatch struct {
	Path    string          `json:"path,omitempty"`
	Patch   string          `json:"patch,omitempty"`
	Target  *argoSelector   `json:"target,omitempty"`
	Options map[string]bool `json:"options,omitempty"`
}

// argoSelector is v1alpha1.KustomizeSelector.
type argoSelector struct {
	Group              string `json:"group,omitempty"`
	Version            string `json:"version,omitempty"`
	Kind               string `json:"kind,omitempty"`
	Name               string `json:"name,omitempty"`
	Namespace          string `json:"namespace,omitempty"`
	AnnotationSelector string `json:"annotationSelector,omitempty"`
	LabelSelector      string `json:"labelSelector,omitempty"`
}

// builtWithKustomize reports whether Argo CD builds the source with Kustomize:
// it names no Helm chart repository and no other tool (ExplicitType), and a
// source naming none is built by what its directory holds, a kustomization
// here since the planner renders no other directory.
func (s *argoSource) builtWithKustomize() bool {
	return s.Chart == "" && s.Path != "" && s.Helm == nil && s.Directory == nil && s.Plugin == nil
}

// mergeArgoOverrides lays the files Argo CD merges into a source before it
// builds over it, as its repository server's mergeSourceParameters does: a
// JSON merge patch per file, .argocd-source.yaml then the one named for the
// Application, then the source's repository, path and revision as they were.
// A file the reader refuses for anything but its absence leaves the build
// unknown, as Argo CD fails on it.
func mergeArgoOverrides(source map[string]interface{}, dir string, overrideNames []string,
	read func(string) ([]byte, error)) (*argoSource, error) {
	merged, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	var original argoSource
	if err := json.Unmarshal(merged, &original); err != nil {
		return nil, err
	}
	for _, name := range overrideNames {
		content, err := read(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		patch, err := sigsyaml.YAMLToJSON(content)
		if err != nil {
			return nil, err
		}
		if merged, err = jsonpatch.MergePatch(merged, patch); err != nil {
			return nil, err
		}
	}
	var out argoSource
	if err := json.Unmarshal(merged, &out); err != nil {
		return nil, err
	}
	out.Chart, out.Path, out.RepoURL, out.TargetRevision = original.Chart, original.Path, original.RepoURL, original.TargetRevision
	return &out, nil
}

// argoOverrideNames are the override files Argo CD reads for an Application:
// the shared one, then the one named for its instance, which is the name alone
// in Argo CD's own namespace and namespace_name in any other. That namespace
// is cluster configuration; an Application with a namespace reads the
// namespace-qualified file when there is one, and the plain one otherwise.
func argoOverrideNames(dir, name, namespace string, exists func(string) bool) []string {
	names := []string{".argocd-source.yaml"}
	if name == "" {
		return names
	}
	if namespace != "" {
		qualified := ".argocd-source-" + namespace + "_" + name + ".yaml"
		if exists(filepath.Join(dir, qualified)) {
			return append(names, qualified)
		}
	}
	return append(names, ".argocd-source-"+name+".yaml")
}

// argoEnv is what Argo CD's repository server substitutes in images, labels
// and, when asked, annotations (newEnv). The deployed revision is not known
// from the checkout and stays empty.
func argoEnv(app, namespace, project string, source *argoSource) map[string]string {
	return map[string]string{
		"ARGOCD_APP_NAME":                   app,
		"ARGOCD_APP_NAMESPACE":              namespace,
		"ARGOCD_APP_PROJECT_NAME":           project,
		"ARGOCD_APP_SOURCE_REPO_URL":        source.RepoURL,
		"ARGOCD_APP_SOURCE_PATH":            source.Path,
		"ARGOCD_APP_SOURCE_TARGET_REVISION": source.TargetRevision,
	}
}

// maxArgoSubstituted bounds what the values of one source amount to once
// their variables are substituted: the variables hold strings of the scanned
// repository, so values naming one many times could grow without bound. No
// set of images, labels and annotations Argo CD can apply comes near it.
const maxArgoSubstituted = 1 << 20

// argoEnvsubst is v1alpha1.Env.Envsubst over one source's values, refusing
// them once they grow past maxArgoSubstituted together.
type argoEnvsubst struct {
	env  map[string]string
	used int
}

func (e *argoEnvsubst) expand(s string) (string, error) {
	e.used += len(s)
	out := os.Expand(s, func(s string) string {
		// allow escaping $ with $$
		if s == "$" {
			return "$"
		}
		if e.used += len(e.env[s]); e.used > maxArgoSubstituted {
			return ""
		}
		return e.env[s]
	})
	if e.used > maxArgoSubstituted {
		return "", fmt.Errorf("values larger than %d bytes once substituted", maxArgoSubstituted)
	}
	return out, nil
}

// argoBuild returns the kustomization Argo CD builds for a source whose path
// is dir in repo, holding kustomization: the one its repository server writes
// with `kustomize edit` (util/kustomize Build), run here in process, in the
// same order and with the same arguments, through kustomize's own edit
// commands, on a work copy of what they read: the kustomization. It returns
// nil when the source changes nothing, and an error where Argo CD fails to
// generate the manifests.
func argoBuild(repo, dir string, kustomization []byte, opts *argoKustomize, env map[string]string,
	files RepoFiles) ([]byte, error) {
	if opts == nil {
		return nil, nil
	}
	steps, err := argoEditSteps(opts, &argoEnvsubst{env: env})
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 && len(opts.Patches) == 0 && len(opts.Components) == 0 {
		return nil, nil
	}
	w, err := newWorkCopy(repo, dir)
	if err != nil {
		return nil, err
	}
	defer w.close()
	if err := w.write(kustomizationYAML, kustomization); err != nil {
		return nil, err
	}
	work := cwdFS{FileSystem: w.fs, cwd: w.dir}
	for _, args := range steps {
		if err := runEdit(work, args...); err != nil {
			return nil, err
		}
	}
	if len(opts.Patches) > 0 {
		if err := argoAddPatches(work, opts.Patches); err != nil {
			return nil, err
		}
	}
	if err := argoAddComponents(work, dir, opts, files); err != nil {
		return nil, err
	}
	return work.ReadFile(kustomizationYAML)
}

// kustomizationYAML is the name Argo CD's edits are run on, as kustomize finds
// the kustomization by any of its names.
const kustomizationYAML = "kustomization.yaml"

// Arguments of the kustomize edit commands Argo CD runs.
const (
	editAdd = "add"
	editSet = "set"
	editEnd = "--"
)

// runEdit runs one `kustomize edit` command in work.
func runEdit(work filesys.FileSystem, args ...string) error {
	pvd := provider.NewDefaultDepProvider()
	cmd := edit.NewCmdEdit(work, pvd.GetFieldValidator(), pvd.GetResourceFactory(), io.Discard)
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	return cmd.Execute()
}

// argoAddComponents adds the components Argo CD adds, as `edit add component`
// does for directories of the repository: each appended once, after the
// kustomization's own. The command itself is never run: for a path it does not
// find on disk, its loader fetches the path as a remote repository with git,
// with options a repository could choose, which a scan of an untrusted
// repository must not do. A component that is not a plain path of the
// repository, a pattern, or one that does not exist leaves the build unknown;
// Argo CD would fetch it, expand it, or fail.
func argoAddComponents(work filesys.FileSystem, dir string, opts *argoKustomize, files RepoFiles) error {
	components := argoFoundComponents(dir, opts, files)
	if len(components) == 0 {
		return nil
	}
	matched, err := argoMatchComponents(dir, components, files)
	if err != nil {
		return err
	}
	components = matched
	b, err := work.ReadFile(kustomizationYAML)
	if err != nil {
		return err
	}
	var kMap map[string]interface{}
	if err := sigsyaml.Unmarshal(b, &kMap); err != nil {
		return err
	}
	if kMap == nil {
		kMap = map[string]interface{}{}
	}
	existing, _ := kMap["components"].([]interface{})
	if kMap["components"] != nil && existing == nil {
		return fmt.Errorf("expected 'components' field to be a list, got %T", kMap["components"])
	}
	for _, c := range components {
		if !slices.Contains(existing, interface{}(c)) {
			existing = append(existing, c)
		}
	}
	kMap["components"] = existing
	updated, err := sigsyaml.Marshal(kMap)
	if err != nil {
		return err
	}
	return work.WriteFile(kustomizationYAML, updated)
}

// argoEditSteps are the `kustomize edit` commands Argo CD runs before patches
// and components, in its order.
func argoEditSteps(opts *argoKustomize, env *argoEnvsubst) ([][]string, error) {
	steps, err := argoNameSteps(opts, env)
	if err != nil {
		return nil, err
	}
	metadata, err := argoMetadataSteps(opts, env)
	if err != nil {
		return nil, err
	}
	return append(steps, metadata...), nil
}

// argoNameSteps set the name affixes, images and replica counts.
func argoNameSteps(opts *argoKustomize, env *argoEnvsubst) ([][]string, error) {
	var steps [][]string
	if opts.NamePrefix != "" {
		steps = append(steps, []string{editSet, "nameprefix", editEnd, opts.NamePrefix})
	}
	if opts.NameSuffix != "" {
		steps = append(steps, []string{editSet, "namesuffix", editEnd, opts.NameSuffix})
	}
	if len(opts.Images) > 0 {
		args := []string{editSet, "image"}
		for _, image := range opts.Images {
			expanded, err := env.expand(image)
			if err != nil {
				return nil, err
			}
			args = append(args, expanded)
		}
		steps = append(steps, args)
	}
	if len(opts.Replicas) > 0 {
		args := []string{editSet, "replicas"}
		for i := range opts.Replicas {
			count, err := opts.Replicas[i].intCount()
			if err != nil {
				return nil, err
			}
			args = append(args, fmt.Sprintf("%s=%d", opts.Replicas[i].Name, count))
		}
		steps = append(steps, args)
	}
	return steps, nil
}

// argoMetadataSteps add the common labels and annotations, then set the
// namespace.
func argoMetadataSteps(opts *argoKustomize, env *argoEnvsubst) ([][]string, error) {
	var steps [][]string
	if len(opts.CommonLabels) > 0 {
		args := []string{editAdd, "label"}
		if opts.ForceCommonLabels {
			args = append(args, "--force")
		}
		if opts.LabelWithoutSelector {
			args = append(args, "--without-selector")
		}
		if opts.LabelIncludeTemplates {
			args = append(args, "--include-templates")
		}
		labels := map[string]string{}
		for name, value := range opts.CommonLabels {
			expanded, err := env.expand(value)
			if err != nil {
				return nil, err
			}
			labels[name] = expanded
		}
		steps = append(steps, append(args, editAddArgs(labels)...))
	}
	if len(opts.CommonAnnotations) > 0 {
		args := []string{editAdd, "annotation"}
		if opts.ForceCommonAnnotations {
			args = append(args, "--force")
		}
		annotations := opts.CommonAnnotations
		if opts.CommonAnnotationsEnvsubst {
			annotations = map[string]string{}
			for name, value := range opts.CommonAnnotations {
				expanded, err := env.expand(value)
				if err != nil {
					return nil, err
				}
				annotations[name] = expanded
			}
		}
		steps = append(steps, append(args, editAddArgs(annotations)...))
	}
	if opts.Namespace != "" {
		steps = append(steps, []string{editSet, "namespace", editEnd, opts.Namespace})
	}
	return steps, nil
}

// editAddArgs is Argo CD's mapToEditAddArgs for kustomize v3.8.5 and later.
func editAddArgs(m map[string]string) []string {
	args := make([]string, 0, len(m))
	for name, value := range m {
		args = append(args, name+":"+value)
	}
	return args
}

// argoAddPatches appends the source's patches to the kustomization's, as Argo
// CD does by editing the file itself: there is no `kustomize edit` command for
// a patch.
func argoAddPatches(work filesys.FileSystem, patches []argoPatch) error {
	b, err := work.ReadFile(kustomizationYAML)
	if err != nil {
		return err
	}
	var kustomization interface{}
	if err := sigsyaml.Unmarshal(b, &kustomization); err != nil {
		return err
	}
	kMap, ok := kustomization.(map[string]interface{})
	if !ok {
		return fmt.Errorf("expected kustomization.yaml to be type map[string]any, but got %T", kustomization)
	}
	if existing, ok := kMap["patches"]; ok {
		list, ok := existing.([]interface{})
		if !ok {
			return fmt.Errorf("expected 'patches' field in kustomization.yaml to be []any, but got %T", existing)
		}
		for _, p := range patches {
			list = append(list, p)
		}
		kMap["patches"] = list
	} else {
		kMap["patches"] = patches
	}
	updated, err := sigsyaml.Marshal(kMap)
	if err != nil {
		return err
	}
	return work.WriteFile(kustomizationYAML, updated)
}

// argoMatchComponents is what `edit add component` adds for each component:
// the directories a pattern matches in its last element, as kustomize globs
// it, or the path itself, written relative to dir as the command writes them.
// What is no plain path of the repository, a pattern elsewhere than in its
// last element, or matches nothing fails, as the command does or as only a
// fetch would tell.
func argoMatchComponents(dir string, components []string, files RepoFiles) ([]string, error) {
	var out []string
	for _, c := range components {
		if !isPlainLocalPath(c) || strings.ContainsAny(filepath.Dir(c), globMeta) {
			return nil, fmt.Errorf("component %q is not a directory of the repository", c)
		}
		if !strings.ContainsAny(c, globMeta) {
			if !files.Exists(filepath.Join(dir, c)) {
				return nil, fmt.Errorf("component %q has no match", c)
			}
			out = append(out, c)
			continue
		}
		if files.Glob == nil {
			return nil, fmt.Errorf("component %q cannot be matched", c)
		}
		matches, err := files.Glob(filepath.Join(dir, c))
		if err != nil || len(matches) == 0 {
			return nil, fmt.Errorf("component %q has no match", c)
		}
		for _, m := range matches {
			out = append(out, filepath.ToSlash(filepath.Join(filepath.Dir(c), filepath.Base(m))))
		}
	}
	return out, nil
}

// globMeta are the characters that make a path a pattern for filepath.Glob.
const globMeta = "*?[\\"

// argoFoundComponents is the components Argo CD adds: all of them, or with
// ignoreMissingComponents those whose directory holds a kustomization file
// that is a regular file.
func argoFoundComponents(dir string, opts *argoKustomize, files RepoFiles) []string {
	if !opts.IgnoreMissingComponents {
		return opts.Components
	}
	var found []string
	for _, c := range opts.Components {
		for _, name := range KustomizationFileNames {
			if _, err := files.Read(filepath.Join(dir, c, name)); err == nil {
				found = append(found, c)
				break
			}
		}
	}
	return found
}

// cwdFS resolves relative paths against cwd, the directory kustomize edit
// runs in, as a command run in that directory would.
type cwdFS struct {
	filesys.FileSystem
	cwd string
}

func (f cwdFS) abs(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(f.cwd, p)
}

func (f cwdFS) Create(p string) (filesys.File, error) { return f.FileSystem.Create(f.abs(p)) }
func (f cwdFS) Mkdir(p string) error                  { return f.FileSystem.Mkdir(f.abs(p)) }
func (f cwdFS) MkdirAll(p string) error               { return f.FileSystem.MkdirAll(f.abs(p)) }
func (f cwdFS) RemoveAll(p string) error              { return f.FileSystem.RemoveAll(f.abs(p)) }
func (f cwdFS) Open(p string) (filesys.File, error)   { return f.FileSystem.Open(f.abs(p)) }
func (f cwdFS) IsDir(p string) bool                   { return f.FileSystem.IsDir(f.abs(p)) }
func (f cwdFS) ReadDir(p string) ([]string, error)    { return f.FileSystem.ReadDir(f.abs(p)) }
func (f cwdFS) Exists(p string) bool                  { return f.FileSystem.Exists(f.abs(p)) }
func (f cwdFS) ReadFile(p string) ([]byte, error)     { return f.FileSystem.ReadFile(f.abs(p)) }
func (f cwdFS) WriteFile(p string, d []byte) error    { return f.FileSystem.WriteFile(f.abs(p), d) }

func (f cwdFS) CleanedAbs(p string) (filesys.ConfirmedDir, string, error) {
	return f.FileSystem.CleanedAbs(f.abs(p))
}

// Glob matches a relative pattern from cwd and answers relative to it, as a
// command run there does: kustomize writes what it matches into the file.
func (f cwdFS) Glob(p string) ([]string, error) {
	matches, err := f.FileSystem.Glob(f.abs(p))
	if err != nil || filepath.IsAbs(p) {
		return matches, err
	}
	for i, m := range matches {
		if rel, err := filepath.Rel(f.cwd, m); err == nil {
			matches[i] = rel
		}
	}
	return matches, nil
}

func (f cwdFS) Walk(p string, fn filepath.WalkFunc) error { return f.FileSystem.Walk(f.abs(p), fn) }
