/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
)

// InstallTimeout bounds one install.
const InstallTimeout = 5 * time.Minute

// The dependencies come from the public registries and nowhere else: npm's
// and PyPI's, which refuses packages that depend on a URL, so that pip can
// only install wheels.
const (
	npmRegistry = "https://registry.npmjs.org/"
	pypiIndex   = "https://pypi.org/simple"
)

// npmHosts and pypiHosts are the host:port addresses an install from each
// registry reaches.
var (
	npmHosts  = []string{"registry.npmjs.org:443"}
	pypiHosts = []string{"pypi.org:443", "files.pythonhosted.org:443"}
)

const (
	nodeModules  = "node_modules"
	packageFile  = "package.json"
	npmrcFile    = ".npmrc"
	npmCmd       = "npm"
	requirements = "requirements.txt"

	registryKey = "registry"
	// flagC is the -c option of sh, and of requirement files (--constraint).
	flagC           = "-c"
	installCmd      = "install"
	isolatedFlag    = "-I"
	moduleFlag      = "-m"
	venvModule      = "venv"
	requirementFlag = "-r"
)

// npmLockfiles are the lockfiles npm ci installs from.
var npmLockfiles = []string{"npm-shrinkwrap.json", "package-lock.json"}

// otherLockfiles mark the root of a project another package manager installs:
// npm installs it from its package.json.
var otherLockfiles = []string{"yarn.lock", "pnpm-lock.yaml"}

// pythonManifests declare Python dependencies in a way only running code or
// another tool can install.
var pythonManifests = []string{"pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "poetry.lock"}

// npmrcKeys are the .npmrc settings that change how packages resolve, never
// what runs or where it is written. Any other setting, such as git, script-shell
// or a registry credential, makes the project unsupported.
var npmrcKeys = map[string]bool{
	registryKey: true, "save-exact": true, "save-prefix": true, "engine-strict": true,
	"legacy-peer-deps": true, "strict-peer-deps": true, "auto-install-peers": true,
	"fund": true, "audit": true, "loglevel": true, "progress": true, "package-lock": true,
	"lockfile-version": true, "prefer-offline": true, "prefer-online": true, "update-notifier": true,
	"save": true, "save-dev": true, "omit": true, "include": true, "install-strategy": true,
}

// pipOptions are the requirement file options that only choose among the
// packages of PyPI, with whether they take a value. Others name another index,
// build or read local code (-e, --find-links) or let pip build packages
// (--no-binary, --only-binary).
var pipOptions = map[string]bool{"--pre": false, "--prefer-binary": false}

// pipIncludes are the options that read another requirement file.
var pipIncludes = map[string]bool{requirementFlag: true, "--requirement": true, flagC: true, "--constraint": true}

// requirementPattern is the part of a requirement before its markers: a
// package name, extras and version specifiers, and nothing pip could take
// for a path, an archive or a URL.
var requirementPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?\s*` +
	`(\[\s*[A-Za-z0-9._-]+(\s*,\s*[A-Za-z0-9._-]+)*\s*\])?\s*` +
	`(\(?\s*` + versionSpec + `(\s*,\s*` + versionSpec + `)*\s*\)?)?$`)

const versionSpec = `(===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*+!_-]+`

// hashOptions are the --hash options a requirement line may end with.
var hashOptions = regexp.MustCompile(`(\s+--hash=\S+)+$`)

// Dependencies installs the packages AWS CDK apps import from the public
// registries, with npm or pip, without running any code of the repository or
// of the packages: npm runs no install script and pip installs only wheels.
// It installs into the project, as the app expects: run it on a copy of the
// repository (evaluate.Workspace).
type Dependencies struct {
	// Timeout bounds one install; zero means none.
	Timeout time.Duration
	// installed holds the outcome of each directory already installed.
	installed map[string]*evaluate.Outcome
	// npm and pypi say whether an app is of the language each registry serves.
	npm, pypi bool
}

// Registries are the host:port addresses of the registries of the apps'
// languages, the ones the sandbox lets them install from: once the host took the network away, none may accept a connection.
func (d *Dependencies) Registries() []string {
	var hosts []string
	if d.npm {
		hosts = append(hosts, npmHosts...)
	}
	if d.pypi {
		hosts = append(hosts, pypiHosts...)
	}
	return hosts
}

// Install installs the dependencies of the app of req.Project.
func (d *Dependencies) Install(ctx context.Context, req evaluate.Request) *evaluate.Outcome {
	dir := filepath.Join(req.Root, filepath.FromSlash(req.Project))
	cfg, _, err := readProject(dir)
	if err != nil {
		return outcome(evaluate.ReasonInvalidProject, err.Error())
	}
	if strings.Contains(cfg.App, "python") {
		d.pypi = true
		return d.once(dir, func() *evaluate.Outcome { return d.installPython(ctx, req.Root, dir) })
	}
	d.npm = true
	installDir, ok := nodeRoot(req.Root, dir)
	if !ok {
		return nil
	}
	return d.once(installDir, func() *evaluate.Outcome { return d.installNode(ctx, installDir) })
}

func (d *Dependencies) once(dir string, install func() *evaluate.Outcome) *evaluate.Outcome {
	if out, ok := d.installed[dir]; ok {
		return out
	}
	if d.installed == nil {
		d.installed = map[string]*evaluate.Outcome{}
	}
	out := install()
	d.installed[dir] = out
	return out
}

// nodeRoot is the directory npm installs the app at dir from: the closest one
// with a package.json, or the closest one up to root with a lockfile that
// installs it, a workspace root. ok is false for an app with no package.json.
func nodeRoot(root, dir string) (string, bool) {
	manifest := ""
	for p := dir; ; p = filepath.Dir(p) {
		if manifest == "" && isFile(filepath.Join(p, packageFile)) {
			manifest = p
		}
		for _, lock := range append(append([]string{}, npmLockfiles...), otherLockfiles...) {
			if isFile(filepath.Join(p, lock)) && (p == manifest || manifest == "" || installs(p, lock, manifest)) {
				return p, true
			}
		}
		if rel, err := filepath.Rel(root, p); err != nil || rel == "." || !filepath.IsLocal(rel) {
			break
		}
	}
	return manifest, manifest != ""
}

// installs reports whether the lockfile lock of the directory dir installs
// the package at pkg, below it: an npm lockfile lists its workspaces by
// path. Another package manager's lockfile is taken to.
func installs(dir, lock, pkg string) bool {
	if !slices.Contains(npmLockfiles, lock) {
		return true
	}
	rel, err := filepath.Rel(dir, pkg)
	if err != nil {
		return false
	}
	data, err := evaluate.ReadFileIn(dir, lock)
	if err != nil {
		return false
	}
	var lockfile struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(data, &lockfile) != nil {
		return false
	}
	_, ok := lockfile.Packages[filepath.ToSlash(rel)]
	return ok
}

func (d *Dependencies) installNode(ctx context.Context, dir string) *evaluate.Outcome {
	if exists(filepath.Join(dir, nodeModules)) {
		return nil
	}
	if !isFile(filepath.Join(dir, packageFile)) {
		return outcome(evaluate.ReasonUnsupportedDependencies, "the lockfile has no package.json next to it")
	}
	if err := checkNpmrc(filepath.Join(dir, npmrcFile)); err != nil {
		return outcome(evaluate.ReasonUnsupportedDependencies, err.Error())
	}
	scratch, err := os.MkdirTemp("", "cdk-install-")
	if err != nil {
		return outcome(evaluate.ReasonInternal, err.Error())
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	config, err := npmConfig(scratch, dir)
	if err != nil {
		return outcome(evaluate.ReasonInternal, err.Error())
	}
	locked, workspaces, err := checkNpmSources(dir)
	if err != nil {
		return outcome(evaluate.ReasonUnsupportedDependencies, err.Error())
	}
	if workspaces {
		if failed := d.checkWorkspaces(ctx, scratch, dir, config); failed != nil {
			return failed
		}
	}
	args := append([]string{"--ignore-scripts", "--no-audit", "--no-fund", "--git=" + os.DevNull, "--install-links=false"}, config...)
	if locked {
		args = append([]string{"ci"}, args...)
	} else {
		args = append([]string{installCmd, "--no-save", "--package-lock=false"}, args...)
	}
	return d.run(ctx, scratch, &evaluate.Command{Name: npmCmd, Args: args, Dir: dir},
		"npm_config_update_notifier=false")
}

// npmConfig gives npm the settings of an install of the project at dir, with
// its user and global configuration empty files of scratch. Command line
// settings win over every .npmrc. --prefix keeps npm from installing at a
// workspace root above dir, whose .npmrc is not checked.
func npmConfig(scratch, dir string) ([]string, error) {
	// npm refuses one file as both its user and its global configuration.
	userConfig, globalConfig := filepath.Join(scratch, "user.npmrc"), filepath.Join(scratch, "global.npmrc")
	for _, config := range []string{userConfig, globalConfig} {
		if err := os.WriteFile(config, nil, filePerm); err != nil {
			return nil, err
		}
	}
	return []string{"--registry=" + npmRegistry,
		"--prefix=" + dir, "--userconfig=" + userConfig, "--globalconfig=" + globalConfig}, nil
}

// noWorkspaces starts the error npm reports, with --json on its standard
// output, when a project's workspace patterns select no directory.
const noWorkspaces = "No workspaces found"

// checkWorkspaces refuses the dependencies of the workspaces of the project at
// dir that npm would fetch from another source than the registry. npm lists
// them itself, offline: which directories its workspace patterns select is
// npm's to say, in the version that installs them.
func (d *Dependencies) checkWorkspaces(ctx context.Context, scratch, dir string, config []string) *evaluate.Outcome {
	var out bytes.Buffer
	args := append([]string{"pkg", "get", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
		"--workspaces", "--json", "--offline"}, config...)
	if failed := d.run(ctx, scratch, &evaluate.Command{Name: npmCmd, Args: args, Dir: dir, Stdout: &out},
		"npm_config_update_notifier=false"); failed != nil {
		if failed.Reason != evaluate.ReasonInstallFailed {
			return failed
		}
		// Patterns that select no workspace leave the root alone to install,
		// checked already. Any other failure, npm's message included if it
		// ever changes, refuses the project.
		var refusal struct {
			Error struct {
				Summary string `json:"summary"`
			} `json:"error"`
		}
		if json.Unmarshal(out.Bytes(), &refusal) == nil && strings.HasPrefix(refusal.Error.Summary, noWorkspaces) {
			return nil
		}
		failed.Reason = evaluate.ReasonUnsupportedDependencies
		return failed
	}
	var workspaces map[string]npmPackage
	if err := json.Unmarshal(out.Bytes(), &workspaces); err != nil {
		return outcome(evaluate.ReasonUnsupportedDependencies, "listing the workspaces: "+err.Error())
	}
	for name, workspace := range workspaces {
		// npm applies only the overrides of the root package.json.
		workspace.Overrides = nil
		if err := workspace.checkSpecs("workspace " + truncate(name)); err != nil {
			return outcome(evaluate.ReasonUnsupportedDependencies, err.Error())
		}
	}
	return nil
}

func (d *Dependencies) installPython(ctx context.Context, root, dir string) *evaluate.Outcome {
	// pip runs from an empty directory: every path it gets is absolute.
	dir, err := filepath.Abs(dir)
	if err != nil {
		return outcome(evaluate.ReasonInternal, err.Error())
	}
	for _, venv := range venvDirs {
		if exists(filepath.Join(dir, venv)) {
			return nil
		}
	}
	file := filepath.Join(dir, requirements)
	if !isFile(file) {
		if anyFile(dir, pythonManifests) {
			return outcome(evaluate.ReasonUnsupportedDependencies, "only requirements.txt is installed")
		}
		return nil
	}
	if err := checkRequirements(root, file, map[string]bool{}); err != nil {
		return outcome(evaluate.ReasonUnsupportedDependencies, err.Error())
	}
	scratch, err := os.MkdirTemp("", "cdk-install-")
	if err != nil {
		return outcome(evaluate.ReasonInternal, err.Error())
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	venv := filepath.Join(dir, venvDirs[0])
	// -I and an empty working directory: python -m would import a venv.py
	// or pip.py of the project, and pip resolves relative names from there.
	mkVenv := &evaluate.Command{Name: "python3", Args: []string{isolatedFlag, moduleFlag, venvModule, venv}, Dir: scratch}
	if out := d.run(ctx, scratch, mkVenv); out != nil {
		return out
	}
	return d.run(ctx, scratch, &evaluate.Command{
		Name: filepath.Join(venv, "bin", "python"),
		Args: []string{isolatedFlag, moduleFlag, "pip", installCmd, "--only-binary=:all:", "--index-url=" + pypiIndex, "--no-input",
			"--disable-pip-version-check", requirementFlag, file},
		Dir: scratch,
	}, "PIP_CONFIG_FILE="+os.DevNull)
}

// run runs an install command with the network, and its outcome when it fails.
func (d *Dependencies) run(ctx context.Context, scratch string, cmd *evaluate.Command, env ...string) *evaluate.Outcome {
	base, err := evaluate.BaseEnv(scratch)
	if err != nil {
		return outcome(evaluate.ReasonInternal, err.Error())
	}
	base = append(base, env...)
	cmd.Env = base
	cmd.Timeout = d.Timeout
	res, err := evaluate.Run(ctx, cmd)
	switch {
	case err != nil:
		return outcome(evaluate.ReasonMissingRuntime, err.Error())
	case res.TimedOut:
		return outcome(evaluate.ReasonTimeout, "installing the dependencies")
	case res.ExitCode != 0:
		return outcome(evaluate.ReasonInstallFailed, res.Stderr)
	}
	return nil
}

// checkNpmrc refuses an .npmrc with a setting outside npmrcKeys.
func checkNpmrc(file string) error {
	f, err := os.Open(file) //nolint:gosec // the project's file
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		scope, rest, scoped := strings.Cut(key, ":")
		if key == registryKey || scoped && strings.HasPrefix(scope, "@") && rest == registryKey {
			// The command line sets the registry, but not a scope's: it may only be the public one.
			if strings.TrimSuffix(value, "/") != strings.TrimSuffix(npmRegistry, "/") {
				return fmt.Errorf(".npmrc sets %q to another registry", truncate(key))
			}
			continue
		}
		if !npmrcKeys[key] {
			return fmt.Errorf(".npmrc sets %q", truncate(key))
		}
	}
	return scanner.Err()
}

// checkNpmSources refuses a project npm would fetch a package for from
// another source than the npm registry. With a lockfile, npm installs what it
// lists: each one there is checked, whichever npm reads. Without one, npm
// resolves the root package.json, and workspaces says whether it has
// workspaces, whose package.json npm lists to checkWorkspaces.
func checkNpmSources(dir string) (locked, workspaces bool, err error) {
	for _, lock := range npmLockfiles {
		data, err := evaluate.ReadFileIn(dir, lock)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, false, err
		}
		var lockfile any
		if err := json.Unmarshal(data, &lockfile); err != nil {
			return false, false, fmt.Errorf("%s: %w", lock, err)
		}
		if err := checkResolved(lock, lockfile); err != nil {
			return false, false, err
		}
		locked = true
	}
	if locked {
		return true, false, nil
	}
	manifest, err := readPackage(dir, packageFile)
	if err != nil {
		return false, false, err
	}
	if err := manifest.checkSpecs(packageFile); err != nil {
		return false, false, err
	}
	return false, manifest.hasWorkspaces(), nil
}

// checkResolved refuses a lockfile with a package resolved from a URL other
// than the public registry's. A local path, a workspace link, is no download.
func checkResolved(lock string, node any) error {
	switch v := node.(type) {
	case map[string]any:
		if resolved, ok := v["resolved"].(string); ok && strings.Contains(resolved, ":") &&
			!strings.HasPrefix(resolved, npmRegistry) && !strings.HasPrefix(resolved, localSpecs[0]) {
			return fmt.Errorf("%s resolves a package from another source than the npm registry", lock)
		}
		for _, child := range v {
			if err := checkResolved(lock, child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := checkResolved(lock, child); err != nil {
				return err
			}
		}
	}
	return nil
}

// localSpecs are the dependency specs that name a local package; npmAlias
// names a registry package under another name.
var localSpecs = []string{"file:", "link:", "workspace:"}

const npmAlias = "npm:"

type npmPackage struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	// Overrides replace the specs of dependencies at any depth.
	Overrides  any             `json:"overrides"`
	Workspaces json.RawMessage `json:"workspaces"`
}

func readPackage(dir, rel string) (npmPackage, error) {
	var pkg npmPackage
	data, err := evaluate.ReadFileIn(dir, rel)
	if err != nil {
		return pkg, err
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return pkg, fmt.Errorf("%s: %w", filepath.ToSlash(rel), err)
	}
	return pkg, nil
}

// hasWorkspaces reports whether the package declares a workspace pattern, as
// a list or as the packages of an object.
func (p *npmPackage) hasWorkspaces() bool {
	var patterns []string
	if json.Unmarshal(p.Workspaces, &patterns) != nil {
		var nested struct {
			Packages []string `json:"packages"`
		}
		_ = json.Unmarshal(p.Workspaces, &nested)
		patterns = nested.Packages
	}
	return len(patterns) > 0
}

// checkSpecs refuses a dependency that names anything but a version of a
// registry package or a local one: a URL, a git repository, a GitHub shorthand.
func (p *npmPackage) checkSpecs(file string) error {
	for _, deps := range []map[string]string{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
		for name, spec := range deps {
			if !registrySpec(spec) {
				return fmt.Errorf("%s: dependency %s is not from the npm registry", file, truncate(name))
			}
		}
	}
	return checkOverrides(file, p.Overrides)
}

// checkOverrides refuses an override spec, at any depth, that registrySpec refuses.
func checkOverrides(file string, overrides any) error {
	switch v := overrides.(type) {
	case string:
		// A reference to a dependency of the project ($name) takes its spec, checked with it.
		if !strings.HasPrefix(v, "$") && !registrySpec(v) {
			return fmt.Errorf("%s: an override is not from the npm registry", file)
		}
	case map[string]any:
		for _, child := range v {
			if err := checkOverrides(file, child); err != nil {
				return err
			}
		}
	}
	return nil
}

// registrySpec reports whether a dependency spec names a version of a
// registry package or a local package: not a URL, a git repository or a
// GitHub shorthand.
func registrySpec(spec string) bool {
	return strings.HasPrefix(spec, npmAlias) ||
		slices.ContainsFunc(localSpecs, func(l string) bool { return strings.HasPrefix(spec, l) }) ||
		!strings.ContainsAny(spec, ":/")
}

// checkRequirements refuses a requirement file that names anything but
// packages of an index, following the files it includes under root, each once.
func checkRequirements(root, file string, seen map[string]bool) error {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return err
	}
	resolved, err := evaluate.FileIn(root, rel)
	if err != nil {
		return fmt.Errorf("requirement file %s: %w", filepath.ToSlash(rel), err)
	}
	if seen[resolved] {
		return nil
	}
	seen[resolved] = true
	data, err := os.ReadFile(resolved) //nolint:gosec // a regular file of the repository
	if err != nil {
		return err
	}
	for _, line := range requirementLines(string(data)) {
		if !strings.HasPrefix(line, "-") {
			if !indexRequirement(line) {
				return fmt.Errorf("requirement %q is not a package of an index", truncate(line))
			}
			continue
		}
		include, err := optionLine(line)
		if err != nil {
			return err
		}
		if include != "" {
			if err := checkRequirements(root, filepath.Join(filepath.Dir(file), include), seen); err != nil {
				return err
			}
		}
	}
	return nil
}

// optionLine checks an option line of a requirement file and returns the file
// it includes, if any. pip reads every option of a line: only one, with its
// value, is allowed.
func optionLine(line string) (include string, err error) {
	fields := strings.Fields(strings.Replace(line, "=", " ", 1))
	option := fields[0]
	takesValue, known := pipOptions[option]
	want := 1
	if takesValue || pipIncludes[option] {
		want = 2
	}
	if (!known && !pipIncludes[option]) || len(fields) != want {
		return "", fmt.Errorf("requirement option line %q", truncate(line))
	}
	if !pipIncludes[option] {
		return "", nil
	}
	// pip downloads an include that names a URL: only a relative file of the project is read.
	if urlScheme.MatchString(fields[1]) || filepath.IsAbs(fields[1]) {
		return "", fmt.Errorf("requirement option line %q", truncate(line))
	}
	return fields[1], nil
}

// urlScheme matches a value pip reads as a URL, such as https: or file:.
var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// archiveMarkers are in the name of a requirement that pip takes for a local
// archive, which it builds whatever --only-binary says.
var archiveMarkers = []string{".zip", ".whl", ".tar", ".tgz", ".tbz", ".txz", ".tlz"}

// indexRequirement reports whether line names a package that pip can only
// take from an index. pip splits the markers at the first ";" and takes what
// is before them for a local archive or directory if it looks like one.
func indexRequirement(line string) bool {
	spec, _, _ := strings.Cut(hashOptions.ReplaceAllString(line, ""), ";")
	spec = strings.TrimSpace(spec)
	if !requirementPattern.MatchString(spec) {
		return false
	}
	lower := strings.ToLower(spec)
	for _, marker := range archiveMarkers {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

// requirementLines are the logical lines of a requirement file, comments and
// continuations resolved.
func requirementLines(data string) []string {
	var lines []string
	pending := ""
	for _, raw := range strings.Split(data, "\n") {
		raw = strings.TrimRight(raw, "\r")
		if strings.HasSuffix(raw, `\`) {
			pending += strings.TrimSuffix(raw, `\`) + " "
			continue
		}
		line := pending + raw
		pending = ""
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func outcome(reason evaluate.Reason, detail string) *evaluate.Outcome {
	out := unevaluated(reason, detail)
	return &out
}

func truncate(s string) string {
	const limit = 64
	if len(s) > limit {
		return s[:limit] + "…"
	}
	return s
}

func isFile(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode().IsRegular()
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func anyFile(dir string, names []string) bool {
	for _, name := range names {
		if isFile(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}
