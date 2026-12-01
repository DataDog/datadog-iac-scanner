/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package helminstall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dop251/goja"
)

// A Datadog deployment configuration, deploy.yaml, installs the chart of the
// bundle beside it under config.k8s.name, in config.k8s.namespace, on the
// clusters each target selects. Its apps install several bundles, each under
// its name, the bundle being the target named depName of the BUILD file beside
// it, or else the deployment's own. An installation of app <release> in
// namespace <ns> on cluster <cluster> of datacenter <dc> is named
// <release>.<ns>.<cluster>.<dc>, which picks the values/environments files of
// the chart; its valuesFilesJs and valuesMapJs extensions, JavaScript
// functions of the installation, select more values files and values, in that
// order of precedence.

const (
	deployConfigName      = "deploy.yaml"
	serviceDefinitionName = "service.datadog.yaml"
	// valuesJSTimeout is the time a values function gets, with headroom for
	// scheduler jitter while keeping pathological scripts bounded.
	valuesJSTimeout = 250 * time.Millisecond
	// maxDeployClusters bounds the clusters one app is evaluated for.
	maxDeployClusters = 64
)

func isDeployConfig(base string) bool {
	return base == deployConfigName || base == "deploy.yml"
}

// deployCluster is a cluster a target deploys to, as much as deploy.yaml says
// of it.
type deployCluster struct {
	name, fqdn, datacenter, environment string
}

// clusterFQDNs matches the cluster names a selector lists.
var (
	clusterNameIn = regexp.MustCompile(`cluster\.name\s+in\s+\[([^\]]*)\]`)
	clusterNameEq = regexp.MustCompile(`cluster\.name\s*==\s*["']([^"']+)["']`)
	clusterEnvEq  = regexp.MustCompile(`cluster\.env(?:ironment)?\s*==\s*["']([^"']+)["']`)
	quoted        = regexp.MustCompile(`["']([^"']+)["']`)
)

// datacenterEnvironment is the environment of a datacenter named
// <region>.<environment>.<domain>.
func datacenterEnvironment(dc string) string {
	parts := strings.Split(dc, ".")
	if len(parts) < 3 {
		return ""
	}
	switch env := parts[1]; env {
	case "fed":
		return "gov"
	case "ddbuild":
		return "prod"
	default:
		return env
	}
}

func clusterOf(fqdn, env string) deployCluster {
	name, dc, _ := strings.Cut(fqdn, ".")
	if env == "" {
		env = datacenterEnvironment(dc)
	}
	return deployCluster{name: name, fqdn: fqdn, datacenter: dc, environment: env}
}

// deployClusters returns the clusters a target or app deploys to, from its
// selector or placement. The clusters a placement picks are only known when
// deploying: one stands for each datacenter it names.
func deployClusters(m map[string]interface{}) ([]deployCluster, bool) {
	if sel := str(m, "selector"); sel != "" {
		env := ""
		if e := clusterEnvEq.FindStringSubmatch(sel); e != nil {
			env = e[1]
		}
		var out []deployCluster
		for _, in := range clusterNameIn.FindAllStringSubmatch(sel, -1) {
			for _, q := range quoted.FindAllStringSubmatch(in[1], -1) {
				out = append(out, clusterOf(q[1], env))
			}
		}
		for _, eq := range clusterNameEq.FindAllStringSubmatch(sel, -1) {
			out = append(out, clusterOf(eq[1], env))
		}
		if len(out) == 0 {
			out = append(out, deployCluster{environment: env})
		}
		return out, true
	}
	placement := mapOf(m, "placement")
	if placement == nil {
		return nil, false
	}
	env := str(placement, "environment")
	var out []deployCluster
	for _, c := range listOf(placement, "datacenter_constraints") {
		for _, name := range strList(mapOf(asMap(c), "datacenter_selector"), "names") {
			if strings.Count(name, ".") >= 2 {
				out = append(out, deployCluster{datacenter: name, environment: firstNonEmpty(env, datacenterEnvironment(name))})
			}
		}
	}
	for _, name := range strList(placement, "static_cluster_names") {
		out = append(out, clusterOf(name, env))
	}
	if len(out) == 0 {
		out = append(out, deployCluster{environment: env})
	}
	return out, true
}

// deployApps returns the apps of a deploy.yaml block, those of its app groups
// included.
func deployApps(m map[string]interface{}) ([]map[string]interface{}, bool) {
	list, ok := m["apps"].([]interface{})
	if !ok {
		return nil, false
	}
	var out []map[string]interface{}
	for _, a := range list {
		app := asMap(a)
		if group := mapOf(app, "appGroup"); group != nil {
			nested, _ := deployApps(group)
			out = append(out, nested...)
			continue
		}
		if str(app, "name") != "" {
			out = append(out, app)
		}
	}
	return out, true
}

func (d *discovery) deployConfig(path string) {
	data := d.read(path)
	if data == nil {
		return
	}
	docs := yamlDocuments(data)
	if len(docs) == 0 || mapOf(docs[0], "config") == nil {
		return
	}
	config := mapOf(docs[0], "config")
	dir := filepath.Dir(path)
	k8s := mapOf(config, "k8s")
	ext := mapOf(config, "extensions")
	globalApps, _ := deployApps(config)
	targets := listOf(config, "targets")
	if len(targets) == 0 {
		targets = []interface{}{map[string]interface{}{}}
	}
	for _, t := range targets {
		target := asMap(t)
		apps, ok := deployApps(target)
		if !ok {
			apps = globalApps
		}
		if len(apps) == 0 {
			apps = []map[string]interface{}{{"name": str(k8s, "name")}}
		}
		targetK8s := MergeValues(k8s, mapOf(target, "k8s"))
		namespace := firstNonEmpty(str(mapOf(target, "extra"), "namespace"), str(targetK8s, "namespace"))
		clusters, ok := deployClusters(target)
		if !ok {
			clusters = []deployCluster{{}}
		}
		targetExt := MergeValues(ext, mapOf(target, "extensions"))
		for _, app := range apps {
			d.deployApp(path, dir, str(target, "name"), str(k8s, "name"), namespace, app, clusters, targetExt)
		}
	}
}

func (d *discovery) deployApp(path, dir, target, mainRelease, namespace string, app map[string]interface{},
	clusters []deployCluster, ext map[string]interface{}) {
	release := firstNonEmpty(str(app, "name"), mainRelease)
	if release == "" {
		return
	}
	chartDir, ok := d.deployAppChart(dir, str(app, "depName"), release)
	if !ok {
		d.debugf("No chart of the scan found for app %s of %s", release, path)
		return
	}
	appNamespace := firstNonEmpty(str(mapOf(app, "extra"), "namespace"), str(mapOf(app, "k8s"), "namespace"), namespace)
	if own, ok := deployClusters(app); ok {
		clusters = own
	}
	if len(clusters) > maxDeployClusters {
		clusters = clusters[:maxDeployClusters]
	}
	clusters = prioritizeDistinctDatacenters(clusters)
	ext = MergeValues(ext, mapOf(app, "extensions"))
	filesSrc := str(ext, "valuesFilesJs")
	mapSrc := str(ext, "valuesMapJs")
	var chartFiles []string
	var chartFileSet map[string]struct{}
	if filesSrc != "" || mapSrc != "" {
		chartFiles, chartFileSet = d.chartFileIndex(chartDir)
	}
	filesRunner := d.compileValuesJS(filesSrc, chartFiles, chartFileSet, path)
	mapRunner := d.compileValuesJS(mapSrc, nil, nil, path)
	seenEquiv := make(map[string]struct{}, len(clusters))
	for _, c := range clusters {
		if d.deployAppCluster(path, chartDir, release, appNamespace, target, c, chartFiles, filesRunner, mapRunner, seenEquiv) {
			break
		}
	}
}

func (d *discovery) compileValuesJS(src string, chartFiles []string, chartFileSet map[string]struct{}, path string) *valuesJSRunner {
	if src == "" {
		return nil
	}
	return d.newValuesJSRunner(src, chartFiles, chartFileSet, path)
}

func (d *discovery) deployAppCluster(path, chartDir, release, appNamespace, target string, c deployCluster,
	chartFiles []string, filesRunner, mapRunner *valuesJSRunner, seenEquiv map[string]struct{}) (allClustersIdentical bool) {
	var req map[string]interface{}
	if filesRunner != nil || mapRunner != nil {
		req = deployRequest(release, appNamespace, target, c, chartFiles)
	}
	inst := Installation{
		Release: release, Namespace: appNamespace, Origin: OriginDescriptor,
		Source: fmt.Sprintf("Datadog deployment %s, target %q, cluster %s", path, target, firstNonEmpty(c.fqdn, c.datacenter, "?")),
	}
	for _, f := range d.environmentFiles(chartDir, installationName(release, appNamespace, c)) {
		inst.Layers = append(inst.Layers, Layer{File: f})
	}
	if filesRunner != nil {
		for _, f := range d.valuesFilesJSWith(filesRunner, req, path) {
			if file := filepath.Join(chartDir, filepath.FromSlash(f)); fileExists(d.fsys(), file) {
				inst.Layers = append(inst.Layers, Layer{File: file})
			}
		}
	}
	var jsValues map[string]interface{}
	if mapRunner != nil {
		if values := d.valuesMapJSWith(mapRunner, req, path); len(values) > 0 {
			jsValues = values
			inst.Layers = append(inst.Layers, Layer{Values: values})
		}
	}
	if seenEquiv != nil {
		equivKey := clusterEquivKey(c, inst.Layers, jsValues)
		if _, dup := seenEquiv[equivKey]; dup {
			return false
		}
		seenEquiv[equivKey] = struct{}{}
	}
	d.recordInstallation(chartDir, &inst)
	// Without JS extensions or environment files, every cluster in this target
	// produces the exact same installation.
	return filesRunner == nil && mapRunner == nil && len(d.envFiles[chartDir]) == 0
}

// clusterEquivKey identifies a cluster's effective configuration within its
// (datacenter, environment): clusters that select the exact same values files
// and whose valuesMapJs output differs only by substituting the cluster's own
// name/FQDN produce the same key, so one representative cluster is rendered
// while any cluster with distinct values files or distinct JS values is kept.
func clusterEquivKey(c deployCluster, layers []Layer, jsValues map[string]interface{}) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00", c.datacenter, c.environment)
	for _, l := range layers {
		if l.File != "" {
			_, _ = fmt.Fprintf(h, "f:%s\x00", filepath.Clean(l.File))
		}
	}
	if len(jsValues) > 0 {
		norm := normalizeClusterValue(jsValues, c)
		data, _ := json.Marshal(norm)
		_, _ = fmt.Fprintf(h, "v:%s\x00", data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeClusterValue(v interface{}, c deployCluster) interface{} {
	switch x := v.(type) {
	case string:
		s := replaceClusterToken(x, c.fqdn, "<cluster>")
		return replaceClusterToken(s, c.name, "<cluster>")
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, val := range x {
			out[k] = normalizeClusterValue(val, c)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = normalizeClusterValue(e, c)
		}
		return out
	default:
		return v
	}
}

// replaceClusterToken replaces token with placeholder when it matches the whole
// string or appears as a separator-delimited token (avoiding accidental
// substring matches for short cluster names inside unrelated words).
func replaceClusterToken(s, token, placeholder string) string {
	if token == "" {
		return s
	}
	if s == token {
		return placeholder
	}
	if len(token) < 2 || !strings.Contains(s, token) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], token)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + idx
		end := start + len(token)
		leftOK := start == 0 || !isASCIIAlnum(s[start-1])
		rightOK := end == len(s) || !isASCIIAlnum(s[end])
		if leftOK && rightOK {
			b.WriteString(s[i:start])
			b.WriteString(placeholder)
			i = end
		} else {
			b.WriteString(s[i : start+1])
			i = start + 1
		}
	}
	return b.String()
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// installationName is the CNAB installation name of an app on a cluster, with
// placeholders for what the deployment only knows when it runs.
func installationName(release, namespace string, c deployCluster) string {
	return strings.Join([]string{
		release, firstNonEmpty(namespace, "<namespace>"), firstNonEmpty(c.name, "<cluster>"),
		firstNonEmpty(c.datacenter, "<datacenter>"),
	}, ".")
}

// deployAppChart returns the chart an app installs: the bundle depName names
// beside the deploy.yaml, or the deployment's own bundle.
func (d *discovery) deployAppChart(dir, depName, release string) (string, bool) {
	ev := d.bazelEvaluator()
	if depName != "" {
		if c, ok := ev.bundleChart(dir, depName); ok {
			return c, true
		}
		for _, c := range ev.dependencyCharts(dir, depName) {
			return c, true
		}
		return "", false
	}
	// The bundle the service definition builds for the deployment, the chart
	// beside the deploy.yaml, then the bundles its package defines rather
	// than refers to.
	if built := uniqueStrings(d.serviceBundleCharts(dir)); len(built) == 1 {
		return built[0], true
	}
	if own, ok := d.idx.chartDir(dir); ok {
		return own, true
	}
	for _, own := range []bool{true, false} {
		candidates := uniqueStrings(ev.packageCharts(dir, own))
		if len(candidates) == 1 {
			return candidates[0], true
		}
		for _, c := range candidates {
			if d.idx.charts[c].name == release {
				return c, true
			}
		}
	}
	return "", false
}

// serviceBundleCharts returns the charts of the bundles the service definition
// beside a deploy.yaml, or above it, builds for it.
func (d *discovery) serviceBundleCharts(dir string) []string {
	var out []string
	ev := d.bazelEvaluator()
	for cur, i := dir, 0; i < 4; i++ {
		def := filepath.Join(cur, serviceDefinitionName)
		if fileExists(d.fsys(), def) {
			for _, doc := range yamlDocuments(d.read(def)) {
				for _, label := range ciBazelTargets(doc) {
					ws := ev.workspaceOf(cur)
					pkgDir, name, ok := ev.splitLabel(label, ws, cur)
					if !ok {
						continue
					}
					if c, ok := ev.bundleChart(pkgDir, name); ok {
						out = append(out, c)
					}
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

// ciBazelTargets returns the ci_bazel_targets labels anywhere in doc.
func ciBazelTargets(v interface{}) []string {
	var out []string
	switch x := v.(type) {
	case map[string]interface{}:
		for _, k := range sortedKeys(x) {
			if k == "ci_bazel_targets" {
				out = append(out, labelsOf(x[k])...)
				continue
			}
			out = append(out, ciBazelTargets(x[k])...)
		}
	case []interface{}:
		for _, e := range x {
			out = append(out, ciBazelTargets(e)...)
		}
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// prioritizeDistinctDatacenters orders clusters so one cluster per distinct
// (datacenter, environment) appears first while keeping relative order within
// each group.
func prioritizeDistinctDatacenters(clusters []deployCluster) []deployCluster {
	if len(clusters) <= 1 {
		return clusters
	}
	type dcKey struct{ dc, env string }
	seen := make(map[dcKey]bool, len(clusters))
	first := make([]deployCluster, 0, len(clusters))
	rest := make([]deployCluster, 0)
	for _, c := range clusters {
		k := dcKey{dc: c.datacenter, env: c.environment}
		if !seen[k] {
			seen[k] = true
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	return append(first, rest...)
}

// chartFileIndex lists and indexes the files of a chart, relative to it, for
// values functions.
func (d *discovery) chartFileIndex(chartDir string) (files []string, set map[string]struct{}) {
	if cached, ok := d.chartFiles[chartDir]; ok {
		return cached, d.chartFileSets[chartDir]
	}
	files = walkFiles(d.fsys(), chartDir)
	sort.Strings(files)
	set = make(map[string]struct{}, len(files))
	for _, f := range files {
		set[f] = struct{}{}
	}
	if d.chartFiles == nil {
		d.chartFiles = map[string][]string{}
		d.chartFileSets = map[string]map[string]struct{}{}
	}
	d.chartFiles[chartDir] = files
	d.chartFileSets[chartDir] = set
	return files, set
}

// deployRequest is the object values functions receive for an installation.
// What only the deployment knows of a cluster is a placeholder.
func deployRequest(release, namespace, target string, c deployCluster, chartFiles []string) map[string]interface{} {
	var valuesFiles []interface{}
	for _, f := range chartFiles {
		if strings.HasPrefix(f, "values/") {
			valuesFiles = append(valuesFiles, f)
		}
	}
	return map[string]interface{}{
		"release":     release,
		"namespace":   firstNonEmpty(namespace, "<namespace>"),
		"target":      target,
		"valuesFiles": valuesFiles,
		"cluster": map[string]interface{}{
			"name": firstNonEmpty(c.name, "<cluster>"), "fqdn": firstNonEmpty(c.fqdn, "<cluster>"),
			"isZonal": false, "pciTier": 0, "family": "<family>", "isCnpEnforced": false,
			"zones": []interface{}{},
		},
		"datacenter": map[string]interface{}{
			"name": firstNonEmpty(c.datacenter, "<datacenter>"), "environment": firstNonEmpty(c.environment, "<environment>"),
			"env":           firstNonEmpty(c.environment, "<environment>"),
			"cloudProvider": "<cloudProvider>", "site": "<site>",
		},
	}
}

// valuesFilesJSWith runs a compiled valuesFilesJs runner and returns the files
// of the chart it selects.
func (d *discovery) valuesFilesJSWith(r *valuesJSRunner, req map[string]interface{}, path string) []string {
	res, ok := r.call(d, req, path)
	if !ok {
		return nil
	}
	var out []string
	switch list := res.(type) {
	case []string:
		// The list glob returns, as it is.
		for _, f := range list {
			out = append(out, strings.TrimPrefix(f, "./"))
		}
	case []interface{}:
		for _, f := range list {
			if s, ok := f.(string); ok {
				out = append(out, strings.TrimPrefix(s, "./"))
			}
		}
	}
	return out
}

// chartGlob is the glob function of values functions: the files of the chart
// each pattern matches, with or without a values file extension, pattern by
// pattern. It stops at the deadline of the function, which cannot interrupt
// it.
func chartGlob(patterns, chartFiles []string, chartFileSet map[string]struct{}, deadline time.Time) []string {
	var out []string
	exts := [...]string{"", extYAML, extYML, ".json"}
	for _, p := range patterns {
		if time.Now().After(deadline) {
			break
		}
		if p == "" {
			continue
		}
		var matched []string
		if !strings.ContainsAny(p, "*?") && chartFileSet != nil {
			for _, ext := range exts {
				cand := p + ext
				if _, ok := chartFileSet[cand]; ok {
					matched = append(matched, cand)
				}
			}
		} else {
			for _, f := range chartFiles {
				for _, ext := range exts {
					if globMatch(p+ext, f) {
						matched = append(matched, f)
						break
					}
				}
			}
		}
		if len(matched) > 1 {
			sort.Strings(matched)
		}
		out = append(out, matched...)
	}
	return out
}

// valuesMapJSWith runs a compiled valuesMapJs runner and returns the values it
// makes, where a top-level key may be a dotted path.
func (d *discovery) valuesMapJSWith(r *valuesJSRunner, req map[string]interface{}, path string) map[string]interface{} {
	res, ok := r.call(d, req, path)
	if !ok {
		return nil
	}
	m, ok := normalizeYAML(res).(map[string]interface{})
	if !ok {
		return nil
	}
	out := map[string]interface{}{}
	for _, k := range sortedKeys(m) {
		v := m[k]
		if !strings.Contains(k, ".") {
			out = MergeValues(out, map[string]interface{}{k: v})
			continue
		}
		keys := strings.Split(k, ".")
		nested := map[string]interface{}{keys[len(keys)-1]: v}
		for i := len(keys) - 2; i >= 0; i-- {
			nested = map[string]interface{}{keys[i]: nested}
		}
		out = MergeValues(out, nested)
	}
	values, _ := helmValues(out)
	return values
}

// valuesJSRunner holds a compiled values function and its sandboxed runtime so
// one app's clusters share a single VM instead of allocating goja.New() per
// cluster.
type valuesJSRunner struct {
	vm       *goja.Runtime
	fn       goja.Callable
	deadline time.Time
	broken   bool
}

func (d *discovery) newValuesJSRunner(src string, chartFiles []string, chartFileSet map[string]struct{}, path string) *valuesJSRunner {
	prog, err := goja.Compile("values.js", "("+strings.TrimSpace(src)+"\n)", false)
	if err != nil {
		d.debugf("Could not evaluate a values function of %s: %v", path, err)
		return nil
	}
	vm := goja.New()
	r := &valuesJSRunner{vm: vm}
	if err := vm.Set("glob", func(patterns []string) []string {
		return chartGlob(patterns, chartFiles, chartFileSet, r.deadline)
	}); err != nil {
		return nil
	}
	r.deadline = time.Now().Add(valuesJSTimeout)
	timer := time.AfterFunc(valuesJSTimeout, func() { vm.Interrupt("timeout") })
	fnValue, err := vm.RunProgram(prog)
	timer.Stop()
	if err != nil {
		d.debugf("Could not evaluate a values function of %s: %v", path, err)
		return nil
	}
	fn, ok := goja.AssertFunction(fnValue)
	if !ok {
		return nil
	}
	r.fn = fn
	return r
}

func (r *valuesJSRunner) call(d *discovery, req map[string]interface{}, path string) (interface{}, bool) {
	if r == nil || r.broken {
		return nil, false
	}
	r.deadline = time.Now().Add(valuesJSTimeout)
	timer := time.AfterFunc(valuesJSTimeout, func() { r.vm.Interrupt("timeout") })
	res, err := r.fn(goja.Undefined(), r.vm.ToValue(req))
	timer.Stop()
	if err != nil {
		if _, ok := err.(*goja.InterruptedError); ok {
			r.broken = true
		}
		d.debugf("A values function of %s failed: %v", path, err)
		return nil, false
	}
	return res.Export(), true
}
