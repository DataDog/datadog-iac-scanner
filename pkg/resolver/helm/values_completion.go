package helm

import (
	"path"
	"path/filepath"
	"sort"
	"strings"
	"text/template/parse"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

// A chart is rendered with the values the repository holds for it, never with
// values it does not. The first set of values that renders the chart wins:
//
//   - its values.yaml alone;
//   - each of its CI or lint values files, one at a time, over values.yaml;
//   - the same sets again, CI files first, with each missing map a template
//     reads into created empty. An empty map means what a missing one does to
//     every test of it, so only the render that a nil map stops goes further:
//     no leaf is created and no value set is changed, so `required` and `fail`
//     still fail. What the created maps hold is set at deploy time: it is
//     unknown, and a finding that depends on it is not reported.

// valuesSource is one set of values a chart is rendered with: the values of a
// file of the chart (none for values.yaml alone), with missing maps created
// when complete is set.
type valuesSource struct {
	file     string
	values   map[string]interface{}
	complete bool
}

// ciValuesDirs and lintValuesPrefix name the files a chart's own CI renders it
// with: any YAML file under values/ci/, a file under ci/ whose name says it
// holds values (the chart-testing convention), and a lint values file at the
// chart's root.
var ciValuesDirs = []string{filepath.Join("values", "ci"), "ci"}

const lintValuesPrefix = "lint"

// ciValuesSources returns the CI and lint values files of the chart at dir,
// in fsys, the view it is read through, that parse as values, in a fixed
// order.
func ciValuesSources(fsys vfs.FS, dir string) []valuesSource {
	var names []string
	for _, sub := range ciValuesDirs {
		names = append(names, yamlFiles(fsys, dir, sub, func(name string) bool {
			return sub != "ci" || strings.Contains(strings.ToLower(name), "values")
		})...)
	}
	names = append(names, yamlFiles(fsys, dir, "", func(name string) bool {
		return strings.HasPrefix(strings.ToLower(name), lintValuesPrefix)
	})...)
	var sources []valuesSource
	for _, name := range names {
		data, err := fsys.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		vals, err := chartutil.ReadValues(data)
		if err != nil {
			continue
		}
		sources = append(sources, valuesSource{file: name, values: vals})
	}
	return sources
}

// yamlFiles returns, sorted, the paths from dir of the YAML files in its
// subdirectory sub whose name keep accepts.
func yamlFiles(fsys vfs.FS, dir, sub string, keep func(name string) bool) []string {
	entries, err := fsys.ReadDir(filepath.Join(dir, sub))
	if err != nil {
		return nil
	}
	var found []string
	for _, e := range entries {
		if !e.IsDir() && isYAMLName(e.Name()) && keep(e.Name()) {
			found = append(found, filepath.Join(sub, e.Name()))
		}
	}
	sort.Strings(found)
	return found
}

func isYAMLName(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == extYAML || ext == extYML
}

// valuesPath is a path of keys in a chart's values, from the root chart's.
type valuesPath []string

// completeParents creates in vals the maps source completes, as
// completeParents does, if it completes any.
func (s *valuesSource) completeParents(ch *chart.Chart, vals map[string]interface{}) ([]valuesPath, error) {
	if s == nil || !s.complete {
		return nil, nil
	}
	created := completeParents(ch, vals)
	if len(created) == 0 {
		// The same values rendered, or failed to, without completion.
		return nil, errNothingToComplete
	}
	return created, nil
}

// completeParents creates in vals, as empty maps, the maps missing on the
// paths the templates of ch and of its dependencies read below .Values, and
// returns their paths. A path stops at the first value that exists and is not
// a map: an existing value is never replaced.
func completeParents(ch *chart.Chart, vals map[string]interface{}) []valuesPath {
	coalesced, err := chartutil.CoalesceValues(ch, deepCopyValues(vals))
	if err != nil {
		return nil
	}
	var created []valuesPath
	seen := map[string]bool{}
	readChains(ch, nil, func(p valuesPath) {
		for _, c := range completeChain(vals, coalesced, p) {
			if key := strings.Join(c, "\x00"); !seen[key] {
				seen[key] = true
				created = append(created, c)
			}
		}
	})
	return created
}

// readChains calls read with the absolute path of each .Values field chain of
// the templates of ch, whose values are at scope, and of its dependencies.
func readChains(ch *chart.Chart, scope valuesPath, read func(valuesPath)) {
	for _, f := range ch.Templates {
		trees, ok := parseTemplates(f.Name, string(f.Data))
		if !ok {
			continue
		}
		for _, t := range trees {
			walkValueChains(t.Root, func(keys []string) { read(absoluteValuesPath(scope, keys)) })
		}
	}
	for _, dep := range ch.Dependencies() {
		for _, key := range dependencyKeys(ch, dep) {
			readChains(dep, append(append(valuesPath{}, scope...), key), read)
		}
	}
}

// absoluteValuesPath is where keys, read below .Values of a chart whose values
// are at scope, are in the root chart's values. Globals are shared from the
// root.
func absoluteValuesPath(scope valuesPath, keys []string) valuesPath {
	if len(keys) > 0 && keys[0] == chartutil.GlobalKey {
		return append(valuesPath{}, keys...)
	}
	return append(append(valuesPath{}, scope...), keys...)
}

// dependencyKeys returns the keys dep's values are under in parent's: its
// aliases, or its name.
func dependencyKeys(parent, dep *chart.Chart) []string {
	var keys []string
	if parent.Metadata != nil {
		for _, d := range parent.Metadata.Dependencies {
			if d != nil && d.Name == dep.Name() && d.Alias != "" {
				keys = append(keys, d.Alias)
			}
		}
	}
	if len(keys) == 0 {
		keys = []string{dep.Name()}
	}
	return keys
}

// walkValueChains calls chain with the keys after Values of each .Values or
// $.Values field chain under node.
func walkValueChains(node parse.Node, chain func([]string)) {
	walkPipes(node, func(p *parse.PipeNode) { argValueChains(p, chain) })
}

func argValueChains(node parse.Node, chain func([]string)) {
	switch n := node.(type) {
	case *parse.PipeNode:
		for _, c := range n.Cmds {
			for _, a := range c.Args {
				argValueChains(a, chain)
			}
		}
	case *parse.FieldNode:
		if len(n.Ident) >= 2 && n.Ident[0] == valuesField {
			chain(n.Ident[1:])
		}
	case *parse.VariableNode:
		if len(n.Ident) >= 3 && n.Ident[0] == "$" && n.Ident[1] == valuesField {
			chain(n.Ident[2:])
		}
	case *parse.ChainNode:
		argValueChains(n.Node, chain)
	}
}

// completeChain creates in vals, as an empty map, each missing parent of the
// leaf of p, and returns the paths it created. coalesced holds the values the
// chart renders with; where it has a value that is not a map, p stops.
func completeChain(vals, coalesced map[string]interface{}, p valuesPath) []valuesPath {
	var created []valuesPath
	user, known := vals, coalesced
	for i := 0; i < len(p)-1; i++ {
		key := p[i]
		if known != nil {
			if value, present := known[key]; present {
				m, isMap := value.(map[string]interface{})
				if !isMap {
					return created
				}
				known = m
				// An empty map in the values carries what is created below
				// it, and coalesces into the chart's.
				next, isMap := user[key].(map[string]interface{})
				if !isMap {
					if _, set := user[key]; set {
						return created
					}
					next = map[string]interface{}{}
					user[key] = next
				}
				user = next
				continue
			}
		}
		next, isMap := user[key].(map[string]interface{})
		if !isMap {
			next = map[string]interface{}{}
			user[key] = next
			created = append(created, append(valuesPath{}, p[:i+1]...))
		}
		user, known = next, nil
	}
	return created
}

func deepCopyValues(v map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(v))
	for k, x := range v {
		if m, ok := x.(map[string]interface{}); ok {
			out[k] = deepCopyValues(m)
		} else {
			out[k] = x
		}
	}
	return out
}

// templateScope returns where the values of the chart that renders the
// template Helm names name are, in the root chart's: the dependency names
// after each charts/ of its path.
func templateScope(name string) valuesPath {
	parts := strings.Split(path.Clean(name), "/")
	var scope valuesPath
	for i := 1; i+1 < len(parts); i++ {
		if parts[i] == dependenciesDirName {
			scope = append(scope, parts[i+1])
			i++
		} else if parts[i] == "templates" {
			break
		}
	}
	return scope
}
