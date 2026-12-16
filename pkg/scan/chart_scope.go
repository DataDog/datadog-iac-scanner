package scan

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Bounds on reading a packaged dependency, which comes from the scanned repository.
const (
	maxArchiveMembers    = 10000
	maxArchiveReadBytes  = 64 << 20
	packagedChartArchive = ".tgz"
)

// chartOutOfScope reports a chart none of whose files the global path filters keep, so that
// a render failure counts when any file of the chart is reported.
func (c *Client) chartOutOfScope() func(root string) bool {
	if c.outOfScope == nil {
		return nil
	}
	files := c.walkInventory
	if c.inMemory {
		files = c.inMemoryPaths
	}
	return func(root string) bool {
		var under []string
		for _, f := range files {
			if isUnder(f, root) {
				under = append(under, f)
			}
		}
		groups := make([][]string, 0, len(under))
		for _, f := range under {
			groups = append(groups, []string{f})
		}
		if !c.inMemory {
			groups = append(groups, packagedDependencies(root, under)...)
		}
		for _, paths := range groups {
			if !c.outOfScope(paths...) {
				return false
			}
		}
		// A chart with no listed file, such as a gitignored one, is judged by its root.
		return len(groups) > 0 || c.outOfScope(root)
	}
}

// packagedDependencies lists the packaged charts in the charts folder of root and of the charts
// files lists under it: each archive, and each file in it at the path it renders at, with its
// archive. The walk leaves archives out: no parser reads them.
func packagedDependencies(root string, files []string) [][]string {
	dirs := []string{root}
	for _, f := range files {
		if filepath.Base(f) == "Chart.yaml" && filepath.Dir(f) != filepath.Clean(root) {
			dirs = append(dirs, filepath.Dir(f))
		}
	}
	var groups [][]string
	for _, dir := range dirs {
		chartsDir := filepath.Join(dir, "charts")
		entries, err := os.ReadDir(chartsDir)
		if err != nil {
			continue
		}
		var names map[string][]string
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), packagedChartArchive) {
				continue
			}
			if names == nil {
				names = dependencyNames(dir)
			}
			archive := filepath.Join(chartsDir, e.Name())
			groups = append(groups, []string{archive})
			for _, member := range archiveMembers(archive, chartsDir, names) {
				groups = append(groups, []string{member, archive})
			}
		}
	}
	return groups
}

// dependencyNames maps each dependency the chart at dir declares to the names it renders as:
// its aliases, or its name.
func dependencyNames(dir string) map[string][]string {
	names := map[string][]string{}
	for _, file := range []string{"Chart.yaml", "requirements.yaml"} {
		data, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // a file of the scanned repository
		if err != nil {
			continue
		}
		var declared struct {
			Dependencies []struct {
				Name  string `yaml:"name"`
				Alias string `yaml:"alias"`
			} `yaml:"dependencies"`
		}
		if yaml.Unmarshal(data, &declared) != nil {
			continue
		}
		for _, d := range declared.Dependencies {
			names[d.Name] = append(names[d.Name], cmp.Or(d.Alias, d.Name))
		}
	}
	return names
}

// archiveMembers lists the files of a packaged chart at the paths they render at, under
// chartsDir: the archive's top folder, its chart, is replaced by the names it renders as.
func archiveMembers(archive, chartsDir string, names map[string][]string) []string {
	f, err := os.Open(archive) //nolint:gosec // a file of the scanned repository
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(io.LimitReader(gz, maxArchiveReadBytes))
	var members []string
	for len(members) < maxArchiveMembers {
		hdr, err := tr.Next()
		if err != nil {
			// The end of the archive, or a truncated or oversized one: keep what was read.
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(hdr.Name)
		if path.IsAbs(name) || strings.HasPrefix(name+"/", "../") {
			continue
		}
		top, rest, _ := strings.Cut(name, "/")
		renderedAs := names[top]
		if len(renderedAs) == 0 {
			renderedAs = []string{top}
		}
		for _, n := range renderedAs {
			members = append(members, filepath.Join(chartsDir, n, filepath.FromSlash(rest)))
		}
	}
	return members
}
