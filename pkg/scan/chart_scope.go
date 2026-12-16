package scan

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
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
		if !c.inMemory {
			under = append(under, packagedDependencies(root, under)...)
		}
		for _, f := range under {
			if !c.outOfScope(f) {
				return false
			}
		}
		// A chart with no listed file, such as a gitignored one, is judged by its root.
		return len(under) > 0 || c.outOfScope(root)
	}
}

// packagedDependencies lists the packaged charts in the charts folder of root and of the charts
// files lists under it, with the paths their files render at. The walk leaves archives out: no
// parser reads them.
func packagedDependencies(root string, files []string) []string {
	dirs := []string{root}
	for _, f := range files {
		if filepath.Base(f) == "Chart.yaml" && filepath.Dir(f) != filepath.Clean(root) {
			dirs = append(dirs, filepath.Dir(f))
		}
	}
	var paths []string
	for _, dir := range dirs {
		chartsDir := filepath.Join(dir, "charts")
		entries, err := os.ReadDir(chartsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), packagedChartArchive) {
				continue
			}
			archive := filepath.Join(chartsDir, e.Name())
			paths = append(paths, archive)
			paths = append(paths, archiveMembers(archive, chartsDir)...)
		}
	}
	return paths
}

// archiveMembers lists the files of a packaged chart at the paths they render at, under
// chartsDir. A member is named by its path in the archive, whose top folder is the chart.
func archiveMembers(archive, chartsDir string) []string {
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
		members = append(members, filepath.Join(chartsDir, filepath.FromSlash(name)))
	}
	return members
}
