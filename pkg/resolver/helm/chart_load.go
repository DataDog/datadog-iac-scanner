package helm

import (
	"bytes"
	"context"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/pkg/errors"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/ignore"
)

// loadChart loads the chart at dir from the scan FS, walked via the vfs and
// assembled with helm's in-memory loader. On the real disk the walk goes
// through a view confined to the scan's read root: a link is followed as helm's
// directory loader does, unless it leads out of that root.
func loadChart(ctx context.Context, fsys vfs.FS, dir string) (*chart.Chart, error) {
	return new(chartFiles).load(ctx, fsys, dir)
}

// chartFiles are the files of one chart, read once for every render of it:
// each load assembles a new chart from them, as a render changes its chart.
type chartFiles struct {
	files []*loader.BufferedFile
	err   error
	read  bool
	// view and dir are the chart's directory as confinedChartFS gives it.
	view vfs.FS
	dir  string
}

// confined returns the view of fsys the chart at dir is read through, and dir
// in it, made once.
func (c *chartFiles) confined(ctx context.Context, fsys vfs.FS, dir string) (view vfs.FS, chartDir string) {
	if c.view == nil {
		c.view, c.dir = confinedChartFS(ctx, fsys, dir)
	}
	return c.view, c.dir
}

// load loads the chart at dir as loadChart does, reading its files the first
// time only.
func (c *chartFiles) load(ctx context.Context, fsys vfs.FS, dir string) (*chart.Chart, error) {
	if !c.read {
		view, chartDir := c.confined(ctx, fsys, dir)
		c.files, c.err = readChartFiles(view, chartDir)
		c.read = true
	}
	if c.err != nil {
		return nil, c.err
	}
	ch, err := loader.LoadFiles(c.files)
	if err != nil {
		return ch, err
	}
	if dropped := dropNonTemplateFiles(ch); len(dropped) > 0 {
		contextLogger := logger.FromContext(ctx)
		contextLogger.Debug().Msgf("Not rendering non-template files of chart '%s': %s", dir, strings.Join(dropped, ", "))
	}
	// Order vendored dependencies before attaching local charts. Helm chooses
	// the first compatible chart for each alias, so attachment order matters.
	sortChartDependencies(ch)
	return ch, nil
}

// confinedChartFS returns the view of fsys the chart at dir is read through,
// and dir as it names the chart there. On the real disk the view is confined
// to the scan's read root.
func confinedChartFS(ctx context.Context, fsys vfs.FS, dir string) (view vfs.FS, chartDir string) {
	if !vfs.IsDisk(fsys) {
		return fsys, dir
	}
	// The walk compares each directory to those above it within dir, so dir
	// must name the chart itself, not "." or another relative spelling.
	dir = vfs.AbsOrClean(fsys, dir)
	root, _ := vfs.ReadRoot(ctx, fsys, dir)
	return vfs.Confined{Base: fsys, Within: vfs.ConfineTo(ctx, fsys, root), Dir: dir}, dir
}

// Helm renders every file under templates/, so a build or documentation file
// kept there without a .helmignore breaks the whole chart although no
// deployment ships it. Only those are dropped: a template may use any
// extension, and a partial (a name starting with "_") never renders on its own.
var (
	nonTemplateFileNames = map[string]struct{}{
		"build": {}, "build.bazel": {}, "workspace": {}, "workspace.bazel": {}, "module.bazel": {},
		"owners": {}, "owners_aliases": {}, "codeowners": {}, "makefile": {},
		"license": {}, "readme": {},
	}
	nonTemplateFileExts = map[string]struct{}{
		".bzl": {}, ".bazel": {}, ".md": {},
	}
)

func isNonTemplateFile(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if strings.HasPrefix(base, "_") {
		return false
	}
	if _, ok := nonTemplateFileNames[base]; ok {
		return true
	}
	_, ok := nonTemplateFileExts[filepath.Ext(base)]
	return ok
}

// dropNonTemplateFiles removes the non-template files of ch and of its
// dependencies, and returns their chart paths.
func dropNonTemplateFiles(ch *chart.Chart) []string {
	var dropped []string
	kept := ch.Templates[:0]
	for _, f := range ch.Templates {
		if isNonTemplateFile(f.Name) {
			dropped = append(dropped, f.Name)
			continue
		}
		kept = append(kept, f)
	}
	ch.Templates = kept
	for _, dep := range ch.Dependencies() {
		for _, name := range dropNonTemplateFiles(dep) {
			dropped = append(dropped, dependenciesDirName+"/"+dep.Name()+"/"+name)
		}
	}
	return dropped
}

// ArchiveChartIdentity returns the name and version a packaged chart declares.
// The name is the directory it renders under when the parent does not alias it
// (nginx-1.2.3.tgz renders under charts/nginx/). An alias in the parent's
// dependencies replaces that directory.
func ArchiveChartIdentity(data []byte) (name, version string, err error) {
	ch, err := loader.LoadArchive(bytes.NewReader(data))
	if err != nil {
		return "", "", err
	}
	version = ""
	if ch.Metadata != nil {
		version = ch.Metadata.Version
	}
	return ch.Name(), version, nil
}

// utf8bom mirrors loader's BOM handling for files read through the vfs.
var utf8bom = []byte{0xEF, 0xBB, 0xBF}

// readChartFiles mirrors loader.LoadDir over the scan FS: .helmignore rules,
// regular files only, each capped at helm's MaxDecompressedFileSize. The files
// are for loader.LoadFiles, the same in-memory entry point LoadDir feeds.
func readChartFiles(fsys vfs.FS, dir string) ([]*loader.BufferedFile, error) {
	rules := ignore.Empty()
	// Stat first so a missing .helmignore is not recorded as a missing file by
	// an in-memory FS (it would become a pointless escalation request).
	if _, err := fsys.Stat(filepath.Join(dir, ignore.HelmIgnore)); err == nil {
		data, err := fsys.ReadFile(filepath.Join(dir, ignore.HelmIgnore))
		if err != nil {
			return nil, errors.Wrapf(err, "error reading %s", ignore.HelmIgnore)
		}
		parsed, err := ignore.Parse(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		rules = parsed
	}
	rules.AddDefaults()

	files := make([]*loader.BufferedFile, 0)
	if err := walkChartFiles(fsys, rules, dir, "", &files); err != nil {
		return nil, err
	}
	return files, nil
}

// walkChartFiles recursively collects dir's files into out, keyed by their
// chart-root-relative slash path. A ReadDir miss is not an error: an absent
// optional subdirectory must not fail the whole render.
func walkChartFiles(fsys vfs.FS, rules *ignore.Rules, dir, rel string, out *[]*loader.BufferedFile) error {
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return errors.Wrapf(err, "error reading %s", rel)
	}
	for _, entry := range entries {
		entryRel := entry.Name()
		if rel != "" {
			entryRel = rel + "/" + entry.Name()
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return errors.Wrapf(infoErr, "error stating %s", entryRel)
		}
		if info.IsDir() {
			// Directory-based ignore rules skip the entire subtree.
			if rules.Ignore(entryRel, info) {
				continue
			}
			if err := walkChartFiles(fsys, rules, filepath.Join(dir, entry.Name()), entryRel, out); err != nil {
				return err
			}
			continue
		}
		if rules.Ignore(entryRel, info) {
			continue
		}
		if !info.Mode().IsRegular() {
			return errors.Errorf("cannot load irregular file %s as it has file mode type bits set", entryRel)
		}
		if info.Size() > loader.MaxDecompressedFileSize {
			return errors.Errorf("chart file %q is larger than the maximum file size %d", entry.Name(), loader.MaxDecompressedFileSize)
		}
		data, err := fsys.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return errors.Wrapf(err, "error reading %s", entryRel)
		}
		*out = append(*out, &loader.BufferedFile{
			Name: entryRel,
			Data: bytes.TrimPrefix(data, utf8bom),
		})
	}
	return nil
}
