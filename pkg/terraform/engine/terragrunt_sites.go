/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/terragrunt"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// isTerraformSource reports whether f is a file the module evaluation roots
// or strips: Terraform configuration, or a Terragrunt unit with a translation.
func isTerraformSource(f *model.FileMetadata) bool {
	return f != nil && (tfpath.IsConfig(f.FilePath) || f.TerragruntTranslation != nil)
}

// unitInputsByDir maps the directory of each Terragrunt unit to its inputs,
// which Terraform takes as TF_VAR_* there. It is nil without such a unit.
func unitInputsByDir(files model.FileMetadatas, repoPath string) map[string]map[string]cty.Value {
	var out map[string]map[string]cty.Value
	for _, f := range files {
		if f == nil || len(f.TerragruntInputs) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]map[string]cty.Value)
		}
		out[filepath.Dir(absPath(f.FilePath, repoPath))] = f.TerragruntInputs
	}
	return out
}

// unitModuleFiles maps each unit directory to the absolute paths of the
// Terraform files its unit copies into its module; nil without any.
func unitModuleFiles(files model.FileMetadatas, repoPath string) map[string][]string {
	var out map[string][]string
	for _, f := range files {
		if f == nil || f.TerragruntTranslation == nil || !copiesFiles(f.TerragruntTranslation) {
			continue
		}
		if out == nil {
			out = make(map[string][]string)
		}
		dir := filepath.Dir(absPath(f.FilePath, repoPath))
		var paths []string
		for _, p := range f.TerragruntTranslation.ModuleFiles {
			paths = append(paths, filepath.Join(dir, filepath.Base(p)))
		}
		out[dir] = paths
	}
	return out
}

func copiesFiles(t *model.TerragruntTranslation) bool {
	return len(t.ModuleFiles) > 0 || t.CopiesFiles
}

// unitCopy is a unit that copies files into the directory of the module it calls.
type unitCopy struct {
	dir, unit string
	t         *model.TerragruntTranslation
	// virtual is the file serving the unit's translation.
	virtual string
}

// unitCopies lists the units that copy files, with their translation file.
func unitCopies(files model.FileMetadatas, repoPath string, sites *unitSites) []unitCopy {
	var out []unitCopy
	for _, f := range files {
		if f == nil || f.TerragruntTranslation == nil || !copiesFiles(f.TerragruntTranslation) || sites == nil {
			continue
		}
		unit := absPath(f.FilePath, repoPath)
		for virtual, site := range sites.byFile {
			if site.unit == unit {
				out = append(out, unitCopy{dir: filepath.Dir(unit), unit: unit, t: f.TerragruntTranslation, virtual: virtual})
			}
		}
	}
	return out
}

// copyFilter is Terragrunt's filter of a unit, without its translation: a file
// Terragrunt never sees.
type copyFilter struct {
	terragrunt.CopyFilter
	translation string
}

func (f copyFilter) Copies(rel string) bool { return rel != f.translation && f.CopyFilter.Copies(rel) }

// unitViews are the working copies of the units that copy files.
type unitViews map[string]unitView

type unitView struct {
	unit, module string
	fsys         vfs.FS
}

// newUnitViews builds the working copy each unit reads its module through.
func newUnitViews(ctx context.Context, evaluator *tfeval.Evaluator, fsys vfs.FS, copies []unitCopy) unitViews {
	views := make(unitViews, len(copies))
	for _, u := range copies {
		module, ok := evaluator.UnitModuleDir(ctx, u.dir, u.t.Source, u.t.Version, u.virtual)
		if !ok {
			continue
		}
		filter := copyFilter{
			CopyFilter:  terragrunt.CopyFilter{Include: u.t.IncludeInCopy, Exclude: u.t.ExcludeFromCopy},
			translation: filepath.Base(u.virtual),
		}
		views[filepath.Clean(u.dir)] = unitView{
			unit: filepath.Clean(u.dir), module: filepath.Clean(module),
			fsys: vfs.NewWorkingCopy(fsys, module, u.dir, filter, u.dir),
		}
	}
	return views
}

// resolvedUnitViews returns the views of the units whose module resolves.
func resolvedUnitViews(ctx context.Context, fsys vfs.FS, resolver tfeval.RemoteResolver, copies []unitCopy) unitViews {
	if len(copies) == 0 {
		return nil
	}
	probe := tfeval.NewWithFS(fsys)
	if resolver != nil {
		probe.SetRemoteResolver(resolver)
	}
	return newUnitViews(ctx, probe, fsys, copies)
}

// servedUnitFiles keeps the files of the units whose module resolves: the
// others are scanned as their directory's own files, with the unit's inputs.
func servedUnitFiles(unitFiles map[string][]string, views unitViews) map[string][]string {
	for dir := range unitFiles {
		if _, ok := views[filepath.Clean(dir)]; !ok {
			delete(unitFiles, dir)
		}
	}
	return unitFiles
}

// unitModuleViews returns the working copy each unit reads its module through.
// Only the module directory and what lies under it get it, as Terragrunt copies
// the unit's files into the whole tree. A module elsewhere or a root does not.
func unitModuleViews(
	ctx context.Context, evaluator *tfeval.Evaluator, fsys vfs.FS, copies []unitCopy,
) tfeval.ModuleViews {
	return newUnitViews(ctx, evaluator, fsys, copies).moduleViews()
}

func (views unitViews) moduleViews() tfeval.ModuleViews {
	if len(views) == 0 {
		return nil
	}
	return func(rootDir, _, moduleDir string) vfs.FS {
		if v, ok := views[filepath.Clean(rootDir)]; ok && within(v.module, moduleDir) {
			return v.fsys
		}
		return nil
	}
}

// serves tells whether a unit's working copy serves the real file path in its
// module tree.
func (views unitViews) serves(path string) bool {
	path = filepath.Clean(path)
	for _, v := range views {
		if !within(v.unit, path) {
			continue
		}
		rel, err := filepath.Rel(v.unit, path)
		if err == nil && filepath.Clean(vfs.Source(v.fsys, filepath.Join(v.module, rel))) == path {
			return true
		}
	}
	return false
}

// within tells whether dir is root or lies under it.
func within(root, dir string) bool {
	rel, err := filepath.Rel(root, filepath.Clean(dir))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// unitOverrides returns the overrides the unit files copied into a module make
// to its blocks, which the module's own directory does not show.
func unitOverrides(ctx context.Context, evaluator *tfeval.Evaluator, copies []unitCopy, repoPath string) []unitOverride {
	var out []unitOverride
	for _, u := range copies {
		if !slices.ContainsFunc(u.t.ModuleFiles, tfpath.IsOverrideFile) {
			continue
		}
		rel, err := filepath.Rel(repoPath, u.unit)
		if err != nil {
			rel = u.unit
		}
		for _, config := range evaluator.UnitResourceOverrides(ctx, u.dir, u.t.Source, u.t.Version, u.virtual) {
			out = append(out, unitOverride{chain: filepath.ToSlash(rel), config: config})
		}
	}
	return out
}

// unitSite is a translation served as a virtual file, and the unit it stands for.
type unitSite struct {
	unit  string
	table model.LineTable
}

// unitSites maps the virtual files of Terragrunt translations back to the real
// files they were written from. A nil *unitSites maps nothing.
type unitSites struct {
	repoPath string
	byFile   map[string]*unitSite
	// served tells whether a unit's working copy serves a real file; nil if none.
	served func(path string) bool
	// servedFiles holds the IDs of served files whose resources a module instantiated.
	servedFiles map[string]bool
}

// overlayTranslations serves each translation of files as a virtual file in
// the directory of its unit, over fsys. Without translation it returns fsys
// and no sites. A translation that conflicts with an existing path is dropped.
func overlayTranslations(
	ctx context.Context, files model.FileMetadatas, repoPath string, fsys vfs.FS,
) (vfs.FS, *unitSites) {
	var contents map[string][]byte
	var sites *unitSites
	for _, f := range files {
		if f == nil || f.TerragruntTranslation == nil {
			continue
		}
		if fsys == nil {
			fsys = vfs.Default()
		}
		if sites == nil {
			contents = make(map[string][]byte)
			sites = &unitSites{repoPath: repoPath, byFile: make(map[string]*unitSite)}
		}
		t := f.TerragruntTranslation
		unit := absPath(f.FilePath, repoPath)
		virtual := filepath.Join(filepath.Dir(unit), freeFileName(fsys, filepath.Dir(unit), t.FileName))
		contents[virtual] = []byte(t.Text)
		sites.byFile[absPath(virtual, repoPath)] = &unitSite{unit: unit, table: t.Lines}
	}
	if sites == nil {
		return fsys, nil
	}
	overlay, err := vfs.NewOverlay(fsys, contents)
	var conflicts *vfs.ConflictError
	if errors.As(err, &conflicts) {
		log := logger.FromContext(ctx)
		for _, c := range conflicts.Conflicts {
			log.Info().Msgf("terragrunt: translation %s skipped: %s", c.Path, c.Reason)
			delete(contents, c.Path)
			delete(sites.byFile, absPath(c.Path, repoPath))
		}
		overlay, err = vfs.NewOverlay(fsys, contents)
	}
	if err != nil || len(contents) == 0 {
		return fsys, nil
	}
	return overlay, sites
}

// freeFileName returns name, or a variant of it no file of dir already uses.
func freeFileName(fsys vfs.FS, dir, name string) string {
	candidate := name
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		if _, err := fsys.Stat(filepath.Join(dir, candidate)); err != nil {
			return candidate
		}
		candidate = fmt.Sprintf("%s_%d%s", stem, i, ext)
	}
}

func (s *unitSites) lookup(file string) *unitSite {
	if s == nil || file == "" {
		return nil
	}
	return s.byFile[absPath(file, s.repoPath)]
}

// real returns the real location holding a virtual line: the item that set the
// argument written there, else the unit's terraform.source anchor.
func (u *unitSite) real(line int) model.SourceLocation {
	if m, ok := u.table.LookupOrAnchor(line); ok {
		return m.Real
	}
	return model.SourceLocation{Filename: u.unit, LineStart: line, LineEnd: line}
}

func (s *unitSites) file(r model.SourceLocation, u *unitSite) string {
	if r.Filename == "" {
		return u.unit
	}
	return absPath(r.Filename, s.repoPath)
}

// callRange maps a call site read from the evaluator to where it is written
// (absolute file): a call of a translation points at the unit's
// terraform.source attribute.
func (s *unitSites) callRange(site *tfeval.CallSite) model.SourceLocation {
	u := s.lookup(site.CalledFrom)
	if u == nil {
		return model.SourceLocation{
			Filename: site.CalledFrom, LineStart: site.CalledLine, LineEnd: site.CalledEndLine,
			ColumnStart: site.CalledColumn, ColumnEnd: site.CalledEndColumn,
		}
	}
	rng := u.real(site.CalledLine)
	rng.Filename = s.file(rng, u)
	return rng
}

// callFile is the file that holds a module call: the unit file when the call
// is a translation, else the file the call is written in.
func (s *unitSites) callFile(site *tfeval.CallSite) string {
	if u := s.lookup(site.CalledFrom); u != nil {
		return u.unit
	}
	return site.CalledFrom
}

// attributeLocation is the location of a module call argument, in the file
// that sets it when the call is a translation.
func (s *unitSites) attributeLocation(attr *hclsyntax.Attribute, filename string) model.SourceLocation {
	if u := s.lookup(attr.SrcRange.Filename); u != nil {
		rng := u.real(attr.SrcRange.Start.Line)
		return declarationLocation(s.file(rng, u), rng.LineStart, rng.LineEnd,
			rng.ColumnStart, rng.ColumnEnd, s.repoPath)
	}
	return model.SourceLocation{
		Filename:    filename,
		LineStart:   attr.SrcRange.Start.Line,
		LineEnd:     attr.SrcRange.End.Line,
		ColumnStart: attr.SrcRange.Start.Column,
		ColumnEnd:   attr.SrcRange.End.Column,
	}
}

// markServing records which real files the unit working copies serve.
func (s *unitSites) markServing(views unitViews) {
	if s != nil && len(views) > 0 {
		s.served = views.serves
	}
}

// markInstantiated records the served files whose resources a module call
// instantiated: like a local module's directory, they are no standalone root.
func (s *unitSites) markInstantiated(resources []tfeval.ResolvedResource, byAbsPath map[string]*model.FileMetadata, repoPath string) {
	if s == nil || s.served == nil {
		return
	}
	for i := range resources {
		r := &resources[i]
		if r.ModuleAddress == "" || r.DefinedIn == "" {
			continue
		}
		path := absPath(r.DefinedIn, repoPath)
		if fm := byAbsPath[path]; fm != nil && s.served(path) {
			if s.servedFiles == nil {
				s.servedFiles = make(map[string]bool)
			}
			s.servedFiles[fm.ID] = true
		}
	}
}

func (s *unitSites) calledFiles() map[string]bool {
	if s == nil {
		return nil
	}
	return s.servedFiles
}
