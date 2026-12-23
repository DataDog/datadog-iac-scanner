package kustomize

import (
	"io/fs"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// chartFS is what the Helm renderer reads the chart in dir through: the
// adapter's view of the repository, which serves only what lies inside the
// confinement root once links are resolved, and only regular files within the
// size budgets. A chart cannot read outside the repository, nor around the
// budgets, through a link.
func (a *adapter) chartFS(dir string) vfs.FS {
	return vfs.Confined{Base: a.fsys, Within: chartConfinement{a: a}, Dir: dir}
}

// chartConfinement confines the reads of a chart as the adapter does its own.
type chartConfinement struct{ a *adapter }

var _ vfs.Confinement = chartConfinement{}

func (c chartConfinement) Resolve(name string) (lookup, canonical string, ok bool) {
	return c.a.resolveBoth(name)
}

func (c chartConfinement) Stat(name string) (lookup, canonical string, info fs.FileInfo, ok bool) {
	return c.a.statAt(name)
}

func (c chartConfinement) Read(lookup, canonical string) ([]byte, error) {
	return c.a.loadForPlan(canonical, lookup)
}

func (c chartConfinement) Err() error {
	if c.a.ctx != nil {
		return c.a.ctx.Err()
	}
	return nil
}
