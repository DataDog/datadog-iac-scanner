/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package facts

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"strings"
	"sync"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"

	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// registry is the host of the provider addresses the scanner knows.
const registry = "registry.terraform.io/"

// lastMinor is a minor version above any release, so that M.lastMinor.0
// stands for the last release of major M.
const lastMinor = 1 << 30

// Versions holds the major version of each provider a root module constrains,
// by provider address ("registry.terraform.io/hashicorp/aws"); 0 is unknown.
// The key "*" holds the major of every provider it does not list, when
// Select cannot decide any.
type Versions map[string]int

// everyProvider is the key of Versions for every provider.
const everyProvider = "*"

// Major returns the major version of the provider at address: the one Select
// found, or, for a provider the module does not constrain, the major of the
// embedded schema, since Terraform installs its newest release.
func (v Versions) Major(address string) int {
	if m, ok := v[address]; ok {
		return m
	}
	if m, ok := v[everyProvider]; ok {
		return m
	}
	return embeddedMajor(address)
}

// Select returns the versions of the providers of the root module in dir, as
// Terraform chooses them, for the whole configuration: the constraints are
// the required_providers of the root and of every module it calls, directly
// or not, and the deprecated version argument of their provider blocks, with
// override files merged as Terraform merges them. A provider the lock file records has its version when the
// constraints admit it, and 0 when they do not, since terraform init then
// refuses the lock file. Any other provider has the newest major, no newer
// than the embedded schema's, that its constraints admit. A constraint that
// admits none, or that does not parse, gives 0, and so does every provider
// the lock file does not record when a module call cannot be read, from a
// registry or a directory that does not exist, since that module may
// constrain it, or when Terraform refuses a module's required_providers. A lock file that does not parse gives 0 for every provider.
func Select(ctx context.Context, fsys vfs.FS, dir string) Versions {
	locked, ok := lockedVersions(fsys, dir)
	if !ok {
		return Versions{everyProvider: 0}
	}
	constraints := map[string][]string{}
	out := Versions{}
	if moduleConstraints(ctx, fsys, dir, constraints, map[string]bool{}) {
		for address, cs := range constraints {
			out[address] = newestAdmitted(address, cs)
		}
	} else {
		out[everyProvider] = 0
	}
	for address, v := range locked {
		out[address] = v.Segments()[0]
		if cs := constraints[address]; len(cs) > 0 {
			if c, err := version.NewConstraint(strings.Join(cs, ",")); err != nil || !c.Check(v) {
				out[address] = 0
			}
		}
	}
	return out
}

// lockedVersions returns the version the lock file of dir records for each
// provider, none when there is no lock file, and false when it does not parse
// or records a version that does not, which terraform init refuses.
func lockedVersions(fsys vfs.FS, dir string) (map[string]*version.Version, bool) {
	out := map[string]*version.Version{}
	src, err := fsys.ReadFile(path.Join(dir, ".terraform.lock.hcl"))
	if err != nil {
		return out, true
	}
	f, diags := hclsyntax.ParseConfig(src, ".terraform.lock.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		return nil, false
	}
	content, diags := f.Body.Content(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "provider", LabelNames: []string{"source"}}}})
	if diags.HasErrors() {
		return nil, false
	}
	for _, b := range content.Blocks {
		attrs, _ := b.Body.JustAttributes()
		a, ok := attrs["version"]
		if !ok {
			return nil, false
		}
		val, _ := a.Expr.Value(nil)
		v, err := version.NewVersion(stringOf(val))
		if err != nil {
			return nil, false
		}
		out[strings.ToLower(b.Labels[0])] = v
	}
	return out, true
}

// newestAdmitted is the newest major of the provider at address, no newer
// than the embedded schema's, that every constraint of cs admits, 0 for none
// or for a constraint that does not parse.
func newestAdmitted(address string, cs []string) int {
	c, err := version.NewConstraint(strings.Join(cs, ","))
	if err != nil {
		return 0
	}
	// A major is admitted when its first release, a last one or a version the
	// constraints name is.
	newest, out := embeddedMajor(address), 0
	probes := named(cs)
	for m := 1; m <= newest; m++ {
		probes = append(probes, version.Must(version.NewVersion(fmt.Sprintf("%d.0.0", m))),
			version.Must(version.NewVersion(fmt.Sprintf("%d.%d.0", m, lastMinor))))
	}
	for _, v := range probes {
		if m := v.Segments()[0]; m <= newest && m > out && c.Check(v) {
			out = m
		}
	}
	return out
}

// moduleConstraints adds the constraints of the module in dir and of the
// modules it calls to constraints, by provider address, and reports whether
// it could read each module call and Terraform accepts each module. seen
// holds the directories read already. It reads what each directory says of
// its providers through the module cache of ctx, when it has one (WithModules).
func moduleConstraints(ctx context.Context, fsys vfs.FS, dir string, constraints map[string][]string, seen map[string]bool) bool {
	if seen[dir] {
		return true
	}
	seen[dir] = true
	s := summaryOf(ctx, fsys, dir)
	if s.unreadable {
		return false
	}
	read := s.read
	for _, call := range s.calls {
		if !call.local {
			read = false
			continue
		}
		read = moduleConstraints(ctx, fsys, call.dir, constraints, seen) && read
	}
	for _, c := range s.constraints {
		constraints[c.address] = append(constraints[c.address], c.constraint)
	}
	return read
}

// summary is what the files of a module directory say of its providers and
// of the modules it calls, which moduleConstraints reads.
type summary struct {
	// unreadable is true when the files of the directory cannot be listed.
	unreadable bool
	// read is false when Terraform refuses a file of the directory.
	read bool
	// calls are the module calls of its files, in their order.
	calls []moduleCall
	// constraints are the directory's own, in the order addTo gives them.
	constraints []constraint
}

// moduleCall is a module call of a summary: the directory of its source, when
// local is true, and otherwise a source that is not a local directory, or
// one that could not be resolved.
type moduleCall struct {
	dir   string
	local bool
}

type constraint struct{ address, constraint string }

// summarize reads the summary of the module directory dir.
func summarize(ctx context.Context, fsys vfs.FS, dir string) *summary {
	files, err := tfmodules.SelectedConfigPaths(fsys, dir, nil)
	if err != nil {
		return &summary{unreadable: true}
	}
	s := &summary{read: true}
	m := module{required: map[string]requirement{}, versions: map[providerBlock]string{}}
	for _, file := range tfpath.OrderOverrideLast(files, func(f string) string { return f }) {
		f := parseFile(fsys, file)
		if !m.add(f, tfpath.IsOverrideFile(file)) {
			s.read = false
		}
		for _, mb := range blocks(f, hcl.BlockHeaderSchema{Type: "module", LabelNames: []string{"name"}}) {
			attrs, _ := mb.Body.JustAttributes()
			source := ""
			if a, ok := attrs["source"]; ok {
				v, _ := a.Expr.Value(nil)
				source = stringOf(v)
			}
			child, local, err := tfmodules.LocalModuleDirWithContext(ctx, fsys, dir, source)
			s.calls = append(s.calls, moduleCall{dir: child, local: local && err == nil})
		}
	}
	m.addTo(func(address, c string) { s.constraints = append(s.constraints, constraint{address, c}) })
	return s
}

// modules holds the summary of each module directory a scan read, by the
// view it was read through and its path.
type modules struct{ m sync.Map } // string -> *cachedSummary

// cachedSummary is the summary of a directory, read once: the roots of a scan
// start together, and the first to reach a module they share reads it while
// the others wait for it.
type cachedSummary struct {
	once sync.Once
	s    *summary
}

// WithModules returns ctx with a module cache: Select then reads what the
// files of each module directory say of its providers once, for all the root
// modules of a scan that call it. The files must not change while ctx is in
// use.
func WithModules(ctx context.Context) context.Context {
	return context.WithValue(ctx, modulesKey{}, &modules{})
}

// modulesKey is the key of the module cache of a context.
type modulesKey struct{}

// summaryOf is the summary of dir, read through fsys, from the module cache
// of ctx when it has one.
func summaryOf(ctx context.Context, fsys vfs.FS, dir string) *summary {
	cache, _ := ctx.Value(modulesKey{}).(*modules)
	if cache == nil {
		return summarize(ctx, fsys, dir)
	}
	v, _ := cache.m.LoadOrStore(vfs.ViewID(fsys)+"\x00"+dir, &cachedSummary{})
	c := v.(*cachedSummary)
	c.once.Do(func() { c.s = summarize(ctx, fsys, dir) })
	return c.s
}

// parseFile parses a configuration file, nil when it cannot be read or
// declares none of the blocks a module's providers are read from (see
// declaresBlocks).
func parseFile(fsys vfs.FS, file string) *hcl.File {
	src, err := fsys.ReadFile(file)
	if err != nil {
		return nil
	}
	var f *hcl.File
	switch {
	case tfpath.IsJSONConfig(file):
		f, _ = hcljson.Parse(src, file)
	case declaresBlocks(src):
		f, _ = hclsyntax.ParseConfig(src, file, hcl.InitialPos)
	}
	return f
}

// providerBlocks are the types of the top-level blocks moduleConstraints reads.
var providerBlocks = [][]byte{[]byte("terraform"), []byte("provider"), []byte("module")}

// declaresBlocks reports whether src, of native syntax, may declare a block
// of providerBlocks. A block names its type as written, so a file without
// any of the words declares none. A JSON key may escape it.
func declaresBlocks(src []byte) bool {
	for _, b := range providerBlocks {
		if bytes.Contains(src, b) {
			return true
		}
	}
	return false
}

// module is what the files of a module say of its providers.
type module struct {
	// required are the entries of required_providers, by local name.
	required map[string]requirement
	// versions are the version arguments of provider blocks.
	versions map[providerBlock]string
	// primary is set once a primary file has a required_providers block.
	primary bool
}

type requirement struct{ source, version string }

// providerBlock is a provider block by its local name and alias.
type providerBlock struct{ name, alias string }

// add merges what f says of the module's providers into m, as Terraform
// merges a file into its module: an override file's required_providers entry
// replaces the module's entry for its local name, and the version of an
// override's provider block replaces the original's. It returns false when
// Terraform refuses the file: a second required_providers block in the
// primary files of a module.
func (m *module) add(f *hcl.File, override bool) bool {
	for _, tb := range blocks(f, hcl.BlockHeaderSchema{Type: "terraform"}) {
		content, _, _ := tb.Body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "required_providers"}}})
		for _, rp := range content.Blocks {
			if !override && m.primary {
				return false
			}
			m.primary = m.primary || !override
			attrs, _ := rp.Body.JustAttributes()
			for name, a := range attrs {
				m.required[name] = requiredEntry(a)
			}
		}
	}
	for _, pb := range blocks(f, hcl.BlockHeaderSchema{Type: "provider", LabelNames: []string{"name"}}) {
		content, _, _ := pb.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "alias"}, {Name: "version"}}})
		key := providerBlock{name: pb.Labels[0]}
		if a, ok := content.Attributes["alias"]; ok {
			v, _ := a.Expr.Value(nil)
			key.alias = stringOf(v)
		}
		if a, ok := content.Attributes["version"]; ok {
			v, _ := a.Expr.Value(nil)
			m.versions[key] = stringOf(v)
		}
	}
	return true
}

// requiredEntry reads an entry of required_providers: an object with a source
// and a version, or the version string of older Terraform.
func requiredEntry(a *hcl.Attribute) requirement {
	v, _ := a.Expr.Value(nil)
	if !v.IsKnown() || v.IsNull() || !v.Type().IsObjectType() {
		return requirement{version: stringOf(v)}
	}
	var r requirement
	if v.Type().HasAttribute("source") {
		r.source = stringOf(v.GetAttr("source"))
	}
	if v.Type().HasAttribute("version") {
		r.version = stringOf(v.GetAttr("version"))
	}
	return r
}

// addTo gives the constraints of m to addConstraint, by provider address: a
// local name required_providers gives no source is the hashicorp provider of
// that name. The version argument of a provider block is a constraint too,
// which Terraform still honors, with a deprecation warning.
func (m *module) addTo(addConstraint func(address, constraint string)) {
	add := func(name, constraint string) {
		if constraint == "" {
			return
		}
		address := m.required[name].source
		if address == "" {
			address = "hashicorp/" + name
		}
		address = strings.ToLower(address)
		if strings.Count(address, "/") == 1 {
			address = registry + address
		}
		addConstraint(address, constraint)
	}
	for name, r := range m.required {
		add(name, r.version)
	}
	for p, v := range m.versions {
		add(p.name, v)
	}
}

// named returns the versions the constraints cs name, as in "~> 5.2.0".
func named(cs []string) []*version.Version {
	var out []*version.Version
	for _, c := range cs {
		for _, part := range strings.Split(c, ",") {
			if v, err := version.NewVersion(strings.TrimLeft(strings.TrimSpace(part), "=!<>~ ")); err == nil {
				out = append(out, v)
			}
		}
	}
	return out
}

// blocks returns the top-level blocks of f of the given header.
func blocks(f *hcl.File, header hcl.BlockHeaderSchema) hcl.Blocks {
	if f == nil || f.Body == nil {
		return nil
	}
	content, _, _ := f.Body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{header}})
	return content.Blocks
}

// embeddedMajor is the major of the embedded schema of the provider at
// address, 0 for a provider with none.
func embeddedMajor(address string) int {
	return major(schema.ProviderVersion(strings.TrimPrefix(address, registry)))
}

// major is the major of a version, 0 when it does not parse.
func major(v string) int {
	parsed, err := version.NewVersion(v)
	if err != nil {
		return 0
	}
	return parsed.Segments()[0]
}

// stringOf is the string v holds, "" for any other value.
func stringOf(v cty.Value) string {
	if !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return ""
	}
	return v.AsString()
}
