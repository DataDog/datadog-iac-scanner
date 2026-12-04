/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package terragrunt translates a Terragrunt unit (terragrunt.hcl) into the
// Terraform it means: a module call with the unit's source and values. Nothing
// is executed and no environment is read: values are evaluated statically and
// whatever cannot be known becomes partial.UnknownPlaceholder.
package terragrunt

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/hclexpr"
	"github.com/DataDog/datadog-iac-scanner/pkg/logger"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/functions"
	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/partial"
	"github.com/DataDog/datadog-iac-scanner/pkg/tfpath"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	ctyconvert "github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
)

const (
	// VirtualFileName is the name of the translation, a virtual file in the
	// unit's directory.
	VirtualFileName = "terragrunt.generated.tf"
	// ModuleName is the name of the module block of a translation.
	ModuleName = "terragrunt"
)

// reservedArguments cannot be input names: Terraform uses them as meta-arguments.
var reservedArguments = map[string]bool{
	"source": true, "version": true, "count": true, "for_each": true,
	"providers": true, "depends_on": true, "lifecycle": true, "locals": true,
}

// Translate translates the unit file at path, whose content is src. fsys and
// repoRoot are used to read what the unit's directory and its local module
// provide (tfvars files); nothing outside repoRoot is read. An empty repoRoot
// confines reads to the unit's directory.
//
// It returns a nil translation, without error, for a unit that cannot be
// translated: no terraform.source, an unknown source, an unknown input name, or unknown inputs as a
// whole. A syntax error in src is returned as an error.
func Translate(ctx context.Context, fsys vfs.FS, repoRoot, path string, src []byte) (*model.TerragruntTranslation, error) {
	if fsys == nil {
		fsys = vfs.DiskFS{}
	}
	body, diags := parseBody(src, path)
	if diags.HasErrors() {
		return nil, diags
	}
	if body == nil {
		return nil, nil
	}
	t := newTranslator(ctx, fsys, repoRoot, path)
	return t.translate(body)
}

// parseBody parses src as native HCL; the body is nil when it is not one.
func parseBody(src []byte, path string) (*hclsyntax.Body, hcl.Diagnostics) {
	file, diags := hclsyntax.ParseConfig(src, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, diags
	}
	body, _ := file.Body.(*hclsyntax.Body)
	return body, nil
}

type translator struct {
	ctx      context.Context
	fsys     vfs.FS
	path     string
	unitDir  string
	root     string
	evalCtx  *hcl.EvalContext
	skipping func(format string, args ...any)
}

func newTranslator(ctx context.Context, fsys vfs.FS, repoRoot, path string) *translator {
	unitDir := filepath.Dir(path)
	absUnit := vfs.AbsOrClean(fsys, unitDir)
	root := absUnit
	if repoRoot != "" {
		root = vfs.AbsOrClean(fsys, repoRoot)
	}
	log := logger.FromContext(ctx)
	return &translator{
		ctx:     ctx,
		fsys:    fsys,
		path:    path,
		unitDir: unitDir,
		root:    root,
		evalCtx: &hcl.EvalContext{Functions: evalFunctions(absUnit, root, fsys)},
		skipping: func(format string, args ...any) {
			log.Info().Msgf("terragrunt: "+format, args...)
		},
	}
}

// unknownFunctions are the functions whose value this step cannot know:
// Terragrunt's own, which are not evaluated yet, and the one Terraform
// function that reads the scanning host. try() and can() must not recover from
// them.
var unknownFunctions = []string{
	"get_env", "run_cmd", "sops_decrypt_file", "get_platform", "get_working_dir",
	"get_aws_account_id", "get_aws_account_alias", "get_aws_caller_identity_arn", "get_aws_caller_identity_user_id",
	"find_in_parent_folders", "read_terragrunt_config", "read_tfvars_file",
	"get_terragrunt_dir", "get_original_terragrunt_dir", "get_parent_terragrunt_dir",
	"get_repo_root", "get_path_from_repo_root", "get_path_to_repo_root",
	"path_relative_to_include", "path_relative_from_include",
	"get_terraform_command", "get_terraform_cli_args", "get_default_retryable_errors",
	"get_terraform_commands_that_need_vars", "get_terraform_commands_that_need_locking",
	"get_terraform_commands_that_need_input", "get_terraform_commands_that_need_parallelism",
	"mark_as_read", "mark_glob_as_read", "get_terragrunt_source_cli_flag",
	"constraint_check", "base64gzip_compat", "deep_merge",
	"pathexpand",
}

var unknownFunc = function.New(&function.Spec{
	VarParam: &function.Parameter{
		Name: "args", Type: cty.DynamicPseudoType,
		AllowNull: true, AllowUnknown: true, AllowDynamicType: true, AllowMarked: true,
	},
	Type: function.StaticReturnType(cty.DynamicPseudoType),
	Impl: func([]cty.Value, cty.Type) (cty.Value, error) { return cty.DynamicVal, nil },
})

func evalFunctions(baseDir, root string, fsys vfs.FS) map[string]function.Function {
	funcs := functions.EvalFuncsWithRoot(baseDir, root, fsys)
	for _, name := range unknownFunctions {
		funcs[name] = unknownFunc
	}
	return funcs
}

// argument is one module argument and the item that sets it.
type argument struct {
	value cty.Value
	real  model.SourceLocation
}

func (t *translator) translate(body *hclsyntax.Body) (*model.TerragruntTranslation, error) {
	source, sourceRange, ok := t.source(body)
	if !ok {
		return nil, nil
	}
	args, ok := t.inputs(body)
	if !ok {
		return nil, nil
	}
	for name, a := range t.varFileValues(source) {
		args[name] = a
	}
	return render(source, sourceRange, args), nil
}

// mayBeUnknown accepts the roots this step does not evaluate; any other
// unresolved reference (var.*) is an error that try() recovers from.
func mayBeUnknown(t hcl.Traversal) bool {
	switch t.RootName() {
	case "local", "include", "dependency", "feature":
		return true
	}
	return false
}

// source evaluates terraform.source.
func (t *translator) source(body *hclsyntax.Body) (string, model.SourceLocation, bool) {
	for _, block := range body.Blocks {
		if block.Type != "terraform" {
			continue
		}
		attr, has := block.Body.Attributes["source"]
		if !has {
			continue
		}
		val, diags := attr.Expr.Value(partial.UnknownRefsContext(attr.Expr, t.evalCtx, mayBeUnknown))
		val, _ = val.UnmarkDeep()
		if diags.HasErrors() || !val.IsWhollyKnown() || val.IsNull() || val.Type() != cty.String || val.AsString() == "" {
			t.skipping("%s: terraform.source is not known, unit skipped", t.path)
			return "", model.SourceLocation{}, false
		}
		return val.AsString(), toRange(attr.SrcRange), true
	}
	t.skipping("%s: no terraform.source, unit skipped", t.path)
	return "", model.SourceLocation{}, false
}

// inputs evaluates the inputs attribute into per-name arguments.
func (t *translator) inputs(body *hclsyntax.Body) (map[string]argument, bool) {
	args := map[string]argument{}
	attr, has := body.Attributes["inputs"]
	if !has {
		return args, true
	}
	if obj, isObj := hclexpr.Unwrap(attr.Expr).(*hclsyntax.ObjectConsExpr); isObj {
		for _, item := range obj.Items {
			name, ok := t.keyName(item.KeyExpr)
			if !ok {
				t.skipping("%s: an input name is not known, unit skipped", t.path)
				return nil, false
			}
			args[name] = argument{
				value: evalPartial(item.ValueExpr, t.evalCtx),
				real:  toRange(hcl.RangeBetween(item.KeyExpr.Range(), item.ValueExpr.Range())),
			}
		}
		return args, true
	}
	val, diags := attr.Expr.Value(partial.UnknownRefsContext(attr.Expr, t.evalCtx, mayBeUnknown))
	val, _ = val.UnmarkDeep()
	isMap := val.Type().IsObjectType() || val.Type().IsMapType()
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() || !isMap {
		t.skipping("%s: inputs is not known, unit skipped", t.path)
		return nil, false
	}
	for name, v := range val.AsValueMap() {
		args[name] = argument{value: neutralize(v), real: toRange(attr.SrcRange)}
	}
	return args, true
}

func (t *translator) keyName(expr hclsyntax.Expression) (string, bool) {
	k, diags := expr.Value(partial.UnknownRefsContext(expr, t.evalCtx, mayBeUnknown))
	return stringKey(k, diags)
}

func stringKey(k cty.Value, diags hcl.Diagnostics) (string, bool) {
	k, _ = k.UnmarkDeep()
	if diags.HasErrors() || !k.IsKnown() || k.IsNull() {
		return "", false
	}
	s, err := ctyconvert.Convert(k, cty.String)
	if err != nil {
		return "", false
	}
	return s.AsString(), true
}

func toRange(r hcl.Range) model.SourceLocation {
	return model.SourceLocation{
		Filename:    r.Filename,
		LineStart:   r.Start.Line,
		ColumnStart: r.Start.Column,
		LineEnd:     r.End.Line,
		ColumnEnd:   r.End.Column,
	}
}

// evalPartial evaluates expr. What cannot be evaluated becomes the
// placeholder, down to the item of an object or tuple constructor.
func evalPartial(expr hcl.Expression, ctx *hcl.EvalContext) cty.Value {
	return evalItems(expr, partial.UnknownRefsContext(expr, ctx, mayBeUnknown))
}

func evalItems(expr hcl.Expression, ctx *hcl.EvalContext) cty.Value {
	val, diags := expr.Value(ctx)
	if !diags.HasErrors() {
		return neutralize(val)
	}
	switch e := expr.(type) {
	case *hclsyntax.ParenthesesExpr:
		return evalItems(e.Expression, ctx)
	case *hclsyntax.ObjectConsExpr:
		attrs := make(map[string]cty.Value, len(e.Items))
		for _, item := range e.Items {
			k, kd := item.KeyExpr.Value(ctx)
			name, ok := stringKey(k, kd)
			if !ok {
				return unknownValue() // an unknown key makes the whole object unknown
			}
			attrs[name] = evalItems(item.ValueExpr, ctx)
		}
		return cty.ObjectVal(attrs)
	case *hclsyntax.TupleConsExpr:
		elems := make([]cty.Value, 0, len(e.Exprs))
		for _, sub := range e.Exprs {
			elems = append(elems, evalItems(sub, ctx))
		}
		return cty.TupleVal(elems)
	}
	return unknownValue()
}

func unknownValue() cty.Value { return cty.StringVal(partial.UnknownPlaceholder) }

// neutralize unmarks val and replaces its unknown parts with the placeholder.
// A collection holding one is rebuilt as a tuple or object: its element type
// no longer fits the placeholder.
func neutralize(val cty.Value) cty.Value {
	val, _ = val.UnmarkDeep()
	return neutralizeValue(val)
}

func neutralizeValue(v cty.Value) cty.Value {
	if !v.IsKnown() {
		return unknownValue()
	}
	if v.IsNull() || v.IsWhollyKnown() {
		return v
	}
	ty := v.Type()
	switch {
	case ty.IsObjectType() || ty.IsMapType():
		attrs := make(map[string]cty.Value, v.LengthInt())
		for it := v.ElementIterator(); it.Next(); {
			k, e := it.Element()
			attrs[k.AsString()] = neutralizeValue(e)
		}
		return cty.ObjectVal(attrs)
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		elems := make([]cty.Value, 0, v.LengthInt())
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			elems = append(elems, neutralizeValue(e))
		}
		return cty.TupleVal(elems)
	}
	return unknownValue()
}

// varFileValues returns the values of the tfvars files Terraform would load in
// the working copy Terragrunt builds: the local module's files overlaid by the
// unit directory's, a file of the unit replacing the module's of the same name.
func (t *translator) varFileValues(source string) map[string]argument {
	unitNames := t.fileNames(t.unitDir)
	moduleDir := t.localModuleDir(source)
	var moduleNames []string
	if moduleDir != "" {
		moduleNames = t.fileNames(moduleDir)
	}
	inUnit := make(map[string]bool, len(unitNames))
	names := append([]string(nil), unitNames...)
	for _, n := range unitNames {
		inUnit[n] = true
	}
	for _, n := range moduleNames {
		if !inUnit[n] {
			names = append(names, n)
		}
	}
	values := map[string]argument{}
	for _, name := range tfpath.AutoloadedVarFiles(names) {
		dir := moduleDir
		if inUnit[name] {
			dir = t.unitDir
		}
		for k, v := range t.readVarFile(filepath.Join(dir, name)) {
			values[k] = v
		}
	}
	return values
}

// localModuleDir is the directory of a local module source, resolved as the
// engine does, or "" when the source is remote or leaves the repository.
func (t *translator) localModuleDir(source string) string {
	if !isLocalSource(source) {
		return ""
	}
	if !strings.Contains(source, "/") { // "." and ".." need a separator to be local
		source += "/"
	}
	dir, _, err := tfmodules.LocalModuleDirWithContext(t.ctx, t.fsys, t.unitDir, source)
	if err != nil || dir == "" {
		return ""
	}
	if !t.confined(dir) {
		t.skipping("%s: module directory is outside the repository, its tfvars files are ignored", t.path)
		return ""
	}
	return dir
}

// isLocalSource tells whether a terraform.source is a local directory.
func isLocalSource(source string) bool {
	return tfmodules.LooksLikeLocalModuleSource(source) || source == "." || source == ".."
}

func (t *translator) confined(p string) bool {
	_, err := functions.ConfinePath(t.root, t.fsys, vfs.AbsOrClean(t.fsys, p))
	return err == nil
}

// fileNames lists the regular files of dir, none when it is not readable or
// leaves the repository.
func (t *translator) fileNames(dir string) []string {
	if !t.confined(dir) {
		return nil
	}
	entries, err := t.fsys.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names
}

func (t *translator) readVarFile(path string) map[string]argument {
	if !t.confined(path) {
		return nil
	}
	src, err := tfmodules.ReadConfigFile(t.ctx, t.fsys, path, "")
	if err != nil {
		t.skipping("%s: cannot read %s, ignored: %v", t.path, path, err)
		return nil
	}
	attrs := tfmodules.ParseVarsFile(src, path)
	values := make(map[string]argument, len(attrs))
	for name, attr := range attrs {
		values[name] = argument{value: evalVarValue(path, attr.Expr), real: toRange(attr.Range)}
	}
	return values
}

// evalVarValue evaluates a value of a variable definitions file. In a JSON file
// strings are literal, as Terraform reads them; in a native file they are
// templates.
func evalVarValue(path string, expr hcl.Expression) cty.Value {
	if !tfpath.IsTFVarsJSON(path) {
		return evalPartial(expr, &hcl.EvalContext{})
	}
	val, diags := expr.Value(nil)
	if diags.HasErrors() {
		return unknownValue()
	}
	return neutralize(val)
}

// render writes the module block and its line table.
func render(source string, sourceRange model.SourceLocation, args map[string]argument) *model.TerragruntTranslation {
	var b strings.Builder
	var table model.LineTable
	line := 1
	add := func(name string, real model.SourceLocation, text string) {
		n := strings.Count(text, "\n") + 1
		b.WriteString(text)
		b.WriteByte('\n')
		table = append(table, model.LineMapping{FromLine: line, ToLine: line + n - 1, Argument: name, Real: real})
		line += n
	}
	add("", sourceRange, fmt.Sprintf("module %q {", ModuleName))
	add("source", sourceRange, "  source = "+renderValue(cty.StringVal(source)))

	names := make([]string, 0, len(args))
	for name := range args {
		if reservedArguments[name] || !hclsyntax.ValidIdentifier(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		a := args[name]
		text := renderValue(a.value)
		add(name, a.real, "  "+name+" = "+strings.ReplaceAll(text, "\n", "\n  "))
	}
	add("", sourceRange, "}")
	return &model.TerragruntTranslation{FileName: VirtualFileName, Text: b.String(), Lines: table}
}

// renderValue writes v as HCL. TokensForValue escapes the placeholder into a
// literal string; it is written back as a reference the evaluator cannot resolve.
func renderValue(v cty.Value) string {
	out := hclwrite.Format(hclwrite.TokensForValue(v).Bytes())
	text := strings.TrimSpace(string(out))
	return strings.ReplaceAll(text, "$"+partial.UnknownPlaceholder, partial.UnknownPlaceholder)
}
