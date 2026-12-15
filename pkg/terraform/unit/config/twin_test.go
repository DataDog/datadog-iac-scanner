/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/schema"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// twinFile is where a case keeps the JSON twin of its main.tf. It is in a
// directory of its own, since Terraform and the decoder would read it beside
// main.tf as more declarations: a form is staged on its own to be planned and
// decoded, the other files of the case kept.
const twinFile = "json/main.tf.json"

// derivedGroups are the groups of the derived keys of package project, with
// derivedCases of other groups, which O1 checks on the derived keys alone, in
// both forms: their values omit attributes whose defaults are rule decisions.
var (
	derivedGroups = []string{"7", "14", "15", "16"}
	derivedCases  = []string{"12/PL_provisioners"}
)

// writeTwinsEnv makes TestTwinsAreCurrent write the twins instead of checking
// them; generate.sh sets it, then plans each twin.
const writeTwinsEnv = "CONFORMANCE_WRITE_TWINS"

// twinCases are the case directories whose main.tf has a JSON twin: the HCL
// cases O1 checks, the cases of the derived keys and the sigma cases.
func twinCases(t *testing.T) []string {
	t.Helper()
	var dirs []string
	for _, g := range oracleGroups {
		files, err := filepath.Glob(filepath.Join(conformanceDir, g, "*", "main.tf"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			dirs = append(dirs, filepath.Dir(f))
		}
	}
	for _, c := range append(slices.Clone(oracleCases), derivedCases...) {
		dirs = append(dirs, filepath.Join(conformanceDir, c))
	}
	// The cases of the derived keys, which O1 checks in both forms.
	for _, g := range derivedGroups {
		files, err := filepath.Glob(filepath.Join(conformanceDir, g, "*", "main.tf"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			dirs = append(dirs, filepath.Dir(f))
		}
	}
	// The sigma cases of the groups O1 does not check, such as group 6.
	for _, g := range sigmaGroups {
		files, err := filepath.Glob(filepath.Join(conformanceDir, g, "*", "sigma.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if dir := filepath.Dir(f); !slices.Contains(dirs, dir) {
				dirs = append(dirs, dir)
			}
		}
	}
	return dirs
}

// TestTwinsAreCurrent writes the twin of each case of twinCases from its
// main.tf, when writeTwinsEnv is set, as generate.sh does before it plans
// them. The twins are not committed: make conformance-plans writes them with
// the plans, so a checkout with the plans and without a twin fails.
func TestTwinsAreCurrent(t *testing.T) {
	write := os.Getenv(writeTwinsEnv) != ""
	if !write {
		test.RequireConformancePlans(t)
	}
	for _, dir := range twinCases(t) {
		t.Run(strings.TrimPrefix(dir, conformanceDir+"/"), func(t *testing.T) {
			path := filepath.Join(dir, twinFile)
			if !write {
				if _, err := os.Stat(path); err != nil {
					t.Errorf("no twin: %v (run make conformance-plans)", err)
				}
				return
			}
			src, err := os.ReadFile(filepath.Join(dir, "main.tf"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := twin(src, "main.tf")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, want, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// stageTwin copies the case dir to a new directory with its twin in place of
// main.tf, and returns that directory.
func stageTwin(t *testing.T, dir string) string {
	t.Helper()
	out := t.TempDir()
	test.StageConformanceCase(t, dir, out, test.CaseOptions{Twin: true})
	return out
}

// twin converts a configuration file to the JSON syntax Terraform reads as the
// same declarations: each block becomes an object under its type and labels,
// blocks of one type and labels an array of them; a constant becomes its JSON
// value, its strings escaped so they are not templates; any other expression
// becomes a template that interpolates its source. A variable's type and a
// dynamic block's iterator are their source, and a variable's default the
// literal JSON value, as Terraform reads them. An attribute of a resource that
// is a list or set of objects, which HCL may write as blocks, is an array with
// every attribute of its objects, as JSON must write it. The provisioners of a
// resource are an array of objects, each under its type, which keeps their
// order.
func twin(src []byte, filename string) ([]byte, error) {
	f, diags := hclsyntax.ParseConfig(src, filename, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, diags
	}
	v, err := bodyJSON(src, f.Body.(*hclsyntax.Body), "", nil)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// bodyJSON converts body, the body of a block of type kind ("" for a file),
// whose list or set of objects attributes are objects.
func bodyJSON(src []byte, body *hclsyntax.Body, kind string, objects map[string]cty.Type) (map[string]any, error) {
	out := map[string]any{}
	for name, attr := range body.Attributes {
		v, err := exprJSON(src, attr.Expr, kind, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", attr.SrcRange, err)
		}
		out[name] = v
	}
	for _, block := range body.Blocks {
		if t, ok := objects[block.Type]; ok {
			v, err := bodyJSON(src, block.Body, block.Type, nil)
			if err != nil {
				return nil, err
			}
			for name := range t.AttributeTypes() {
				if _, ok := v[name]; !ok {
					v[name] = nil
				}
			}
			list, _ := out[block.Type].([]any)
			out[block.Type] = append(list, v)
			continue
		}
		v, err := bodyJSON(src, block.Body, block.Type, instanceObjects(block))
		if err != nil {
			return nil, err
		}
		if block.Type == "provisioner" {
			list, _ := out[block.Type].([]any)
			out[block.Type] = append(list, map[string]any{block.Labels[0]: v})
			continue
		}
		parent := out
		key := block.Type
		for _, label := range block.Labels {
			next, _ := parent[key].(map[string]any)
			if next == nil {
				next = map[string]any{}
				parent[key] = next
			}
			parent, key = next, label
		}
		switch existing := parent[key].(type) {
		case nil:
			parent[key] = v
		case []any:
			parent[key] = append(existing, v)
		default:
			parent[key] = []any{existing, v}
		}
	}
	return out, nil
}

// instanceObjects are the attributes of the schema of block, when it declares
// instances, that are a list or set of objects, with the type of the objects.
func instanceObjects(block *hclsyntax.Block) map[string]cty.Type {
	if (block.Type != "resource" && block.Type != "data") || len(block.Labels) != 2 {
		return nil
	}
	res, ok := schema.LookupType(lookupOf(block))
	if !ok {
		return nil
	}
	out := map[string]cty.Type{}
	for name, a := range res.Block.Attributes {
		if t := a.ImpliedType(); (t.IsListType() || t.IsSetType()) && t.ElementType().IsObjectType() {
			out[name] = t.ElementType()
		}
	}
	return out
}

// exprJSON converts the expression of the argument name of a block of type
// kind.
func exprJSON(src []byte, expr hclsyntax.Expression, kind, name string) (any, error) {
	text := string(expr.Range().SliceBytes(src))
	switch {
	case kind == "variable" && name == "type", kind == "dynamic" && name == "iterator", name == "provider":
		return text, nil
	case kind == "variable" && name == "default":
		v, diags := expr.Value(nil)
		if diags.HasErrors() {
			return nil, diags
		}
		return json.RawMessage(mustMarshal(ctyjson.Marshal(v, v.Type()))), nil
	case name == "depends_on" || name == "providers" || name == "ignore_changes":
		return nil, fmt.Errorf("the converter does not write %s", name)
	}
	if len(expr.Variables()) == 0 {
		if v, diags := expr.Value(nil); !diags.HasErrors() && v.IsWhollyKnown() {
			raw := mustMarshal(ctyjson.Marshal(v, v.Type()))
			var literal any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&literal); err != nil {
				return nil, err
			}
			return escaped(literal), nil
		}
	}
	if s, ok := heredocJSON(src, expr); ok {
		return s, nil
	}
	return "${" + text + "}", nil
}

// heredocJSON converts expr when it is a heredoc whose parts are text and
// interpolations: a template of the JSON syntax with the same text, as a
// template of a JSON string writes it, and the same interpolations. A heredoc
// in an interpolation, as the converter writes other expressions, is no
// template of the JSON syntax, whose templates have no heredoc.
func heredocJSON(src []byte, expr hclsyntax.Expression) (string, bool) {
	tmpl, ok := expr.(*hclsyntax.TemplateExpr)
	if !ok || !bytes.HasPrefix(expr.Range().SliceBytes(src), []byte("<<")) {
		return "", false
	}
	escape := strings.NewReplacer("${", "$${", "%{", "%%{").Replace
	var b strings.Builder
	for _, part := range tmpl.Parts {
		if lit, ok := part.(*hclsyntax.LiteralValueExpr); ok && lit.Val.Type() == cty.String {
			b.WriteString(escape(lit.Val.AsString()))
			continue
		}
		r := part.Range()
		if !bytes.HasSuffix(bytes.TrimRight(src[:r.Start.Byte], " \t~"), []byte("${")) {
			// A directive, which no text writes as an interpolation.
			return "", false
		}
		b.WriteString("${" + string(r.SliceBytes(src)) + "}")
	}
	return b.String(), true
}

func mustMarshal(raw []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return raw
}

// escaped escapes the template sequences of every string of v, the keys of
// its objects included, which Terraform reads as templates too.
func escaped(v any) any {
	escape := strings.NewReplacer("${", "$${", "%{", "%%{").Replace
	switch v := v.(type) {
	case string:
		return escape(v)
	case []any:
		for i := range v {
			v[i] = escaped(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[escape(k)] = escaped(e)
		}
		return out
	}
	return v
}
