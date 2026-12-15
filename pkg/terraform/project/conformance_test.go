/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package project

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	opa "github.com/open-policy-agent/opa/v1/rego"

	libs "github.com/DataDog/datadog-iac-scanner/pkg/engine/rego"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/plan"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/DataDog/datadog-iac-scanner/test"
)

// conformanceRoot holds the cases of testdata/conformance, written by generate.sh.
const conformanceRoot = "../../../testdata/conformance"

// TestConformanceCases runs every case: its plan.json must decode and project,
// and where the case has an expect.rego, data.conformance.pass must hold on the
// payload, and on the payload of its configuration in configGroups. The
// expect.rego files are only for what the plan cannot decide.
func TestConformanceCases(t *testing.T) {
	test.RequireConformancePlans(t)
	plans, err := filepath.Glob(filepath.Join(conformanceRoot, "*", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) == 0 {
		t.Fatal("no conformance cases found")
	}
	for _, planFile := range plans {
		dir := filepath.Dir(planFile)
		t.Run(strings.TrimPrefix(dir, conformanceRoot+"/"), func(t *testing.T) {
			data, err := os.ReadFile(planFile)
			if err != nil {
				t.Fatal(err)
			}
			u, err := plan.Decode(data)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			doc := Payload(u)
			src, err := os.ReadFile(filepath.Join(dir, "expect.rego"))
			if os.IsNotExist(err) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			name := strings.TrimPrefix(dir, conformanceRoot+"/")
			group, _, _ := strings.Cut(name, "/")
			if ok := expectHolds(t, string(src), doc); !ok && configOnlyGroups[group] == "" {
				t.Error("data.conformance.pass does not hold on the payload")
			}
			if !configGroups[group] && !configCases[name] && configOnlyGroups[group] == "" {
				return
			}
			abs, err := filepath.Abs(dir)
			if err != nil {
				t.Fatal(err)
			}
			cu, _, err := config.Decode(context.Background(), vfs.DiskFS{}, abs, nil, nil)
			if err != nil {
				t.Fatalf("decode the configuration: %v", err)
			}
			switch holds := expectHolds(t, string(src), Payload(cu)); {
			case !holds && planOnly[name] == "":
				t.Error("data.conformance.pass does not hold on the payload of the configuration")
			case holds && planOnly[name] != "":
				t.Error("data.conformance.pass holds on the configuration too: remove the case from planOnly")
			}
		})
	}
}

// TestSigmaConformanceCases runs the expect.rego of each case of the oracle
// sigma, which has no plan.json: data.conformance.pass must hold on the
// payload of its configuration, whose variables are unknown.
func TestSigmaConformanceCases(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(conformanceRoot, "*", "*", "sigma.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		dir := filepath.Dir(f)
		src, err := os.ReadFile(filepath.Join(dir, "expect.rego"))
		if os.IsNotExist(err) {
			continue
		}
		t.Run(strings.TrimPrefix(dir, conformanceRoot+"/"), func(t *testing.T) {
			if err != nil {
				t.Fatal(err)
			}
			abs, err := filepath.Abs(dir)
			if err != nil {
				t.Fatal(err)
			}
			u, _, err := config.Decode(context.Background(), vfs.DiskFS{}, abs, nil, nil)
			if err != nil {
				t.Fatalf("decode the configuration: %v", err)
			}
			if !expectHolds(t, string(src), Payload(u)) {
				t.Error("data.conformance.pass does not hold on the payload of the configuration")
			}
		})
	}
}

// configGroups are the groups whose expect.rego must also hold on the payload
// of the case's configuration, decoded on its own.
var configGroups = map[string]bool{"1": true, "2": true, "5": true, "11": true}

// configCases are the cases of other groups whose expect.rego must also hold
// on the payload of their configuration: a join key links literal values in
// both forms, and a data source's depends_on links nothing in either.
var configCases = map[string]bool{
	"6/C3_cloudwatch_join_query": true, "6/C4_cloudwatch_join_region": true, "6/C5_cloudwatch_join_region_aws5": true, "6/D1_data_source_depends_on": true,
}

// configOnlyGroups are the groups whose expect.rego holds on the payload of
// the configuration only, with the reason.
var configOnlyGroups = map[string]string{
	"7": "a plan has the tags of a resource wholly unknown as soon as one of its own is unknown; the " +
		"configuration knows each of the others",
	"13": "the links of a configuration are certain by the expressions that write them; a plan shows " +
		"no id of a new resource, so it cannot tell a reference to one from another",
	"14": "a plan has a string built from an unknown value wholly unknown; the configuration knows its " +
		"start and end",
	"15": "a plan has a policy that reads an unknown value wholly unknown; the configuration knows the " +
		"rest of the document it writes",
}

// planOnly are the cases of configGroups whose expect.rego says what only the
// plan shows, with the reason. A listed case whose expect.rego holds on the
// configuration fails, so the list only shrinks.
var planOnly = map[string]string{
	"5/5_omitted_block_list_unknown": "the provider plans an omitted block as unknown; " +
		"the configuration has it absent, and its default is a rule decision",
}

// expectHolds evaluates an expect.rego on doc with the scoped and output
// libraries loaded, and reports whether data.conformance.pass is true.
func expectHolds(t *testing.T, src string, doc map[string]any) bool {
	t.Helper()
	rs, err := opa.New(
		opa.Query("data.conformance.pass"),
		opa.Module("scoped.rego", libs.Scoped),
		opa.Module("output.rego", libs.Output),
		opa.Module("expect.rego", src),
		opa.Input(doc),
	).Eval(context.Background())
	if err != nil {
		t.Fatalf("expect.rego: %v", err)
	}
	return len(rs) == 1 && len(rs[0].Expressions) == 1 && rs[0].Expressions[0].Value == true
}

// Payload is the document of u, Value(u), as Go values.
func Payload(u *unit.Unit) map[string]any {
	v, err := Value(u)
	if err != nil {
		panic(err)
	}
	doc, _ := jsonOf(ast.NewTerm(v)).(map[string]any)
	return doc
}
