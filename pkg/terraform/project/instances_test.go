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
	"testing"

	opa "github.com/open-policy-agent/opa/v1/rego"

	libs "github.com/DataDog/datadog-iac-scanner/pkg/engine/rego"
	"github.com/DataDog/datadog-iac-scanner/pkg/terraform/unit/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// instancesOf is the addresses of instances(typ) of datadog.scoped on doc,
// and false when it is undefined.
func instancesOf(t *testing.T, doc map[string]any, typ string) ([]string, bool) {
	t.Helper()
	rs, err := opa.New(
		opa.Query(`x := object.keys(data.datadog.scoped.instances(input.t))`),
		opa.Module("scoped.rego", libs.Scoped),
		opa.Input(map[string]any{"resources": doc["resources"], "_incomplete": doc["_incomplete"], "t": typ}),
	).Eval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		return nil, false
	}
	var out []string
	for _, a := range rs[0].Bindings["x"].([]any) {
		out = append(out, a.(string))
	}
	return out, true
}

// TestInstancesOfUnits decodes configurations and asks instances of a type of
// each: it is defined when the unit has every instance of the type, and
// undefined when a module call it could not expand or a file it could not
// parse may declare more, or when an instance is a representative.
func TestInstancesOfUnits(t *testing.T) {
	const bucket = `resource "aws_s3_bucket" "b" {
  bucket = "b"
}
`
	for _, row := range []struct {
		name  string
		files map[string]string
		typ   string
		// want is the addresses, or nil when instances is undefined.
		want []string
	}{
		{"a module call of a directory that does not exist", map[string]string{
			"main.tf": bucket + `
module "m" {
  source = "./missing"
}
`,
		}, "aws_s3_bucket", nil},
		{"a file that does not parse", map[string]string{
			"main.tf":  bucket,
			"queue.tf": "resource \"aws_sqs_queue\" \"q\" {\n  name = \n",
		}, "aws_sqs_queue", nil},
		{"a module call of an unknown count", map[string]string{
			"main.tf": `variable "n" {
  type = number
}

module "m" {
  source = "./m"
  count  = var.n
}
`,
			"m/main.tf": bucket,
		}, "aws_s3_bucket", nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range row.files {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			u, _, err := config.Decode(context.Background(), vfs.DiskFS{}, dir, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, defined := instancesOf(t, Payload(u), row.typ)
			switch {
			case row.want == nil && defined:
				t.Errorf("instances(%q) = %v, want undefined; gaps %v", row.typ, got, u.Gaps.Types)
			case row.want != nil && !defined:
				t.Errorf("instances(%q) is undefined, want %v; gaps %v", row.typ, row.want, u.Gaps.Types)
			case row.want != nil && len(got) != len(row.want):
				t.Errorf("instances(%q) = %v, want %v", row.typ, got, row.want)
			}
		})
	}
}
