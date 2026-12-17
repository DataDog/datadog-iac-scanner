/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/stretchr/testify/require"
)

// occurrenceFixture has root resources (plain, known and unknown for_each, a
// count instance) and a module called from two roots.
var occurrenceFixture = map[string]string{
	"stack-a/main.tf": `
variable "names" {
  type = set(string)
}

resource "aws_s3_bucket" "logs" {
  acl = "public-read"
}

resource "aws_s3_bucket" "each" {
  for_each = toset(["a", "b"])
  acl      = "public-read"
}

resource "aws_s3_bucket" "unknown" {
  for_each = var.names
  acl      = "public-read"
}

resource "aws_s3_bucket" "counted" {
  count = 2
  acl   = count.index == 0 ? "public-read" : "private"
}

module "bucket" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`,
	"stack-b/main.tf": `
module "bucket" {
  source = "../modules/bucket"
  acl    = "public-read"
}
`,
	"modules/bucket/main.tf": `
variable "acl" {
  type = string
}

resource "aws_s3_bucket" "this" {
  acl = var.acl
}
`,
}

// inspectFixture scans files, relative to a temporary repository, with the
// ACL rule. The rule's "Terraform" platform puts the call chain in the finding
// identity, as the Terraform rules do.
func inspectFixture(t *testing.T, files map[string]string, opts inspectorOpts) (vulns []model.Vulnerability, root string) {
	t.Helper()
	root = t.TempDir()
	var parsed model.FileMetadatas
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, f := range parseTerraform(t, writeCallerFixture(t, root, name, files[name])) {
			// As the scan sets it, for findings to resolve their resources.
			f.Platform = platforms.Terraform
			parsed = append(parsed, f)
		}
	}
	opts.queries = append([]model.QueryMetadata{{
		Query:       "acl_rule",
		Content:     aclRule,
		InputData:   "{}",
		Platform:    "terraform",
		Metadata:    map[string]interface{}{"id": "acl-rule", "platform": "Terraform"},
		Aggregation: 1,
	}}, opts.queries...)
	opts.repoPath = root
	opts.vb = DefaultVulnerabilityBuilder
	opts.flagEvaluator = featureflags.NewLocalEvaluator()
	ins := newTestInspector(t, opts)
	vulns, err := ins.Inspect(context.Background(), "test", parsed, []string{"terraform"})
	require.NoError(t, err)
	require.Empty(t, ins.GetFailedQueries())
	return vulns, root
}

// findingAddresses lists, per finding, the addresses of the resources it
// stands for, a placeholder whose key is unknown marked with a `?`.
func findingAddresses(vulns []model.Vulnerability, root string) []string {
	var out []string
	for i := range vulns {
		var addresses []string
		for _, o := range vulns[i].ResourceOccurrences {
			address := o.Terraform.Address
			if !o.Terraform.Complete {
				address += "?"
			}
			addresses = append(addresses, filepath.Base(o.Terraform.Root)+":"+address)
		}
		sort.Strings(addresses)
		rel, _ := filepath.Rel(root, vulns[i].FileName)
		out = append(out, filepath.ToSlash(rel)+" "+strings.Join(addresses, ","))
	}
	sort.Strings(out)
	return out
}

// Without an inventory, an inspector indexing resource occurrences gives each
// finding the resources it stands for, and nothing else changes.
func TestInspect_IndexesOccurrencesWithoutInventory(t *testing.T) {
	indexed, root := inspectFixture(t, occurrenceFixture, inspectorOpts{indexOccurrences: true})
	require.Equal(t, []string{
		`modules/bucket/main.tf stack-a:module.bucket.aws_s3_bucket.this`,
		`modules/bucket/main.tf stack-b:module.bucket.aws_s3_bucket.this`,
		`stack-a/main.tf stack-a:aws_s3_bucket.counted[0]`,
		`stack-a/main.tf stack-a:aws_s3_bucket.each["a"]`,
		`stack-a/main.tf stack-a:aws_s3_bucket.each["b"]`,
		`stack-a/main.tf stack-a:aws_s3_bucket.logs`,
		`stack-a/main.tf stack-a:aws_s3_bucket.unknown?`,
	}, findingAddresses(indexed, root))

	plain, _ := inspectFixture(t, occurrenceFixture, inspectorOpts{})
	for i := range plain {
		require.Empty(t, plain[i].ResourceOccurrences)
	}
	require.Equal(t, comparableFindings(plain), comparableFindings(indexed))
}

// comparableFindings drops what differs between two scans of one fixture: the
// temporary paths, document IDs and the resources findings stand for.
func comparableFindings(vulns []model.Vulnerability) []string {
	out := make([]string, 0, len(vulns))
	for i := range vulns {
		v := vulns[i]
		out = append(out, filepath.Base(filepath.Dir(v.FileName))+"/"+filepath.Base(v.FileName)+"|"+v.ResourceName+"|"+
			v.SearchKey+"|"+strconv.Itoa(v.Line)+"|"+v.ModuleCallChain+"|"+strconv.FormatBool(v.IsSuppressed))
	}
	sort.Strings(out)
	return out
}
