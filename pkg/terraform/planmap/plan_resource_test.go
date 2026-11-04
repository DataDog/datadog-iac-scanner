/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/stretchr/testify/require"
)

const planWithModules = `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.root",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "root",
          "values": {
            "bucket": "root",
            "acl": "private"
          }
        }
      ],
      "child_modules": [
        {
          "address": "module.vpc[\"a\"]",
          "resources": [
            {
              "address": "module.vpc[\"a\"].aws_s3_bucket.logs[0]",
              "mode": "managed",
              "type": "aws_s3_bucket",
              "name": "logs",
              "index": 0,
              "values": {
                "bucket": "logs",
                "acl": "public-read",
                "tags": {
                  "Name": "logs"
                }
              }
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_s3_bucket.root",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "root",
      "change": {
        "actions": ["no-op"],
        "after": {
          "acl": "private"
        }
      }
    },
    {
      "address": "module.vpc[\"a\"].aws_s3_bucket.logs[0]",
      "module_address": "module.vpc[\"a\"]",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "logs",
      "index": 0,
      "change": {
        "actions": ["create"],
        "after": {
          "acl": "public-read"
        }
      }
    }
  ],
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.root",
          "mode": "managed",
          "type": "aws_s3_bucket",
          "name": "root",
          "expressions": {
            "acl": {
              "constant_value": "private"
            }
          }
        }
      ]
    }
  }
}`

func planFileMetadata(t *testing.T, plan string) *model.FileMetadata {
	t.Helper()
	p := &jsonParser.Parser{}
	_, docs, _, _, err := p.Parse(context.Background(), []byte(plan), "plan.json", 1)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	return &model.FileMetadata{
		Kind:              model.KindTerraformPlan,
		OriginalData:      plan,
		LineInfoDocument:  docs[0],
		LinesOriginalData: utils.SplitLines(plan),
	}
}

func TestLocatePlanResource(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	tests := []struct {
		name      string
		searchKey string
		want      PlanResource
	}{
		{
			name:      "root resource attribute",
			searchKey: "aws_s3_bucket[root].acl",
			want:      PlanResource{Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", AttributePath: []string{"acl"}},
		},
		{
			name:      "resource level with explicit resource root",
			searchKey: "resource.aws_s3_bucket[root]",
			want:      PlanResource{Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", AttributePath: []string{}},
		},
		{
			name:      "module instance key in brackets",
			searchKey: `aws_s3_bucket[module.vpc["a"].logs[0]].tags.Name`,
			want: PlanResource{
				Address: `module.vpc["a"].aws_s3_bucket.logs[0]`, Type: "aws_s3_bucket", AttributePath: []string{"tags", "Name"},
			},
		},
		{
			name:      "templated key",
			searchKey: "aws_s3_bucket[{{root}}].bucket",
			want:      PlanResource{Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", AttributePath: []string{"bucket"}},
		},
		{
			// A custom rule spelling the module resource without its module prefix cannot be
			// walked in the document; the line detector still finds it in the plan JSON, and the
			// resource object enclosing that line gives the address.
			name:      "custom search key resolved from the detected line",
			searchKey: "aws_s3_bucket.logs.tags.Name",
			want: PlanResource{
				Address: `module.vpc["a"].aws_s3_bucket.logs[0]`, Type: "aws_s3_bucket", AttributePath: []string{"tags", "Name"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := LocatePlanResource(context.Background(), file, tt.searchKey, "", "", planDetector, nil)
			require.True(t, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestLocatePlanResource_NotAResource(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	_, ok := LocatePlanResource(context.Background(), file, "format_version", "", "", planDetector, nil)
	require.False(t, ok, "a line outside every resource object maps to no resource")
}

func TestPlanResourceAtLine_IgnoresConfiguration(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	lines := file.Lines()
	line := 0
	for i, l := range lines {
		if l == `              "constant_value": "private"` {
			line = i + 1
		}
	}
	require.Positive(t, line)
	_, ok := NewPlanResourceIndex(lines).at(line, nil)
	require.False(t, ok, "configuration addresses are module-relative and must not be used")
}

func TestLocatePlanResource_TemplatedDotKey(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	got, ok := LocatePlanResource(context.Background(), file, `aws_s3_bucket.{{module.vpc["a"].logs[0]}}.acl`, "", "", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{
		Address: `module.vpc["a"].aws_s3_bucket.logs[0]`, Type: "aws_s3_bucket", AttributePath: []string{"acl"},
	}, got)
}

func TestTypeConsistent(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	doc := file.LineInfoDocument
	require.True(t, typeConsistent(doc, []string{"aws_s3_bucket", "x"}, "aws_s3_bucket"))
	require.False(t, typeConsistent(doc, []string{"aws_s3_bucket", "x"}, "aws_instance"),
		"a search key naming a type of the plan must not map to a resource of another type")
	require.True(t, typeConsistent(doc, []string{"custom", "x"}, "aws_instance"), "nothing to check against")
}

// planWithIdenticalInstances holds instances whose values cannot tell them apart.
const planWithIdenticalInstances = `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {"address": "aws_s3_bucket.counted[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 0,
         "values": {"bucket": "storage", "acl": "public-read"}},
        {"address": "aws_s3_bucket.counted[1]", "mode": "managed", "type": "aws_s3_bucket", "name": "counted", "index": 1,
         "values": {"bucket": "storage", "acl": "public-read"}}
      ],
      "child_modules": [
        {"address": "module.fe[\"x\"]", "resources": [
          {"address": "module.fe[\"x\"].aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
           "values": {"bucket": "storage", "acl": "public-read"}}]},
        {"address": "module.fe[\"y\"]", "resources": [
          {"address": "module.fe[\"y\"].aws_s3_bucket.this", "mode": "managed", "type": "aws_s3_bucket", "name": "this",
           "values": {"bucket": "storage", "acl": "public-read"}}]}
      ]
    }
  }
}`

func TestLocatePlanResource_ReportedNamePinsTheInstance(t *testing.T) {
	file := planFileMetadata(t, planWithIdenticalInstances)
	// A text-only search key matches every instance alike: the reported resource name, the
	// instance's plan document key, tells which one the finding is on.
	for key, address := range map[string]string{
		`module.fe["x"].this`: `module.fe["x"].aws_s3_bucket.this`,
		`module.fe["y"].this`: `module.fe["y"].aws_s3_bucket.this`,
		"counted[1]":          "aws_s3_bucket.counted[1]",
	} {
		got, ok := LocatePlanResource(context.Background(), file, "bucket[storage]", "aws_s3_bucket", key, planDetector, nil)
		require.True(t, ok, key)
		require.Equal(t, address, got.Address, key)
		require.Empty(t, got.AttributePath, key)
	}

	got, ok := LocatePlanResource(context.Background(), file, `aws_s3_bucket[module.fe["y"].this].acl`, "aws_s3_bucket", `module.fe["y"].this`, planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{Address: `module.fe["y"].aws_s3_bucket.this`, Type: "aws_s3_bucket", AttributePath: []string{"acl"}}, got)
}

func TestLocatePlanResource_DottedKeyKeepsTheInstanceKey(t *testing.T) {
	file := planFileMetadata(t, planWithIdenticalInstances)
	got, ok := LocatePlanResource(context.Background(), file, "aws_s3_bucket.counted[1].acl", "", "", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{Address: "aws_s3_bucket.counted[1]", Type: "aws_s3_bucket", AttributePath: []string{"acl"}}, got)
}

// A search key written against the plan's own sections (resource_changes, planned_values) keeps
// the attribute below the located plan object, though it never names the resource.
func TestLocatePlanResource_PlanNativeSearchKey(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	for searchKey, want := range map[string][]string{
		"resource_changes[0].change.after.acl":                  {"acl"},
		"planned_values.root_module.resources[0].values.bucket": {"bucket"},
	} {
		got, ok := LocatePlanResource(context.Background(), file, searchKey, "aws_s3_bucket", "root", planDetector, nil)
		require.True(t, ok, searchKey)
		require.Equal(t, "aws_s3_bucket.root", got.Address, searchKey)
		require.Equal(t, want, got.AttributePath, searchKey)
	}
}

func TestKeyConsistent(t *testing.T) {
	doc := planFileMetadata(t, planWithIdenticalInstances).LineInfoDocument
	x := &PlanResource{Address: `module.fe["x"].aws_s3_bucket.this`, Type: "aws_s3_bucket"}
	require.True(t, keyConsistent(doc, "aws_s3_bucket", `module.fe["x"].this`, x))
	require.False(t, keyConsistent(doc, "aws_s3_bucket", `module.fe["y"].this`, x),
		"a line found in another instance than the reported one is not taken for it")
	require.True(t, keyConsistent(doc, "aws_s3_bucket", "a tag value", x), "a name that is no key tells nothing")
}

func TestPlanDocumentKey(t *testing.T) {
	require.Equal(t, `module.vpc["a.b"].logs[0]`, PlanDocumentKey(`module.vpc["a.b"].aws_s3_bucket.logs[0]`))
	require.Equal(t, "web", PlanDocumentKey("aws_instance.web"))
	require.Equal(t, "module.m.ami", PlanDocumentKey("module.m.data.aws_ami.ami"))
}

func TestPlanResourceIndex(t *testing.T) {
	lines := planFileMetadata(t, planWithModules).Lines()
	index := NewPlanResourceIndex(lines)
	for i, l := range lines {
		if l == `                "acl": "public-read",` {
			got, ok := index.at(i+1, []string{"aws_s3_bucket", "logs", "acl"})
			require.True(t, ok)
			require.Equal(t, PlanResource{
				Address: `module.vpc["a"].aws_s3_bucket.logs[0]`, Type: "aws_s3_bucket", AttributePath: []string{"acl"},
			}, got)
		}
	}
	_, ok := index.at(1, nil)
	require.False(t, ok, "the plan's opening line is in no resource")
}

// A data source sharing its type and name with a managed resource is told apart by the data
// section its search key names, though rules report both under the bare resource type.
func TestLocatePlanResource_DataSourceNamedLikeAResource(t *testing.T) {
	file := planFileMetadata(t, `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_security_group.selected", "mode": "managed", "type": "aws_security_group", "name": "selected",
     "values": {"name": "managed"}}
  ]}},
  "prior_state": {"format_version": "1.0", "values": {"root_module": {"resources": [
    {"address": "data.aws_security_group.selected", "mode": "data", "type": "aws_security_group", "name": "selected",
     "values": {"name": "read"}}
  ]}}},
  "resource_changes": [{"address": "aws_security_group.selected", "mode": "managed", "type": "aws_security_group",
    "name": "selected", "change": {"actions": ["create"]}}]
}`)
	got, ok := LocatePlanResource(context.Background(), file, "data.aws_security_group[selected].name", "aws_security_group", "selected", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{Address: "data.aws_security_group.selected", Type: "aws_security_group", AttributePath: []string{"name"}}, got)

	got, ok = LocatePlanResource(context.Background(), file, "aws_security_group[selected].name", "aws_security_group", "selected", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{Address: "aws_security_group.selected", Type: "aws_security_group", AttributePath: []string{"name"}}, got)
}

// A rule may report a value (here the bucket name) as the resource name, which can be another
// resource's label: the resource the search key walks to wins.
func TestLocatePlanResource_SearchKeyOverReportedName(t *testing.T) {
	file := planFileMetadata(t, `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
     "values": {"bucket": "archive", "acl": "public-read"}},
    {"address": "aws_s3_bucket.archive", "mode": "managed", "type": "aws_s3_bucket", "name": "archive",
     "values": {"bucket": "other", "acl": "private"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs", "change": {"actions": ["create"]}},
    {"address": "aws_s3_bucket.archive", "mode": "managed", "type": "aws_s3_bucket", "name": "archive", "change": {"actions": ["create"]}}
  ]
}`)
	got, ok := LocatePlanResource(context.Background(), file, "aws_s3_bucket[logs].acl", "aws_s3_bucket", "archive", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{Address: "aws_s3_bucket.logs", Type: "aws_s3_bucket", AttributePath: []string{"acl"}}, got)
}

// planDetector detects lines in plan files, as the scan's line detector does.
var planDetector = detector.NewDetectLine(0)
