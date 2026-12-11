/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"context"
	"strconv"
	"strings"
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

// The module instance of a plan address is written as the HCL scan's module evaluation writes it,
// with raw rather than HCL-escaped string keys, so it matches the HCL finding's call chain.
func TestHCLModuleInstance(t *testing.T) {
	for address, want := range map[string]string{
		"aws_s3_bucket.logs[0]":                                   "",
		"module.vpc.aws_s3_bucket.logs":                           "module.vpc",
		`module.fe["x"].module.inner[2].aws_s3_bucket.inner["k"]`: `module.fe["x"].module.inner[2]`,
		`module.bucket["$${literal}"].aws_s3_bucket.this`:         `module.bucket["${literal}"]`,
		`module.bucket["a\"b"].data.aws_iam_policy_document.p`:    `module.bucket["a"b"]`,
	} {
		require.Equal(t, want, hclModuleInstance(address), address)
	}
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

// An origin repeated blocks disagree on names no input: the finding is reported on the module call.
func TestResolveAttributeOrigin_Undecided(t *testing.T) {
	hints := map[string]interface{}{
		"ingress.cidr_blocks": map[string]interface{}{"origin": ""},
		"ingress.from_port":   map[string]interface{}{"origin": originModuleHardcoded},
		"tags":                map[string]interface{}{"origin": originCall, "variable": "tags"},
	}
	for _, attr := range []string{"ingress", "ingress.cidr_blocks"} {
		origin, varName := resolveAttributeOrigin(hints, attr)
		require.Empty(t, origin, attr)
		require.Empty(t, varName, attr)
	}
	origin, varName := resolveAttributeOrigin(hints, "tags")
	require.Equal(t, originCall, origin)
	require.Equal(t, "tags", varName)
}

// A plan element is matched to the HCL block whose constant arguments it agrees with, whatever
// its position in the plan's list (Terraform orders a set by value), and only when one block does.
func TestHCLBlockIndices(t *testing.T) {
	constant := func(v interface{}) map[string]interface{} { return map[string]interface{}{"constant_value": v} }
	reference := map[string]interface{}{"references": []interface{}{"var.cidr"}}
	element := func(port float64, cidr string) map[string]interface{} {
		return map[string]interface{}{
			"from_port": port, "protocol": "tcp", "cidr_blocks": []interface{}{cidr},
			"_dd_lines": map[string]interface{}{"_dd_from_port": map[string]interface{}{"_dd_line": 3}},
		}
	}
	values := map[string]interface{}{"ingress": []interface{}{element(22, "0.0.0.0/0"), element(8080, "10.0.0.0/8")}}
	block := func(port float64, cidr interface{}) interface{} {
		return map[string]interface{}{"from_port": constant(port), "protocol": constant("tcp"), "cidr_blocks": cidr}
	}

	tests := []struct {
		name    string
		blocks  []interface{}
		indexed []string
		want    []string
	}{
		{
			name:    "unique match in another position",
			blocks:  []interface{}{block(8080, constant([]interface{}{"10.0.0.0/8"})), block(22, reference)},
			indexed: []string{"ingress[0]", "from_port"},
			want:    []string{"ingress[1]", "from_port"},
		},
		{
			name:    "a constant list must agree too",
			blocks:  []interface{}{block(22, constant([]interface{}{"10.1.0.0/16"})), block(22, constant([]interface{}{"0.0.0.0/0"}))},
			indexed: []string{"ingress[0]", "from_port"},
			want:    []string{"ingress[1]", "from_port"},
		},
		{
			name:    "blocks with the same constants",
			blocks:  []interface{}{block(22, reference), block(22, reference)},
			indexed: []string{"ingress[0]", "from_port"},
		},
		{
			name: "blocks without constants",
			blocks: []interface{}{
				map[string]interface{}{"from_port": reference}, map[string]interface{}{"from_port": reference},
			},
			indexed: []string{"ingress[0]"},
		},
		{
			name:    "no block agrees",
			blocks:  []interface{}{block(443, reference), block(80, reference)},
			indexed: []string{"ingress[1]"},
		},
		{
			name:    "no configuration",
			indexed: []string{"ingress[0]"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var expressions map[string]interface{}
			if tt.blocks != nil {
				expressions = map[string]interface{}{"ingress": tt.blocks}
			}
			got, ok := hclBlockIndices(values, expressions, tt.indexed)
			require.Equal(t, tt.want != nil, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestConfigBlockIndex(t *testing.T) {
	expressions := map[string]interface{}{"acl": map[string]interface{}{"constant_value": "private"}}
	doc := map[string]interface{}{"configuration": map[string]interface{}{"root_module": map[string]interface{}{
		"module_calls": map[string]interface{}{"a": map[string]interface{}{"module": map[string]interface{}{
			"resources": []interface{}{map[string]interface{}{"address": "aws_s3_bucket.b", "expressions": expressions}},
		}}},
	}}}
	index := newConfigBlockIndex(doc)
	require.Equal(t, expressions, index.expressions(doc, `module.a["x"].aws_s3_bucket.b[0]`))
	require.Nil(t, index.expressions(doc, "aws_s3_bucket.b"))
}

// Repeated blocks nested under single blocks (default_action { forward { target_group {} x2 } })
// are found through the plan's one-element lists of the single blocks.
func TestPlanResourceIndex_ListIndicesUnderSingleBlocks(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_lb_listener.l", "mode": "managed", "type": "aws_lb_listener", "name": "l",
     "values": {"default_action": [{"forward": [{"target_group": [
       {"arn": "a",
        "weight": 1},
       {"arn": "b",
        "weight": 2}
     ]}]}]}}
  ]}}
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	got, ok := index.listIndices("aws_lb_listener.l", 9, []string{"default_action", "forward", "target_group", "weight"})
	require.True(t, ok)
	require.Equal(t, []string{"default_action", "forward", "target_group[1]", "weight"}, got)
}

// A search key that already names the element (ingress[1], or forward[0] for a single block) has
// that index consumed, not kept as an attribute after the inferred one.
func TestPlanResourceIndex_ListIndicesExplicitIndex(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_lb_listener.l", "mode": "managed", "type": "aws_lb_listener", "name": "l",
     "values": {"default_action": [{"forward": [{"target_group": [
       {"arn": "a",
        "weight": 1},
       {"arn": "b",
        "weight": 2}
     ]}]}]}}
  ]}}
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	got, ok := index.listIndices("aws_lb_listener.l", 9,
		[]string{"default_action", "0", "forward", "target_group", "1", "weight"})
	require.True(t, ok)
	require.Equal(t, []string{"default_action", "forward", "target_group[1]", "weight"}, got)
}

// The plan's line detection stops before the elements a search key names by index: the indices
// it gives name the elements, wherever the line is. Without them, a line outside the elements
// names the list.
func TestPlanResourceIndex_ListIndicesGivenOutsideElements(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_lb_listener.l", "mode": "managed", "type": "aws_lb_listener", "name": "l",
     "values": {"default_action": [{"forward": [{"target_group": [
       {"arn": "a",
        "weight": 1},
       {"arn": "b",
        "weight": 2}
     ]}]}]}}
  ]}}
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	for _, line := range []int{0, 4, 2} {
		got, ok := index.listIndices("aws_lb_listener.l", line,
			[]string{"default_action", "0", "forward", "0", "target_group", "1", "weight"})
		require.True(t, ok, "line %d", line)
		require.Equal(t, []string{"default_action", "forward", "target_group[1]", "weight"}, got, "line %d", line)
	}
	_, ok := index.listIndices("aws_lb_listener.l", 4, []string{"default_action", "forward", "target_group", "weight"})
	require.False(t, ok)
	_, ok = index.listIndices("aws_lb_listener.l", 4, []string{"default_action", "0", "forward", "0", "target_group", "2"})
	require.False(t, ok, "no third element")
}

// A path goes through a repeated block whether or not it names the single blocks above it by
// index.
func TestInRepeatedBlock(t *testing.T) {
	values := map[string]interface{}{"default_cache_behavior": []interface{}{map[string]interface{}{
		"lambda_function_association": []interface{}{
			map[string]interface{}{"event_type": "origin-request"}, map[string]interface{}{"event_type": "viewer-request"},
		},
		"forwarded_values": []interface{}{map[string]interface{}{"query_string": false}},
	}}}
	tests := map[string]struct {
		path []string
		want bool
	}{
		"repeated":                        {[]string{"default_cache_behavior", "lambda_function_association", "event_type"}, true},
		"repeated, indexed":               {[]string{"default_cache_behavior", "lambda_function_association", "0", "event_type"}, true},
		"repeated under an indexed block": {[]string{"default_cache_behavior", "0", "lambda_function_association", "0", "event_type"}, true},
		"single blocks only":              {[]string{"default_cache_behavior", "0", "forwarded_values", "0", "query_string"}, false},
		"single block":                    {[]string{"default_cache_behavior", "0"}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tt.want, inRepeatedBlock(values, tt.path))
		})
	}
}

// A list argument is not a repeated block: its element index is dropped, so the finding stays on
// the argument, and the blocks above it are still matched.
func TestHCLBlockIndices_ListArgument(t *testing.T) {
	values := map[string]interface{}{"ingress": []interface{}{
		map[string]interface{}{"from_port": float64(22), "cidr_blocks": []interface{}{"10.0.0.0/8", "0.0.0.0/0"}},
		map[string]interface{}{"from_port": float64(80), "cidr_blocks": []interface{}{"10.1.0.0/16", "0.0.0.0/0"}},
	}}
	expressions := map[string]interface{}{"ingress": []interface{}{
		map[string]interface{}{"from_port": map[string]interface{}{"constant_value": float64(80)}},
		map[string]interface{}{
			"from_port":   map[string]interface{}{"constant_value": float64(22)},
			"cidr_blocks": map[string]interface{}{"constant_value": []interface{}{"10.0.0.0/8", "0.0.0.0/0"}},
		},
	}}
	got, ok := hclBlockIndices(values, expressions, []string{"ingress[0]", "cidr_blocks[1]"})
	require.True(t, ok)
	require.Equal(t, []string{"ingress[1]", "cidr_blocks"}, got)
}

// A computed sub-attribute does not weigh in a whole block's ranking, nor makes it undecided.
func TestResolveAttributeOrigin_UnknownChildren(t *testing.T) {
	hints := map[string]interface{}{
		"metadata_options.http_endpoint": map[string]interface{}{"origin": originUnknown},
		"metadata_options.http_tokens":   map[string]interface{}{"origin": originCall, "variable": "tokens"},
		"acl":                            map[string]interface{}{"origin": originUnknown},
	}
	origin, varName := resolveAttributeOrigin(hints, "metadata_options")
	require.Equal(t, originCall, origin)
	require.Equal(t, "tokens", varName)
	origin, _ = resolveAttributeOrigin(hints, "acl")
	require.Equal(t, originUnknown, origin)
	origin, _ = resolveAttributeOrigin(hints, "versioning")
	require.Equal(t, originModuleHardcoded, origin, "an argument the module leaves out is still its own")
}

// The line information the plan document carries in configuration constants is not compared.
func TestHCLBlockIndices_ConstantMapsIgnoreLineInfo(t *testing.T) {
	env := func(value string, line int) map[string]interface{} {
		return map[string]interface{}{"MODE": value, "_dd_lines": map[string]interface{}{"_dd_MODE": map[string]interface{}{"_dd_line": line}}}
	}
	values := map[string]interface{}{"container": []interface{}{
		map[string]interface{}{"environment": env("debug", 40)},
		map[string]interface{}{"environment": env("prod", 41)},
	}}
	expressions := map[string]interface{}{"container": []interface{}{
		map[string]interface{}{"environment": map[string]interface{}{"constant_value": env("prod", 3)}},
		map[string]interface{}{"environment": map[string]interface{}{"constant_value": env("debug", 7)}},
	}}
	got, ok := hclBlockIndices(values, expressions, []string{"container[0]", "environment"})
	require.True(t, ok)
	require.Equal(t, []string{"container[1]", "environment"}, got)
}

func TestHCLResourceSearchKey_Indices(t *testing.T) {
	require.Equal(t, "aws_instance[web].metadata_options[0].http_tokens",
		hclResourceSearchKey("aws_instance.web", []string{"metadata_options", "0", "http_tokens"}))
	require.Equal(t, "data.aws_ami[ubuntu].filter[1].name",
		hclResourceSearchKey("data.aws_ami.ubuntu", []string{"filter", "1", "name"}))
}

// planDetector detects lines in plan files, as the scan's line detector does.
var planDetector = detector.NewDetectLine(0)

// A plan's change objects are told apart by address and deposed key: a resource the plan deletes
// or forgets, only in resource_changes, and a deposed object at the address of a live resource
// each have their own action and import, and an unknown action is known to be unknown.
func TestPlanChanges(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.kept", "mode": "managed", "type": "aws_s3_bucket", "name": "kept", "values": {}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.kept", "mode": "managed", "type": "aws_s3_bucket", "name": "kept",
     "change": {"actions": ["update"]}},
    {"address": "aws_s3_bucket.kept", "mode": "managed", "type": "aws_s3_bucket", "name": "kept", "deposed": "00000001",
     "change": {"actions": ["delete"]}},
    {"address": "aws_s3_bucket.gone", "mode": "managed", "type": "aws_s3_bucket", "name": "gone",
     "change": {"actions": ["delete"], "before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.unplanned", "mode": "managed", "type": "aws_s3_bucket", "name": "unplanned",
     "change": {"actions": ["update", "create"]}},
    {"address": "aws_s3_bucket.forgotten", "mode": "managed", "type": "aws_s3_bucket", "name": "forgotten",
     "change": {"actions": ["forget"], "before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.imported", "mode": "managed", "type": "aws_s3_bucket", "name": "imported",
     "change": {"actions": ["no-op"], "importing": {"id": "imported"}}}
  ]
}`
	changes := newPlanChanges([]byte(plan))
	require.Equal(t, "update", changes.change("aws_s3_bucket.kept", "").action)
	require.Equal(t, "delete", changes.change("aws_s3_bucket.kept", "00000001").action)
	require.Equal(t, "delete", changes.change("aws_s3_bucket.gone", "").action)
	require.Equal(t, "forget", changes.change("aws_s3_bucket.forgotten", "").action, "a forgotten object is not deleted")
	require.Empty(t, changes.change("aws_s3_bucket.unplanned", "").action)
	require.Contains(t, changes.changes, changeObject{address: "aws_s3_bucket.unplanned"}, "an unknown action is kept")
	require.Empty(t, changes.change("aws_s3_bucket.unknown", "").action)
	require.Equal(t, objectChange{action: "no_op", importing: true}, changes.change("aws_s3_bucket.imported", ""))
	require.False(t, changes.change("aws_s3_bucket.kept", "").importing)
	object, ok := changes.at(1)
	require.True(t, ok)
	require.Equal(t, changeObject{address: "aws_s3_bucket.kept", deposed: "00000001"}, object)
	_, ok = changes.at(6)
	require.False(t, ok)

	lines := *utils.SplitLines(plan)
	res, ok := NewPlanResourceIndex(lines).at(10, nil)
	require.True(t, ok)
	require.Equal(t, "00000001", res.Deposed, "a finding detected in a deposed object is on it: %s", lines[9])
	res, ok = NewPlanResourceIndex(lines).at(8, nil)
	require.True(t, ok)
	require.Empty(t, res.Deposed, lines[7])
}

func TestAnchoredChangeObject(t *testing.T) {
	plan := `{
  "resource_changes": [
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b",
     "change": {"actions": ["update"], "before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "deposed": "00000001",
     "change": {"actions": ["delete"], "before": {"acl": "public-read-write"}}}
  ]
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	// The line of the finding is never detected: line is the one of the key's path in the object.
	tests := map[string]struct {
		searchKey string
		want      PlanResource
		line      int
		ok        bool
	}{
		"deposed key": {"deposed={{00000001}}.change.before.acl", PlanResource{
			Address: "aws_s3_bucket.b", Type: "aws_s3_bucket", AttributePath: []string{"acl"}, Deposed: "00000001", Prior: true,
		}, 6, true},
		// The current object holds the address too: an address selects no single change object.
		"address of a deposed object": {"address={{aws_s3_bucket.b}}.change.before.acl", PlanResource{}, 0, false},
		// A value of the prior values only the deposed object holds selects it.
		"prior value of a deposed object": {"acl={{public-read-write}}", PlanResource{
			Address: "aws_s3_bucket.b", Type: "aws_s3_bucket", AttributePath: []string{"acl"}, Deposed: "00000001", Prior: true,
		}, 6, true},
		// No object, or several, holding the value.
		"value no object holds":      {"acl={{private}}", PlanResource{}, 0, false},
		"field several objects hold": {"type={{aws_s3_bucket}}.change.before.acl", PlanResource{}, 0, false},
		"another deposed key":        {"deposed={{00000002}}.change.before.acl", PlanResource{}, 0, false},
		"no anchor":                  {"resource_changes[1].change.before.acl", PlanResource{}, 0, false},
		"literal equals sign":        {"deposed=00000001.change.before.acl", PlanResource{}, 0, false},
		// An anchor whose path does not continue into the change is on an ordinary attribute.
		"attribute anchor": {"deposed={{00000001}}.acl", PlanResource{}, 0, false},
		// No deposed object holds the anchor's value.
		"address of a resource without a deposed object": {"address={{aws_s3_bucket.c}}.change.before.acl", PlanResource{}, 0, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			res, line, ok, _ := anchoredChangeObject(tc.searchKey, reportedResource{}, func() *PlanResourceIndex { return index })
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, res)
			require.Equal(t, tc.line, line)
		})
	}
}

// A finding the plan document or its metadata locates neither indexes the raw plan nor detects its
// line: only an anchored key, a positional key on a change object and a text match need them.
func TestLocatePlanResource_IndexOnlyWhenNeeded(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	noIndex := func() *PlanResourceIndex {
		t.Fatal("the plan is indexed")
		return nil
	}
	res, _, ok := locatePlanResource(file, "bucket[storage]", "aws_s3_bucket", "root",
		func() model.VulnerabilityLines {
			t.Fatal("the line is detected")
			return model.VulnerabilityLines{}
		}, noIndex, func() *planChanges {
			t.Fatal("the change objects are read")
			return nil
		})
	require.True(t, ok)
	require.Equal(t, "aws_s3_bucket.root", res.Address)

	_, ok = planResourceOfChange(newPlanChanges([]byte(planWithModules)), noIndex, 2, planSearchKeyComponents("resource_changes[2].change.after.acl"))
	require.False(t, ok, "no change object at the position")
}

// A finding no HCL maps, on an attribute of a resource's planned values, is reported on the line the
// plan document gives the attribute, the line the raw plan's index gives it, without indexing the
// raw plan. An attribute the planned values lack is reported on a line of its object, which only
// the index tells. A data source read during the plan, named like the managed resource, is reported
// on its own attribute, not on the managed resource's.
func TestMapper_UnmappedIndexOnlyWhenNeeded(t *testing.T) {
	const plan = `{"format_version": "1.2",
 "planned_values": {"root_module": {"resources": [{"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a",
  "values": {"acl": "private", "bucket": "managed-a", "tags": {"Name": "a"}}}]}},
 "resource_changes": [{"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a",
  "change": {"actions": ["create"], "before": null, "after": {"acl": "private", "bucket": "managed-a", "tags": {"Name": "a"}}}}],
 "prior_state": {"format_version": "1.0", "values": {"root_module": {"resources": [{"address": "data.aws_s3_bucket.a", "mode": "data",
  "type": "aws_s3_bucket", "name": "a", "values": {"bucket": "data-a"}}]}}}}`
	tests := map[string]struct {
		attributePath []string
		indexed       bool
		// data is set for a finding on the data source.
		data bool
	}{
		"attribute":                           {[]string{"acl"}, false, false},
		"nested attribute":                    {[]string{"tags", "Name"}, false, false},
		"attribute it lacks":                  {[]string{"versioning"}, true, false},
		"nested one it lacks":                 {[]string{"tags", "Owner"}, true, false},
		"below a scalar value":                {[]string{"acl", "grant"}, true, false},
		"data source named like the resource": {[]string{"bucket"}, false, true},
	}
	d := detector.NewDetectLine(0)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			key := "aws_s3_bucket[a]." + strings.Join(tc.attributePath, ".")
			address, action := "aws_s3_bucket.a", "create"
			if tc.data {
				key, address, action = "data."+key, "data.aws_s3_bucket.a", ""
			}
			file := scanPlanFile(t, "/repo/plan.json", []byte(plan))
			mapper := newTestRegistry().mapping(nil, d).mapper
			var lines model.VulnerabilityLines
			var ok bool
			sections := append(detector.LineInfoSections(file.Kind, key), mapper.LineInfoSections(file)...)
			require.NoError(t, file.UseLineInfoDocumentSections(ctx, sections, func(map[string]interface{}) error {
				lines, ok = mapper.Locate(ctx, file, "terraform", key, "aws_s3_bucket", "a", d)
				return nil
			}))
			require.True(t, ok)
			require.Equal(t, address, lines.TFPlanResource.Address)
			require.Equal(t, action, lines.TFPlanResource.PlanAction)
			_, indexed := mapper.scopeFor(context.Background(), file).memo.Load(planResourceIndexMemo)
			require.Equal(t, tc.indexed, indexed, "the raw plan is indexed")

			want, held := NewPlanResourceIndex(file.Lines()).attributeLineOf(
				&PlanResource{Address: address, Type: "aws_s3_bucket", AttributePath: tc.attributePath})
			require.Equal(t, !tc.indexed, held)
			if held {
				require.Equal(t, want, lines.Line)
			}
			// The plan document read whole, its line markers decoded from JSON, gives the same lines.
			eager := planFileMetadata(t, plan)
			res := &PlanResource{Address: address, Type: "aws_s3_bucket", AttributePath: tc.attributePath}
			line, ok := plannedAttributeLine(eager.LineInfoDocument, res)
			want, held = NewPlanResourceIndex(eager.Lines()).attributeLineOf(res)
			require.Equal(t, [2]any{want, held}, [2]any{line, ok})
		})
	}
}

// resourceLevelPlan holds managed resources (one of them with a deposed object), counted and
// for_each instances, a module instance, and data sources read at apply and during the plan.
const resourceLevelPlan = `{"format_version": "1.2",
 "planned_values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a", "values": {"acl": "private"}},
  {"address": "aws_s3_bucket.c[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "c", "index": 0, "values": {"acl": "private"}},
  {"address": "aws_s3_bucket.e[\"x\"]", "mode": "managed", "type": "aws_s3_bucket", "name": "e", "index": "x", "values": {"acl": "private"}},
  {"address": "data.aws_s3_bucket.apply", "mode": "data", "type": "aws_s3_bucket", "name": "apply", "values": {"bucket": "b"}}],
  "child_modules": [{"address": "module.m[\"k\"]", "resources": [
   {"address": "module.m[\"k\"].aws_s3_bucket.l[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "l", "index": 0,
    "values": {"acl": "private"}}]}]}},
 "resource_changes": [
  {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a",
   "change": {"actions": ["create"], "before": null, "after": {"acl": "private"}}},
  {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a", "deposed": "00000001",
   "change": {"actions": ["delete"], "before": {"acl": "public-read"}, "after": null}},
  {"address": "aws_s3_bucket.c[0]", "mode": "managed", "type": "aws_s3_bucket", "name": "c", "index": 0,
   "change": {"actions": ["create"], "before": null, "after": {"acl": "private"}}},
  {"address": "aws_s3_bucket.e[\"x\"]", "mode": "managed", "type": "aws_s3_bucket", "name": "e", "index": "x",
   "change": {"actions": ["create"], "before": null, "after": {"acl": "private"}}},
  {"address": "data.aws_s3_bucket.apply", "mode": "data", "type": "aws_s3_bucket", "name": "apply",
   "change": {"actions": ["read"], "before": null, "after": {"bucket": "b"}}},
  {"address": "module.m[\"k\"].aws_s3_bucket.l[0]", "module_address": "module.m[\"k\"]", "mode": "managed", "type": "aws_s3_bucket",
   "name": "l", "index": 0, "change": {"actions": ["create"], "before": null, "after": {"acl": "private"}}}],
 "prior_state": {"format_version": "1.0", "values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a", "deposed_key": "00000001",
   "values": {"acl": "public-read"}},
  {"address": "data.aws_s3_bucket.plan", "mode": "data", "type": "aws_s3_bucket", "name": "plan", "values": {"bucket": "p"}}]}}}}`

// valuesNamedPlan has a resource named values before another: the line annotator queues that name
// with the "values" keys of the resources, so the header line marked for the next one is the first's.
const valuesNamedPlan = `{"format_version": "1.2",
 "planned_values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.values", "mode": "managed", "type": "aws_s3_bucket", "name": "values", "values": {"acl": "private"}},
  {"address": "aws_s3_bucket.z", "mode": "managed", "type": "aws_s3_bucket", "name": "z", "values": {"acl": "private"}}]}}}`

// A resource-level finding not mapped to HCL is reported where the raw plan index reports it,
// columns included: the plan is indexed only when the line is not detected on the header line of
// the current object, which the plan document gives, as for a key naming several instances, a
// data source named without its data section (the text matcher lands in another of its objects),
// a deposed object, or a change. A key with the data section is detected in the data source's own
// object.
func TestMapper_UnmappedResourceLevelIndexOnlyWhenNeeded(t *testing.T) {
	tests := map[string]struct {
		plan, key, typ, name, address string
		indexed                       bool
	}{
		"managed resource":       {"", "aws_s3_bucket[a]", "aws_s3_bucket", "a", "aws_s3_bucket.a", false},
		"count instance":         {"", "aws_s3_bucket[c[0]]", "aws_s3_bucket", "c[0]", "aws_s3_bucket.c[0]", false},
		"for_each instance":      {"", `aws_s3_bucket[e["x"]]`, "aws_s3_bucket", `e["x"]`, `aws_s3_bucket.e["x"]`, false},
		"module instance":        {"", `aws_s3_bucket[module.m["k"].l[0]]`, "aws_s3_bucket", `module.m["k"].l[0]`, `module.m["k"].aws_s3_bucket.l[0]`, false},
		"name of an instance":    {"", "aws_s3_bucket[c]", "aws_s3_bucket", "c", "aws_s3_bucket.c[0]", true},
		"data read at apply":     {"", "data.aws_s3_bucket[apply]", "aws_s3_bucket", "apply", "data.aws_s3_bucket.apply", false},
		"data read in plan":      {"", "data.aws_s3_bucket[plan]", "aws_s3_bucket", "plan", "data.aws_s3_bucket.plan", false},
		"data without section":   {"", "aws_s3_bucket[apply]", "data.aws_s3_bucket", "apply", "data.aws_s3_bucket.apply", true},
		"deposed object":         {"", "resource_changes[1]", "aws_s3_bucket", "a", "aws_s3_bucket.a", true},
		"change":                 {"", "resource_changes[0]", "aws_s3_bucket", "a", "aws_s3_bucket.a", true},
		"named values":           {valuesNamedPlan, "aws_s3_bucket[values]", "aws_s3_bucket", "values", "aws_s3_bucket.values", true},
		"after one named values": {valuesNamedPlan, "aws_s3_bucket[z]", "aws_s3_bucket", "z", "aws_s3_bucket.z", true},
	}
	d := detector.NewDetectLine(0)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if tc.plan == "" {
				tc.plan = resourceLevelPlan
			}
			file := scanPlanFile(t, "/repo/plan.json", []byte(tc.plan))
			mapper := newTestRegistry().mapping(nil, d).mapper
			var lines, want model.VulnerabilityLines
			var ok bool
			sections := append(detector.LineInfoSections(file.Kind, tc.key), mapper.LineInfoSections(file)...)
			require.NoError(t, file.UseLineInfoDocumentSections(ctx, sections, func(map[string]interface{}) error {
				lines, ok = mapper.Locate(ctx, file, "terraform", tc.key, tc.typ, tc.name, d)
				// What the raw plan index gives: the detected lines, moved to the object's first line
				// when not in one of its objects.
				res, located := LocatePlanResource(ctx, file, tc.key, tc.typ, tc.name, d, nil)
				require.True(t, located)
				res.readsChange = readsChange(tc.key)
				want = d.DetectLine(ctx, file, tc.key)
				if line := NewPlanResourceIndex(file.Lines()).objectLine(want.Line, &res); line != want.Line {
					relocate(file, &want, line, outputLines(d), tc.key)
				}
				return nil
			}))
			require.True(t, ok)
			require.Equal(t, tc.address, lines.TFPlanResource.Address)
			_, indexed := mapper.scopeFor(context.Background(), file).memo.Load(planResourceIndexMemo)
			require.Equal(t, tc.indexed, indexed, "the raw plan is indexed")
			require.Equal(t, want.Line, lines.Line)
			require.Equal(t, want.VulnerablilityLocation, lines.VulnerablilityLocation)
			require.Equal(t, want.VulnLines, lines.VulnLines)
		})
	}
}

// A key anchored on an address of the plan is on the current object at that address, whatever name
// the rule reported, with the attribute path the key gives below its change: the plan is neither
// indexed nor the line detected for an address without a deposed object, unless the key anchors
// on an ordinary attribute.
func TestLocatePlanResource_AddressAnchor(t *testing.T) {
	file := planFileMetadata(t, planWithModules)
	tests := map[string]struct {
		searchKey, name string
		want            PlanResource
		ok              bool
	}{
		"module resource under another name": {`address={{module.vpc["a"].aws_s3_bucket.logs[0]}}.change.after.tags.Name`, "root", PlanResource{
			Address: `module.vpc["a"].aws_s3_bucket.logs[0]`, Type: "aws_s3_bucket", AttributePath: []string{"tags", "Name"},
		}, true},
		"root resource": {"address={{aws_s3_bucket.root}}.change.before.acl", "root", PlanResource{
			Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", AttributePath: []string{"acl"}, Prior: true,
		}, true},
		// An address the plan has no object at is located by the reported name, as before.
		"address not in the plan": {"address={{aws_s3_bucket.other}}.change.before.acl", "root", PlanResource{
			Address: "aws_s3_bucket.root", Type: "aws_s3_bucket",
		}, true},
		// An anchor on an ordinary attribute, whose value is another resource's address, is not on a
		// change object, whose prior and planned values hold no such attribute: the finding stays on
		// the resource the rule reported, on the attribute the key names below the anchor. The plan is
		// indexed to tell, not the line detected.
		"attribute anchor on another resource's address": {`address={{module.vpc["a"].aws_s3_bucket.logs[0]}}.tags.Name`, "root", PlanResource{
			Address: "aws_s3_bucket.root", Type: "aws_s3_bucket", AttributePath: []string{"tags", "Name"},
		}, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			res, _, ok := locatePlanResource(file, tc.searchKey, "aws_s3_bucket", tc.name,
				func() model.VulnerabilityLines {
					t.Fatal("the line is detected")
					return model.VulnerabilityLines{}
				},
				func() *PlanResourceIndex {
					if !strings.Contains(name, "attribute anchor") {
						t.Fatal("the plan is indexed")
					}
					return NewPlanResourceIndex(file.Lines())
				}, nil)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, res)
		})
	}
}

// A data source's change object is named under its type and its data. type, which names no
// managed resource: the plan document lists a data source read at apply under its bare type, and
// a rule may report it under either.
func TestPlanResourceIndex_ReportedDataSource(t *testing.T) {
	index := NewPlanResourceIndex(planFileMetadata(t, dataSourcePlan).Lines())
	for _, typ := range []string{"aws_s3_bucket", "data.aws_s3_bucket"} {
		span, ok := index.reportedChangeObject(typ, "lookup")
		require.True(t, ok, typ)
		require.Equal(t, "data.aws_s3_bucket.lookup", span.address, typ)
	}
	_, ok := index.reportedChangeObject("data.aws_s3_bucket", "dst")
	require.False(t, ok, "a managed resource is not a data source")
	require.False(t, index.nameConsistent("data.aws_s3_bucket", "lookup", &PlanResource{Address: "aws_s3_bucket.dst"}))
}

func TestAddressType(t *testing.T) {
	tests := map[string][3]string{
		"aws_s3_bucket.b":                       {"aws_s3_bucket", "aws_s3_bucket", "true"},
		`module.vpc["a"].aws_s3_bucket.logs[0]`: {"aws_s3_bucket", "aws_s3_bucket", "true"},
		"data.aws_ami.a":                        {"data.aws_ami", "aws_ami", "true"},
		"module.m.data.aws_ami.a":               {"data.aws_ami", "aws_ami", "true"},
		"module.m":                              {"", "", "false"},
		"00000001":                              {"", "", "false"},
	}
	for address, want := range tests {
		section, typ, ok := addressType(address)
		require.Equal(t, want, [3]string{section, typ, strconv.FormatBool(ok)}, address)
	}
}

// LocatePlanResource locates a positional key as Mapper.Locate does: on the change object at the
// position, a deposed one included, not on the current object the reported name gives.
func TestLocatePlanResource_ChangeByPosition(t *testing.T) {
	file := planFileMetadata(t, `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {"acl": "private"}}
  ]}},
  "resource_changes": [
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
     "change": {"actions": ["update"], "before": {"acl": "public-read"}, "after": {"acl": "private"}}},
    {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "deposed": "00000001",
     "change": {"actions": ["delete"], "before": {"acl": "public-read-write"}, "after": null}}
  ]
}`)
	got, ok := LocatePlanResource(context.Background(), file, "resource_changes[1].change.before.acl", "aws_s3_bucket", "b", planDetector, nil)
	require.True(t, ok)
	require.Equal(t, PlanResource{
		Address: "aws_s3_bucket.b", Type: "aws_s3_bucket", AttributePath: []string{"acl"}, Deposed: "00000001", Prior: true,
	}, got)
}

// A line in another object at the address, its prior state here, is in an element of values that
// need not list the elements as the planned values do: the planned element equal to it is the one,
// and no block is known when none is. Neither is it for a line outside the object at the address.
func TestPlanResourceIndex_ListIndicesOfOtherValues(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_security_group.g", "mode": "managed", "type": "aws_security_group", "name": "g",
     "values": {"ingress": [
       {"from_port": 22},
       {"from_port": 8080}]}}
  ]}},
  "prior_state": {"values": {"root_module": {"resources": [
    {"address": "aws_security_group.g", "mode": "managed", "type": "aws_security_group", "name": "g",
     "values": {"ingress": [
       {"from_port": 8080},
       {"from_port": 22},
       {"from_port": 443}]}}
  ]}}}
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	path := []string{"ingress", "from_port"}
	tests := map[string]struct {
		line int
		want []string
	}{
		"planned element":                   {6, []string{"ingress[0]", "from_port"}},
		"prior element equal to the second": {12, []string{"ingress[1]", "from_port"}},
		"prior element equal to none":       {14, nil},
		"outside the object":                {2, nil},
	}
	for name, tc := range tests {
		got, ok := index.listIndices("aws_security_group.g", tc.line, path)
		require.True(t, ok, name)
		require.Equal(t, tc.want, got, name)
	}
}

// A search key ending in a value anchor (ingress.from_port={{8080}}) gives the element holding the
// value, wherever its line is detected.
func TestPlanResourceIndex_ValueIndices(t *testing.T) {
	index := NewPlanResourceIndex(*utils.SplitLines(`{
  "planned_values": {"root_module": {"resources": [
    {"address": "aws_security_group.g", "type": "aws_security_group", "name": "g",
     "values": {"ingress": [{"from_port": 22}, {"from_port": 8080}, {"from_port": 22}]}}
  ]}}
}`))
	path := []string{"ingress", "from_port"}
	got, ok := index.valueIndices("aws_security_group.g", path, "8080")
	require.True(t, ok)
	require.Equal(t, []string{"ingress[1]", "from_port"}, got)
	for _, value := range []string{"22", "443", ""} {
		_, ok = index.valueIndices("aws_security_group.g", path, value)
		require.False(t, ok, "no single element holds %q", value)
	}
	require.Equal(t, "8080", trailingAnchorValue("aws_security_group[g].ingress.from_port={{8080}}"))
	require.Empty(t, trailingAnchorValue("acl={{public-read}}"), "an anchor on the first segment is no element's")
}

// Of several change objects holding an anchor's value, the one of the resource reported is, when
// it is the only one; else none is, and the finding's change is not known.
func TestAnchoredChangeObject_ReportedHolder(t *testing.T) {
	index := NewPlanResourceIndex(*utils.SplitLines(`{
  "resource_changes": [
    {"address": "aws_s3_bucket.kept", "type": "aws_s3_bucket", "name": "kept", "change": {"before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.other", "type": "aws_s3_bucket", "name": "other", "change": {"before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.this", "type": "aws_s3_bucket", "name": "this", "change": {"before": {"acl": "private"}}}
  ]
}`))
	tests := map[string]struct {
		reported  reportedResource
		want      PlanResource
		ambiguous bool
	}{
		"reported holder": {reportedResource{"aws_s3_bucket", "kept"}, PlanResource{
			Address: "aws_s3_bucket.kept", Type: "aws_s3_bucket", AttributePath: []string{"acl"}, Prior: true,
		}, false},
		"reported resource holding no value": {reportedResource{"aws_s3_bucket", "this"}, PlanResource{}, true},
		"reported type of no holder":         {reportedResource{"aws_instance", "kept"}, PlanResource{}, true},
		// A data source named like a managed holder is not that holder.
		"reported data source of a managed holder": {reportedResource{"data.aws_s3_bucket", "kept"}, PlanResource{}, true},
	}
	for name, tc := range tests {
		res, _, ok, ambiguous := anchoredChangeObject("acl={{public-read}}", tc.reported, func() *PlanResourceIndex { return index })
		require.Equal(t, !tc.ambiguous, ok, name)
		require.Equal(t, tc.ambiguous, ambiguous, name)
		require.Equal(t, tc.want, res, name)
	}
}

// A state lists a deposed object under its deposed_key: a line in the prior_state copy of a deposed
// object is in that deposed object, not in the current one at its address.
func TestPlanResourceIndex_PriorStateDeposedObject(t *testing.T) {
	plan := `{
  "prior_state": {"values": {"root_module": {"resources": [
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "values": {"acl": "public-read"}},
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "deposed_key": "00000001",
     "values": {"acl": "public-read-write"}}
  ]}}},
  "resource_changes": [
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "change": {"before": {"acl": "public-read"}}},
    {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "name": "b", "deposed": "00000001",
     "change": {"before": {"acl": "public-read-write"}}}
  ]
}`
	index := NewPlanResourceIndex(*utils.SplitLines(plan))
	res, ok := index.at(5, nil)
	require.True(t, ok)
	require.Equal(t, "00000001", res.Deposed)
	planned, ok := index.spanOf("aws_s3_bucket.b")
	require.True(t, ok)
	require.Empty(t, planned.deposed, "the deposed copy does not give the planned values")
}

// The values of a data source are its own, never those of the managed resource of its type and
// name. When the plan document does not hold the data section, built only for the findings whose
// search key reads it, they are read from the raw plan: the values it would hold.
func TestResourceValues_DataSection(t *testing.T) {
	whole := planFileMetadata(t, sameNamePlan).LineInfoDocument
	docs, ok := (&jsonParser.Parser{}).ParseLineInfo([]byte(sameNamePlan), "plan.json")
	require.True(t, ok)
	lazy := map[string]interface{}(docs[0])
	require.NotContains(t, lazy, dataKeyword, "the data section is not built")
	index := func() *PlanResourceIndex { return NewPlanResourceIndex(*utils.SplitLines(sameNamePlan)) }
	for name, tc := range map[string]struct {
		address string
		want    map[string]interface{}
	}{
		"managed resource": {"aws_s3_bucket.logs", map[string]interface{}{"acl": "public-read-write", "bucket": "logs"}},
		"data source":      {"data.aws_s3_bucket.logs", map[string]interface{}{"bucket": "logs-lookup"}},
	} {
		res := &PlanResource{Address: tc.address, Type: "aws_s3_bucket"}
		values, held := planResourceValues(whole, res)
		require.True(t, held, name)
		lazyValues := resourceValues(lazy, res, index)
		for attribute, want := range tc.want {
			require.Equal(t, want, values[attribute], name)
			require.Equal(t, want, lazyValues[attribute], name)
		}
		if tc.address != "aws_s3_bucket.logs" {
			require.NotContains(t, values, "acl", "not the managed resource's values")
			require.NotContains(t, lazyValues, "acl", "not the managed resource's values")
		}
	}
	_, held := planResourceValues(lazy, &PlanResource{Address: "data.aws_s3_bucket.logs", Type: "aws_s3_bucket"})
	require.False(t, held)
}

// A header line beginning in another object, or holding another object's values, as two objects on
// one line, is not taken for the object's own: the line it begins with is the one objectLine looks up.
func TestHeaderLines_LineInObject(t *testing.T) {
	const plan = `{"format_version": "1.2",
 "planned_values": {"root_module": {"resources": [
  {"address": "aws_s3_bucket.a", "mode": "managed", "type": "aws_s3_bucket", "name": "a",
   "values": {"acl": "private"}}, {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {"acl": "private"}},
  {"address": "aws_s3_bucket.c", "mode": "managed", "type": "aws_s3_bucket", "name": "c",
   "values": {"acl": "private"}}]}}}`
	file := planFileMetadata(t, plan)
	// Each object is detected on its own header line, so only the guards can reject a and b.
	for name, tc := range map[string]struct {
		line int
		want bool
	}{
		"a": {line: 4, want: false},
		"b": {line: 4, want: false},
		"c": {line: 6, want: true},
	} {
		res := &PlanResource{Address: "aws_s3_bucket." + name, Type: "aws_s3_bucket"}
		_, ok := headerLines(file, res, func() model.VulnerabilityLines { return model.VulnerabilityLines{Line: tc.line} })
		require.Equal(t, tc.want, ok, name)
	}
}

// A header line is the object's at an address when the object's "address" member above it, or its
// opening line, holds that address, escaped or not; never across the object's first line.
func TestHeaderOwnedBy(t *testing.T) {
	lines := utils.SplitLines(`[
  {
    "address": "aws_s3_bucket.values",
    "name": "values",
    "values": {}
  },
  {
    "address": "aws_s3_bucket.e[\"x<\"]",
    "index": "x<",
    "values": {}
  },
  {
    "name": "z",
    "values": {}
  },
  {"address": "aws_s3_bucket.w",
   "values": {}}
]`)
	tests := map[string]struct {
		header  int
		address string
		want    bool
	}{
		"own address":           {5, "aws_s3_bucket.values", true},
		"another address":       {5, "aws_s3_bucket.z", false},
		"escaped address":       {10, `aws_s3_bucket.e["x<"]`, true},
		"no address in object":  {14, "aws_s3_bucket.z", false},
		"on the opening line":   {17, "aws_s3_bucket.w", true},
		"opening line, another": {17, "aws_s3_bucket.values", false},
	}
	for name, tc := range tests {
		require.Equal(t, tc.want, headerOwnedBy(*lines, tc.header, tc.address), name)
	}
}
