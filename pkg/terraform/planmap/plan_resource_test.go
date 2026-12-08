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
