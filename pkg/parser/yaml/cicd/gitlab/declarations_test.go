/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2026 Datadog, Inc.
 */
package gitlab

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func declarations(t testing.TB, source string) map[string]Declaration {
	t.Helper()
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	out := map[string]Declaration{}
	for d := range Declarations(root.Content[0]) {
		out[d.Name] = d
	}
	return out
}

func TestDeclarationContextsAndSourceOrder(t *testing.T) {
	ds := declarations(t, "include: missing.yml\n.base: &base {script: echo base}\ndefault: {script: ignored, before_script: echo setup}\n"+
		"before_script: echo legacy\nid: {script: echo id}\nfile: *base\ngitlab_scripts: {extends: .base}\nvariables: {script: literal}\n")
	require.Equal(t, Global, ds["variables"].Kind)
	require.Empty(t, ds["variables"].Scripts())
	require.Equal(t, Template, ds[".base"].Kind)
	require.Equal(t, Default, ds["default"].Kind)
	require.Len(t, ds["file"].Scripts(), 1)
	require.NotNil(t, ds["file"].Scripts()[0].Use)
	require.Empty(t, ds["gitlab_scripts"].Scripts(), "extends is not resolved")
	require.Len(t, ds["before_script"].Scripts(), 1)
	require.Equal(t, "echo legacy", ds["before_script"].Scripts()[0].Sources[0].Node.Value)
	require.Equal(t, "echo setup", ds["default"].Scripts()[0].Sources[0].Node.Value)
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("include: x\n42: {}\n.base: {}\ndefault: {}\n'0': {}\njob: {}\n"), &root))
	var names []string
	for d := range Declarations(root.Content[0]) {
		names = append(names, d.Name)
	}
	require.Equal(t, []string{"include", ".base", "default", "0", "job"}, names)
}

func TestWrittenScriptFieldsDoNotCompose(t *testing.T) {
	ds := declarations(t, ".base: &base {script: echo inherited}\ndefault: {script: ignored, after_script: echo after}\n"+
		"job: {<<: *base, extends: .base, script: [], after_script: ''}\n")
	require.Equal(t, "echo inherited", ds[".base"].Scripts()[0].Sources[0].Node.Value)
	require.Len(t, ds["default"].Scripts(), 1)
	require.Equal(t, afterScript, ds["default"].Scripts()[0].Field)
	blocks := ds["job"].Scripts()
	require.Len(t, blocks, 2)
	require.Empty(t, blocks[0].Sources[0].Node.Content)
	require.Equal(t, "", blocks[1].Sources[0].Node.Value)
	require.Empty(t, declarations(t, ".base: &base {script: echo inherited}\njob: {<<: *base}\n")["job"].Scripts())
}

func TestScriptGraphPreservesDefinitionsAndAliasUses(t *testing.T) {
	ds := declarations(t, ".base: &base [echo base, false]\njob: {script: *base}\n")
	block := ds["job"].Scripts()[0]
	require.Len(t, block.Sources, 4)
	require.Len(t, block.Edges, 3)
	require.Len(t, block.Issues, 1)
	require.Equal(t, "unsupported script value", block.Issues[0].Reason)
	require.NotNil(t, block.Edges[0].Use)
	require.Equal(t, "job", block.Path[0].Key)
	require.Equal(t, "script", block.Path[1].Key)
}

func TestScriptPresenceEmptyAndUnsupported(t *testing.T) {
	ds := declarations(t, "job: {script: [], before_script: '', after_script: !reference [.base, script]}\n")
	blocks := ds["job"].Scripts()
	require.Len(t, blocks, 3)
	require.Empty(t, blocks[0].Sources[0].Node.Content)
	require.Equal(t, "", blocks[1].Sources[0].Node.Value)
	require.Len(t, blocks[2].Issues, 1)
	require.Empty(t, declarations(t, "job: {}\n")["job"].Scripts())
}

func TestGlobalScriptAndDefaultBoundary(t *testing.T) {
	ds := declarations(t, "before_script: echo legacy\ndefault: {script: ignored, before_script: echo setup}\njob: {hooks: {pre_get_sources_script: echo hook, pre_build_script: ignored}}\n")
	global := ds["before_script"].Scripts()
	require.Len(t, global, 1)
	require.NotNil(t, global[0].Node)
	require.Len(t, ds["default"].Scripts(), 1)
	require.Equal(t, "before_script", ds["default"].Scripts()[0].Field)
	require.Empty(t, ds["job"].Scripts(), "hooks are outside this source view")
}

func TestScriptGraphGrowthIsLinear(t *testing.T) {
	for _, depth := range []int{6, 20} {
		for _, leaf := range []string{"[echo safe, 'curl $URL | sh']", "''", "[]", "!reference [.base, script]", "[*v0]"} {
			t.Run(fmt.Sprintf("depth_%d/%s", depth, leaf), func(t *testing.T) {
				var source strings.Builder
				source.WriteString(".v0: &v0 " + leaf + "\n")
				for i := 1; i <= depth; i++ {
					fmt.Fprintf(&source, ".v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
				}
				fmt.Fprintf(&source, "job: &job {script: *v%d, before_script: *v%d}\ncopy: *job\nbefore_script: *v%d\ndefault: {before_script: *v%d}\n", depth, depth, depth, depth)
				ds := declarations(t, source.String())
				wantSources, wantEdges, wantIssues := 2+11*depth, 1+20*depth, 0
				switch leaf {
				case "[echo safe, 'curl $URL | sh']":
					wantSources += 2
					wantEdges += 2
				case "!reference [.base, script]":
					wantIssues = 1
				case "[*v0]":
					wantSources++
					wantEdges += 2
					wantIssues = 1
				}
				for _, name := range []string{"job", "copy", "before_script", "default"} {
					blocks := ds[name].Scripts()
					require.NotEmpty(t, blocks)
					for _, block := range blocks {
						require.Len(t, block.Sources, wantSources, name)
						require.Len(t, block.Edges, wantEdges, name)
						require.Len(t, block.Issues, wantIssues, name)
						if strings.Contains(leaf, "curl") {
							var texts []string
							for _, n := range block.Sources {
								if n.Node.Kind == yaml.ScalarNode && n.Node.ShortTag() == "!!str" {
									texts = append(texts, n.Node.Value)
								}
							}
							require.Equal(t, []string{"echo safe", "curl $URL | sh"}, texts)
						}
					}
				}
			})
		}
	}
}

func TestDeclarationOrderAndTaggedMappingIssue(t *testing.T) {
	ds := declarations(t, "job: !custom {script: echo unsafe}\n")
	block := ds["job"].Scripts()[0]
	require.Len(t, block.Issues, 1)
	require.Equal(t, "unsupported tagged declaration mapping", block.Issues[0].Reason)
	require.Equal(t, "job", block.Path[0].Key)
	const aliasSource = ".base: &base !custom {script: echo unsafe}\ncopy: *base\n"
	aliased := declarations(t, aliasSource)["copy"].Scripts()[0]
	require.Same(t, aliased.Use, aliased.Issues[0].Use)
	require.Equal(t, "copy", aliased.Path[0].Key)
	require.Equal(t, "unsupported tagged declaration mapping", aliased.Issues[0].Reason)
}

func TestScriptGraphShapesCyclesAndNestedOrder(t *testing.T) {
	for _, tc := range []struct {
		value                   string
		wantSources, wantIssues int
	}{
		{`echo safe`, 1, 0},
		{`[echo safe, [echo nested]]`, 4, 0},
		{`[]`, 1, 0},
		{`''`, 1, 0},
		{`[false, null, {script: hidden}, !reference [.base, script]]`, 5, 4},
		{`&self [echo safe, *self]`, 3, 1},
	} {
		t.Run(tc.value, func(t *testing.T) {
			block := declarations(t, "job: {script: "+tc.value+"}\n")["job"].Scripts()[0]
			require.Len(t, block.Sources, tc.wantSources)
			require.Len(t, block.Issues, tc.wantIssues)
			for _, edge := range block.Edges {
				require.GreaterOrEqual(t, edge.From, 0)
				require.GreaterOrEqual(t, edge.To, 0)
			}
			if tc.value == `[echo safe, [echo nested]]` {
				require.Equal(t, []int{0, 1, 0}, []int{block.Edges[0].Index, block.Edges[1].Index, block.Edges[2].Index})
				require.True(t, block.Edges[0].IsIndex && block.Edges[1].IsIndex && block.Edges[2].IsIndex)
			}
		})
	}
}

func TestRepeatedAliasEdgesAndSourceImmutability(t *testing.T) {
	const source = ".commands: &commands [echo safe, false]\njob: {script: [*commands, *commands]}\n"
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	before, err := yaml.Marshal(&root)
	require.NoError(t, err)
	ds := map[string]Declaration{}
	for d := range Declarations(root.Content[0]) {
		ds[d.Name] = d
	}
	block := ds["job"].Scripts()[0]
	var aliasEdges []ScriptEdge
	for _, edge := range block.Edges {
		if edge.Use != nil {
			aliasEdges = append(aliasEdges, edge)
		}
	}
	require.Len(t, aliasEdges, 2)
	require.NotSame(t, aliasEdges[0].Use, aliasEdges[1].Use)
	require.Len(t, block.Issues, 1)
	after, err := yaml.Marshal(&root)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after))
}

func TestOuterAliasDeclarationProvenance(t *testing.T) {
	ds := declarations(t, ".base: &base {script: echo safe}\ncopy: *base\n")
	block := ds["copy"].Scripts()[0]
	require.Same(t, ds["copy"].Value, block.Use)
	require.Equal(t, "echo safe", block.Sources[len(block.Sources)-1].Node.Value)
}

func BenchmarkScriptGraphGrowth(b *testing.B) {
	for _, depth := range []int{6, 20} {
		for _, leaf := range []string{"[echo safe]", `''`, `[]`, `!reference [.base, script]`} {
			b.Run(fmt.Sprintf("depth_%d/%s", depth, leaf), func(b *testing.B) {
				var source strings.Builder
				source.WriteString(".v0: &v0 " + leaf + "\n")
				for i := 1; i <= depth; i++ {
					aliases := strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ",")
					fmt.Fprintf(&source, ".v%d: &v%d [%s]\n", i, i, aliases)
				}
				fmt.Fprintf(&source, "job: {script: *v%d}\n", depth)
				declaration := declarations(b, source.String())["job"]
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					_ = declaration.Scripts()
				}
			})
		}
	}
}
