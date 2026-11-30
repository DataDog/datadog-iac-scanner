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

func parsed(t testing.TB, source string) *yaml.Node {
	t.Helper()
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	return root.Content[0]
}

func TestDeclarationInventoryAndScriptContexts(t *testing.T) {
	root := parsed(t, "include: missing.yml\n.base: &base {script: echo base}\ndefault: {script: ignored, before_script: echo setup}\n"+
		"before_script: echo legacy\nid: {script: echo id}\nfile: *base\nvariables: {script: literal}\n")
	var names []string
	for d := range Declarations(root) {
		names = append(names, d.Name)
	}
	require.Equal(t, []string{"include", ".base", "default", "before_script", "id", "file", "variables"}, names)
	v := Scripts(root)
	require.Len(t, v.Blocks, 5)
	require.Equal(t, []string{".base", "default", "before_script", "id", "file"}, []string{v.Blocks[0].Path[0].Key, v.Blocks[1].Path[0].Key, v.Blocks[2].Path[0].Key, v.Blocks[3].Path[0].Key, v.Blocks[4].Path[0].Key})
	require.Equal(t, "before_script", v.Blocks[1].Field)
	require.Same(t, v.Blocks[4].Use, root.Content[11])
	require.Empty(t, v.DeclarationIssues)
}

func TestSharedGraphAcrossFieldsJobsAndAliases(t *testing.T) {
	root := parsed(t, ".commands: &commands [echo safe, false]\njob: &job {script: *commands, before_script: *commands}\ncopy: *job\n"+
		"before_script: *commands\ndefault: {script: ignored, after_script: *commands}\n")
	before, err := yaml.Marshal(root)
	require.NoError(t, err)
	v := Scripts(root)
	require.Len(t, v.Blocks, 6)
	require.Len(t, v.Sources, 7, "one node graph is shared across every field and declaration")
	require.Len(t, v.Edges, 6)
	require.Len(t, v.Issues, 1)
	require.Equal(t, "unsupported script value", v.Issues[0].Reason)
	require.Len(t, v.DeclarationIssues, 0)
	require.Equal(t, "copy", v.Blocks[2].Path[0].Key)
	require.Equal(t, "script", v.Blocks[2].Path[1].Key)
	require.Same(t, v.Blocks[2].Use, root.Content[5])
	require.Len(t, v.Outgoing[0], 1)
	require.Len(t, v.ScriptIssues(3), 1)
	after, err := yaml.Marshal(root)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after), "view construction does not mutate YAML")
}

func TestPresenceEmptyCycleAndUnsupportedProvenance(t *testing.T) {
	root := parsed(t, "job: {script: [], before_script: '', after_script: !reference [.base, script]}\ncycle: {script: &self [echo safe, *self]}\n")
	v := Scripts(root)
	require.Len(t, v.Blocks, 4)
	for _, block := range v.Blocks[:2] {
		require.GreaterOrEqual(t, block.Root, 0)
	}
	require.Empty(t, v.ScriptIssues(v.Blocks[0].Root))
	require.Equal(t, "", v.Sources[v.Blocks[1].Root].Value)
	require.Equal(t, "unsupported script value", v.Issues[0].Reason)
	var cycle *Issue
	for i := range v.Issues {
		if v.Issues[i].Reason == "cyclic script alias" {
			cycle = &v.Issues[i]
		}
	}
	require.NotNil(t, cycle)
	require.NotNil(t, cycle.Use)
	require.Contains(t, v.ScriptIssues(cycle.Source), *cycle)
}

func TestSourceContextBoundariesAndNestedOrder(t *testing.T) {
	root := parsed(t, "default: {script: ignored, before_script: setup}\n"+
		".base: &base {script: [echo base, [echo nested]]}\n"+
		"job: {<<: *base, extends: .base, script: [echo job, 'curl $URL | sh'], hooks: {pre_get_sources_script: ignored}}\n"+
		"before_script: echo global\n")
	v := Scripts(root)
	require.Len(t, v.Blocks, 4)
	require.Equal(t, []string{"default", ".base", "job", "before_script"}, []string{v.Blocks[0].Path[0].Key, v.Blocks[1].Path[0].Key, v.Blocks[2].Path[0].Key, v.Blocks[3].Path[0].Key})
	require.Equal(t, []string{"before_script", "script", "script", "before_script"}, []string{v.Blocks[0].Field, v.Blocks[1].Field, v.Blocks[2].Field, v.Blocks[3].Field})
	require.Equal(t, []int{0, 1}, []int{v.Outgoing[v.Blocks[1].Root][0].Index, v.Outgoing[v.Blocks[1].Root][1].Index})
	require.Equal(t, []int{0, 1}, []int{v.Outgoing[v.Blocks[2].Root][0].Index, v.Outgoing[v.Blocks[2].Root][1].Index})
	require.NotSame(t, &v.Blocks[1].Path[0], &v.Blocks[2].Path[0], "each context owns its path value")
	require.Equal(t, []string{"echo job", "curl $URL | sh"}, []string{v.Sources[v.Outgoing[v.Blocks[2].Root][0].To].Value, v.Sources[v.Outgoing[v.Blocks[2].Root][1].To].Value})
	v.Blocks[2].Path[0].Key = "changed"
	require.Equal(t, ".base", v.Blocks[1].Path[0].Key, "mutating one context path does not affect another")
}

func TestUnsupportedChildrenKeepSupportedNeighbors(t *testing.T) {
	v := Scripts(parsed(t, "job: {script: [echo safe, false, null, {script: hidden}, !reference [.base, script], 'curl $URL | sh']}\n"))
	require.Len(t, v.Blocks, 1)
	require.Len(t, v.Issues, 4)
	var stringsFound []string
	for _, node := range v.Sources {
		if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str" {
			stringsFound = append(stringsFound, node.Value)
		}
	}
	require.Equal(t, []string{"echo safe", "curl $URL | sh"}, stringsFound)
}

func TestTaggedDeclarationIssuesAreTyped(t *testing.T) {
	root := parsed(t, ".base: &base !custom {script: echo unsafe}\njob: !custom {script: echo unsafe}\ncopy: *base\n")
	v := Scripts(root)
	require.Empty(t, v.Blocks)
	require.Len(t, v.DeclarationIssues, 3)
	require.Equal(t, "unsupported tagged declaration mapping", v.DeclarationIssues[0].Reason)
	require.Equal(t, "job", v.DeclarationIssues[1].Declaration.Name)
	require.Equal(t, "copy", v.DeclarationIssues[2].Declaration.Name)
	require.Same(t, root.Content[5], v.DeclarationIssues[2].Use)
	require.NotNil(t, v.DeclarationIssues[2].Node, "alias target is tagged mapping; retain actual resolved node")
}

func TestDefinitionIssueDoesNotDependOnFirstAliasContext(t *testing.T) {
	for _, source := range []string{
		".bad: &bad [false]\na: {script: *bad}\nb: {script: *bad}\n",
		".bad: &bad [false]\nb: {script: *bad}\na: {script: *bad}\n",
	} {
		v := Scripts(parsed(t, source))
		require.Len(t, v.Issues, 1)
		require.Nil(t, v.Issues[0].Use, "definition issue is independent of whichever field reached it first")
		require.Len(t, v.Edges, 3)
		var aliasUses []*yaml.Node
		for _, edge := range v.Edges {
			if edge.Use != nil {
				aliasUses = append(aliasUses, edge.Use)
			}
		}
		require.Len(t, aliasUses, 2)
		require.NotSame(t, aliasUses[0], aliasUses[1])
	}
}

func TestGraphUnionCountsAndAliasedMappingSelection(t *testing.T) {
	for _, n := range []int{100, 1000, 10000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var source strings.Builder
			fmt.Fprintf(&source, ".commands: &commands [%s]\n", strings.TrimSuffix(strings.Repeat("echo safe,", n), ","))
			for i := 0; i < n; i++ {
				fmt.Fprintf(&source, "job%d: {script: *commands}\n", i)
			}
			v := Scripts(parsed(t, source.String()))
			require.Len(t, v.Sources, 2*n+1)
			require.Len(t, v.Edges, 2*n)
			require.Len(t, v.Blocks, n)
		})
	}

	const copies = 1000
	var source strings.Builder
	source.WriteString(".job: &job {script: [echo safe], before_script: echo setup")
	for i := 0; i < copies; i++ {
		// A large mapping stresses selection caching across whole-job aliases.
		fmt.Fprintf(&source, ", key%d: ignored", i)
	}
	source.WriteString("}\n")
	for i := 0; i < copies; i++ {
		fmt.Fprintf(&source, "copy%d: *job\n", i)
	}
	v := Scripts(parsed(t, source.String()))
	require.Len(t, v.Blocks, 2*copies+2)
	require.Len(t, v.Sources, 3, "field selection is cached for a shared job mapping")
	for _, block := range v.Blocks[2:] {
		require.NotNil(t, block.Use)
	}
}

func TestSharedGraphGrowthIsLinear(t *testing.T) {
	for _, depth := range []int{6, 20} {
		for _, leaf := range []string{"[echo safe, 'curl $URL | sh']", "''", "[]", "!reference [.base, script]", "[*v0]"} {
			t.Run(fmt.Sprintf("depth_%d/%s", depth, leaf), func(t *testing.T) {
				var source strings.Builder
				source.WriteString(".v0: &v0 " + leaf + "\n")
				for i := 1; i <= depth; i++ {
					fmt.Fprintf(&source, ".v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
				}
				fmt.Fprintf(&source, "job: &job {script: *v%d, before_script: *v%d}\ncopy: *job\nbefore_script: *v%d\ndefault: {before_script: *v%d}\n", depth, depth, depth, depth)
				v := Scripts(parsed(t, source.String()))
				wantSources, wantEdges, wantIssues := 5+11*depth, 4+20*depth, 0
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
				require.Len(t, v.Sources, wantSources)
				require.Len(t, v.Edges, wantEdges)
				require.Len(t, v.Issues, wantIssues)
			})
		}
	}
}

func BenchmarkScriptGraphByJobs(b *testing.B) {
	for _, count := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			var source strings.Builder
			fmt.Fprintf(&source, ".commands: &commands [%s]\n", strings.TrimSuffix(strings.Repeat("echo safe,", count), ","))
			for i := 0; i < count; i++ {
				fmt.Fprintf(&source, "job%d: {script: *commands}\n", i)
			}
			var root yaml.Node
			require.NoError(b, yaml.Unmarshal([]byte(source.String()), &root))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_ = Scripts(root.Content[0])
			}
		})
	}
}
