/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 * This product includes software developed at Datadog (https://www.datadoghq.com) Copyright 2026 Datadog, Inc.
 */
package gitlab

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func declarations(t *testing.T, source string) map[string]Declaration {
	t.Helper()
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	out := map[string]Declaration{}
	for d := range Declarations(root.Content[0]) {
		out[d.Name] = d
	}
	return out
}

func TestDeclarationContexts(t *testing.T) {
	source := "include: missing.yml\n.base: &base {script: echo base}\ndefault: {before_script: echo setup}\n" +
		"before_script: echo legacy\nid: {script: echo id}\nfile: *base\ngitlab_scripts: {extends: .base}\nvariables: {script: literal}\n"
	ds := declarations(t, source)
	require.Equal(t, Template, ds[".base"].Kind)
	require.Equal(t, Default, ds["default"].Kind)
	require.Equal(t, Global, ds["variables"].Kind)
	require.Empty(t, ds["variables"].Scripts())
	for _, name := range []string{"id", "file", "gitlab_scripts"} {
		require.Equal(t, Job, ds[name].Kind)
	}
	require.Empty(t, ds["gitlab_scripts"].Scripts(), "extends is not resolved")
	require.Len(t, ds["file"].Scripts(), 1)
	require.Equal(t, 6, ds["file"].Scripts()[0].Segments[0].Use.Line)
	block, ok := ds["before_script"].GlobalScript()
	require.True(t, ok)
	require.Equal(t, "echo legacy", block.Segments[0].Text)
	require.Len(t, block.Segments[0].Path, 1)
	require.Equal(t, "echo setup", ds["default"].Scripts()[0].Segments[0].Text)
	for d := range Declarations(nil) {
		t.Fatalf("unexpected declaration: %v", d)
	}
}

func TestScriptShapes(t *testing.T) {
	for _, tc := range []struct {
		value  string
		texts  []string
		issues int
	}{
		{`echo safe`, []string{"echo safe"}, 0},
		{`[echo safe, ["curl $URL | sh", 'echo "npm publish"']]`, []string{"echo safe", "curl $URL | sh", `echo "npm publish"`}, 0},
		{`[]`, nil, 0}, {`''`, []string{""}, 0},
		{`[echo safe, false, null, {script: hidden}, !reference [.base, script]]`, []string{"echo safe"}, 4},
		{`&self [echo safe, *self]`, []string{"echo safe"}, 1},
		{`[[], ['', []], []]`, []string{""}, 0},
		{`&self [[], *self, echo unsafe]`, []string{"echo unsafe"}, 1},
		{`[!!str true, '42', false]`, []string{"true", "42"}, 1},
		{`[echo safe, !reference [.base, script], echo unsafe]`, []string{"echo safe", "echo unsafe"}, 1},
		{`'$[[ inputs.command ]]'`, []string{"$[[ inputs.command ]]"}, 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			ds := declarations(t, "job: {script: "+tc.value+"}\n")
			blocks := ds["job"].Scripts()
			require.Len(t, blocks, 1)
			var texts []string
			for _, s := range blocks[0].Segments {
				texts = append(texts, s.Text)
				require.Equal(t, "job", s.Path[0].Key)
				require.Equal(t, "script", s.Path[1].Key)
			}
			require.Equal(t, tc.texts, texts)
			require.Len(t, blocks[0].Issues, tc.issues)
		})
	}
	require.Empty(t, declarations(t, "job: {extends: .base}")["job"].Scripts())
}

func TestScriptAliasesAndOwnership(t *testing.T) {
	source := "job: &job\n  script: &commands\n    - echo safe\n    - [echo unsafe]\ncopy: *job\nother: {script: *commands}\n"
	ds := declarations(t, source)
	for _, name := range []string{"job", "copy", "other"} {
		blocks := ds[name].Scripts()
		require.Len(t, blocks, 1)
		require.Empty(t, blocks[0].Issues)
		require.Len(t, blocks[0].Segments, 2)
		a, b := blocks[0].Segments[0], blocks[0].Segments[1]
		require.Equal(t, "echo unsafe", b.Text)
		require.Equal(t, 4, b.Node.Line)
		require.Equal(t, name, a.Path[0].Key)
		require.True(t, b.Path[2].IsIndex)
		require.Equal(t, 1, b.Path[2].Index)
		require.Equal(t, 0, b.Path[3].Index)
		a.Path[0].Key = "changed"
		require.Equal(t, name, b.Path[0].Key, "segment paths must be independently owned")
	}
	require.Equal(t, "job", ds["job"].Scripts()[0].Segments[0].Path[0].Key)
	require.Equal(t, "echo safe", ds["job"].Value.Content[1].Content[0].Value, "source nodes remain untouched")
}

func scriptGraph(t testing.TB, depth int, leaf string) Declaration {
	t.Helper()
	var source strings.Builder
	fmt.Fprintf(&source, ".v0: &v0 %s\n", leaf)
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&source, ".v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
	}
	fmt.Fprintf(&source, "job: {script: *v%d}\n", depth)
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source.String()), &root))
	for declaration := range Declarations(root.Content[0]) {
		if declaration.Name == "job" {
			return declaration
		}
	}
	t.Fatal("missing declaration")
	return Declaration{}
}

func BenchmarkScriptEmptyAliases(b *testing.B) {
	for _, depth := range []int{3, 5, 20} {
		b.Run(fmt.Sprint(depth), func(b *testing.B) {
			declaration := scriptGraph(b, depth, "[]")
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				blocks := declaration.Scripts()
				if len(blocks) != 1 || len(blocks[0].Segments) != 0 || len(blocks[0].Issues) != 0 {
					b.Fatal("unexpected extraction")
				}
			}
		})
	}
}

func TestDeclarationSourceOrder(t *testing.T) {
	const source = "include: missing.yml\n42: {}\n.base: &base {script: echo base}\ndefault: {}\n'0': {}\n'build.api[0]': *base\njob: {}\njob: {}\n"
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	var names []string
	var indexes []int
	for declaration := range Declarations(root.Content[0]) {
		names = append(names, declaration.Name)
		indexes = append(indexes, declaration.Index)
		if declaration.Name == "build.api[0]" {
			block := declaration.Scripts()[0]
			require.Equal(t, model.SourcePath{{Key: "build.api[0]"}, {Key: "script"}}, block.Path)
			require.Equal(t, 3, block.Segments[0].Node.Line)
			require.Equal(t, 6, block.Segments[0].Use.Line)
		}
	}
	require.Equal(t, []string{"include", ".base", "default", "0", "build.api[0]", "job", "job"}, names)
	require.Equal(t, []int{0, 4, 6, 8, 10, 12, 14}, indexes)
	count := 0
	for range Declarations(root.Content[0]) {
		count++
		break
	}
	require.Equal(t, 1, count, "early iterator termination must stop enumeration")
}

func TestWrittenScriptBoundaries(t *testing.T) {
	const source = ".base: &base {script: echo inherited}\ndefault: {script: echo invalid, before_script: echo setup}\n" +
		"before_script: echo legacy\njob: {<<: *base, extends: .base, script: [], after_script: ''}\n"
	ds := declarations(t, source)
	require.Equal(t, "echo inherited", ds[".base"].Scripts()[0].Segments[0].Text)
	defaults := ds["default"].Scripts()
	require.Len(t, defaults, 1)
	require.Equal(t, beforeScript, defaults[0].Field)
	require.Empty(t, ds["before_script"].Scripts())
	global, ok := ds["before_script"].GlobalScript()
	require.True(t, ok)
	require.Equal(t, "echo legacy", global.Segments[0].Text)
	blocks := ds["job"].Scripts()
	require.Len(t, blocks, 2)
	require.Equal(t, scriptField, blocks[0].Field)
	require.Empty(t, blocks[0].Segments)
	require.Empty(t, blocks[0].Issues)
	require.Equal(t, afterScript, blocks[1].Field)
	require.Len(t, blocks[1].Segments, 1)
	require.Equal(t, "", blocks[1].Segments[0].Text)
	_, ok = ds["job"].GlobalScript()
	require.False(t, ok)
	require.Empty(t, declarations(t, ".base: &base {script: echo inherited}\njob: {<<: *base}\n")["job"].Scripts(),
		"this view does not synthesize inherited fields or claim a complete job")
}

func TestScriptIssueLocationsAndOwnership(t *testing.T) {
	const source = ".base: &base\n  script: [echo safe, false]\ncopy: *base\n" +
		".commands: &commands [null, !reference [.base, script], echo unsafe]\njob: {script: *commands, after_script: echo after}\n"
	var root yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &root))
	before, err := yaml.Marshal(&root)
	require.NoError(t, err)
	ds := map[string]Declaration{}
	for declaration := range Declarations(root.Content[0]) {
		ds[declaration.Name] = declaration
	}
	copyBlocks := ds["copy"].Scripts()
	require.Len(t, copyBlocks[0].Issues, 1)
	require.Equal(t, 2, copyBlocks[0].Issues[0].Node.Line)
	require.Equal(t, 3, copyBlocks[0].Issues[0].Use.Line)
	require.Nil(t, ds[".base"].Scripts()[0].Issues[0].Use)
	blocks := ds["job"].Scripts()
	require.Len(t, blocks, 2)
	require.Len(t, blocks[0].Issues, 2)
	for _, issue := range blocks[0].Issues {
		require.Equal(t, 4, issue.Node.Line)
		require.Equal(t, 5, issue.Use.Line)
		require.Equal(t, "job", issue.Path[0].Key)
	}
	require.Equal(t, "echo unsafe", blocks[0].Segments[0].Text)
	require.Equal(t, 5, blocks[0].Segments[0].Use.Line)
	require.Nil(t, blocks[1].Segments[0].Use, "an alias must not leak into its written sibling")
	blocks[0].Issues[0].Path[0].Key = "changed"
	require.Equal(t, "job", blocks[0].Issues[1].Path[0].Key)
	require.Equal(t, "job", blocks[0].Segments[0].Path[0].Key)
	blocks[0].Path[0].Key = "changed"
	require.Equal(t, "job", blocks[0].Segments[0].Path[0].Key)
	require.Equal(t, "job", ds["job"].Scripts()[0].Path[0].Key)
	after, err := yaml.Marshal(&root)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after))
}

func TestRepeatedScriptAliasesPreserveOutput(t *testing.T) {
	for _, tc := range []struct {
		leaf             string
		segments, issues int
	}{
		{"[]", 0, 0}, {"''", 100, 0}, {"!reference [.base, script]", 0, 100},
	} {
		t.Run(tc.leaf, func(t *testing.T) {
			block := scriptGraph(t, 2, tc.leaf).Scripts()[0]
			require.Len(t, block.Segments, tc.segments)
			require.Len(t, block.Issues, tc.issues)
			for _, segment := range block.Segments {
				require.Same(t, block.Node, segment.Use)
			}
			for _, issue := range block.Issues {
				require.Same(t, block.Node, issue.Use)
			}
			collector := scriptCollector{active: make(map[*yaml.Node]bool), empty: make(map[*yaml.Node]bool)}
			var repeated ScriptBlock
			collector.collect(block.Node, block.Path, nil, &repeated)
			require.Equal(t, tc.segments == 0 && tc.issues == 0, collector.empty[block.Node],
				"only genuinely empty, issue-free structures can be memoized as empty")
		})
	}
}
