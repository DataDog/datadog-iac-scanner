/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestExtensions_MatchedFilesRegex tests the functions [MatchedFilesRegex()] and all the methods called by them
func TestExtensions_MatchedFilesRegex(t *testing.T) {
	var e Extensions
	require.Equal(t, "NO_MATCHED_FILES", e.MatchedFilesRegex())

	e = Extensions{}
	require.Equal(t, "NO_MATCHED_FILES", e.MatchedFilesRegex())

	e = Extensions{
		".txt": struct{}{},
	}
	require.Equal(t, "(.*)(\\.txt)$", e.MatchedFilesRegex())

	e = Extensions{
		".txt": struct{}{},
		".tf":  struct{}{},
	}
	require.Equal(t, "(.*)(\\.tf|\\.txt)$", e.MatchedFilesRegex())
}

// TestInclude tests the functions [Include()] and all the methods called by them
func TestInclude(t *testing.T) {
	e := Extensions{
		".txt": struct{}{},
		".tf":  struct{}{},
	}
	require.Equal(t, true, e.Include(".txt"))
}

// TestFileMetadatas tests the functions [Combine(),ToMap()] and all the methods called by them
func TestFileMetadatas(t *testing.T) {
	m := FileMetadatas{
		&FileMetadata{
			ID:           "id",
			ScanID:       "scan_id",
			OriginalData: "orig_data",
			FilePath:     "file_name",
			Document: Document{
				"id": "",
			},
		},
	}

	mEmptyDocuments := FileMetadatas{
		&FileMetadata{
			ID:           "id",
			ScanID:       "scan_id",
			OriginalData: "orig_data",
			FilePath:     "file_name",
			Document:     nil,
		},
	}

	mIgnoreCommand := FileMetadatas{
		&FileMetadata{
			ID:           "id",
			ScanID:       "scan_id",
			OriginalData: "orig_data",
			FilePath:     "file_name",
			Document: Document{
				"id": "",
			},
			Commands: CommentsCommands{
				"ignore": "",
			},
		},
	}

	t.Run("to_map", func(t *testing.T) {
		result := m.ToMap()
		require.Len(t, result, 1)
		require.Equal(t, m[0], result["id"])
	})

	t.Run("combine", func(t *testing.T) {
		ctx := context.Background()
		result := m.Combine(ctx, false)
		require.Equal(t, Documents{Documents: []Document{{"file": "file_name", "id": "id"}}}, result)
	})

	t.Run("combine_empty_documents", func(t *testing.T) {
		ctx := context.Background()
		result := mEmptyDocuments.Combine(ctx, false)
		require.Equal(t, Documents{Documents: []Document{}}, result)
	})

	t.Run("ignore_documents", func(t *testing.T) {
		ctx := context.Background()
		result := mIgnoreCommand.Combine(ctx, false)
		require.Equal(t, Documents{Documents: []Document{}}, result)
	})
}

func TestKnownPathsIncludesKustomizeSourceProvenance(t *testing.T) {
	canonical := "/repo/target.yaml"
	lexical := "/repo/app/link.yaml"
	attr := &KustomizeAttribution{SourcePaths: []string{lexical, canonical}}

	resolved := &ResolvedHelm{FileName: canonical, Kustomize: attr}
	resolvedPaths := resolved.KnownPaths()
	require.Contains(t, resolvedPaths, canonical)
	require.Contains(t, resolvedPaths, lexical)

	metadata := &FileMetadata{FilePath: canonical, Kustomize: attr}
	metadataPaths := metadata.KnownPaths()
	require.Contains(t, metadataPaths, canonical)
	require.Contains(t, metadataPaths, lexical)
}

func TestHelmInvocationsContaining(t *testing.T) {
	invocations := HelmInvocations{
		{RenderedLine: 3, RenderedEnd: 6, Position: ResourceLine{Line: 1}},
		{RenderedLine: 8, RenderedEnd: 9, Position: ResourceLine{Line: 2}},
		{RenderedLine: 12, Position: ResourceLine{Line: 4}},
	}
	for renderedLine, want := range map[int]int{2: 0, 3: 1, 5: 1, 6: 0, 8: 2, 9: 0, 12: 0, 30: 0} {
		invocation, ok := invocations.Containing(renderedLine)
		require.Equal(t, want != 0, ok, "rendered line %d", renderedLine)
		require.Equal(t, want, invocation.Position.Line, "rendered line %d", renderedLine)
	}
	require.True(t, invocations.KnownBefore(11))
	require.False(t, invocations.KnownBefore(12))
}

func TestNewHelmAttribution(t *testing.T) {
	one := HelmInvocations{{RenderedLine: 1, Position: ResourceLine{Line: 4}}}

	require.Nil(t, NewHelmAttribution(nil, ""))
	require.Empty(t, NewHelmAttribution(nil, "rendered").Invocations)
	require.Equal(t, "rendered", NewHelmAttribution(one, "rendered").RenderedContent)

	var none *HelmAttribution
	require.Equal(t, ResourceLine{}, none.First())
	require.Equal(t, 4, NewHelmAttribution(one, "rendered").First().Line)
}

func TestDetectionView_PrepareOnceConcurrently(t *testing.T) {
	file := &FileMetadata{OriginalData: "from alpine\nrun echo hello\n"}
	file.SetLazyLines()
	var calls, otherCalls atomic.Int32
	prepare := func(lines []string) []string {
		calls.Add(1)
		prepared := slices.Clone(lines)
		prepared[0] = "prepared"
		return prepared
	}
	results := make(chan string, 16)
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			results <- file.DetectionView("prepared", prepare).Lines()[0]
			file.DetectionView("other", func(lines []string) []string {
				otherCalls.Add(1)
				return slices.Clone(lines)
			})
		})
	}
	workers.Wait()
	close(results)
	for got := range results {
		require.Equal(t, "prepared", got)
	}
	require.EqualValues(t, 1, calls.Load())
	require.EqualValues(t, 1, otherCalls.Load())
	require.Equal(t, "from alpine", file.Lines()[0], "cached preparation must not change source text")
}

func TestDetectionView_IndependentTransformationsAndIndexes(t *testing.T) {
	file := &FileMetadata{OriginalData: "from alpine\nrun echo hello\n"}
	file.SetLazyLines()
	first := file.DetectionView("upper", func(lines []string) []string {
		result := slices.Clone(lines)
		result[0] = "FROM alpine"
		return result
	})
	source := file.DetectionLines("raw", func(lines []string) []string { return slices.Clone(lines) })
	require.Equal(t, "from alpine", source[0])
	second := file.DetectionView("mask", func(lines []string) []string {
		return []string{"", lines[1]}
	})
	require.Equal(t, "FROM alpine", first.Lines()[0])
	require.Equal(t, "", second.Lines()[0])
	indexes, ok := first.LinesContaining("FROM")
	require.True(t, ok)
	require.Equal(t, []int{0}, indexes)
	indexes, ok = second.LinesContaining("FROM")
	require.True(t, ok)
	require.Empty(t, indexes)
	indexes, ok = file.LinesContaining("FROM")
	require.True(t, ok)
	require.Empty(t, indexes)
	require.Equal(t, "from alpine", file.Lines()[0])
}

func TestDetectionView_ReleaseSubstringIndex(t *testing.T) {
	file := &FileMetadata{OriginalData: "from alpine\nrun echo hello\n"}
	file.SetLazyLines()
	view := file.DetectionView("upper", func(lines []string) []string {
		result := slices.Clone(lines)
		result[0] = "FROM alpine"
		return result
	})
	for i := range substringIndexAfterScans {
		_, ok := view.LinesContaining(string(rune('a'+i%26)) + string(rune('A'+i/26)))
		require.True(t, ok)
	}
	require.NotNil(t, view.linesLazy.index)
	file.ReleaseSubstringIndex()
	require.Nil(t, view.linesLazy.index)
	require.Zero(t, view.linesLazy.scans)
}

func keys(parts ...string) SourcePath {
	path := make(SourcePath, 0, len(parts))
	for _, p := range parts {
		path = append(path, PathSegment{Key: p})
	}
	return path
}

// TestKustomizePatchesLocate: a path is reported on a patch's line only when
// one patch alone sets it; a path no patch touches keeps the source's line;
// one several patches, a deletion or a moved position touch has none.
func TestKustomizePatchesLocate(t *testing.T) {
	key := func(k string) KustomizePatchStep { return KustomizePatchStep{Key: k} }
	name := func(n string) KustomizePatchStep { return KustomizePatchStep{Kind: PatchName, Key: n} }
	index := func(i int) KustomizePatchStep { return KustomizePatchStep{Kind: PatchIndex, Index: i} }
	element := func(i int, n string) KustomizePatchStep {
		return KustomizePatchStep{Kind: PatchElement, Index: i, Key: n}
	}
	number := func(i int) KustomizePatchStep {
		return KustomizePatchStep{Kind: PatchNumber, Key: strconv.Itoa(i), Index: i}
	}
	any := KustomizePatchStep{Kind: PatchAnyElement}
	path := func(steps ...KustomizePatchStep) []KustomizePatchStep { return steps }
	containers := path(key("spec"), key("containers"))
	under := func(steps ...KustomizePatchStep) []KustomizePatchStep {
		return append(append([]KustomizePatchStep(nil), containers...), steps...)
	}
	sc := under(element(0, "web"), key("securityContext"))
	privileged := append(append([]KustomizePatchStep(nil), sc...), key("privileged"))
	merge := func(p []KustomizePatchStep, group, line int) KustomizePatchNode {
		return KustomizePatchNode{Path: p, Kind: PatchMerge, Group: group, Line: line}
	}
	set := func(p []KustomizePatchStep, group, line int) KustomizePatchNode {
		return KustomizePatchNode{Path: p, Kind: PatchSet, Group: group, Line: line}
	}
	oneSet := []KustomizePatchNode{merge(containers, 1, 3), merge(under(element(0, "web")), 1, 4), merge(sc, 1, 5), set(privileged, 1, 6)}

	for label, tc := range map[string]struct {
		nodes     []KustomizePatchNode
		reordered []KustomizePatchList
		q         []KustomizePatchStep
		verdict   KustomizePatchVerdict
		line      int
	}{
		"a field one patch sets, picked by name":     {nodes: oneSet, q: under(name("web"), key("securityContext"), key("privileged")), verdict: PatchWritten, line: 6},
		"a field one patch sets, picked by position": {nodes: oneSet, q: under(index(0), key("securityContext"), key("privileged")), verdict: PatchWritten, line: 6},
		"another element by name":                    {nodes: oneSet, q: under(name("side"), key("image")), verdict: PatchUntouched},
		"another element by position":                {nodes: oneSet, q: under(index(1), key("image")), verdict: PatchUntouched},
		"a sibling field":                            {nodes: oneSet, q: under(name("web"), key("image")), verdict: PatchUntouched},
		"a field missing under what a patch merges":  {nodes: oneSet, q: under(name("web"), key("securityContext"), key("runAsNonRoot")), verdict: PatchUntouched},
		"a mapping a patch merges into":              {nodes: oneSet, q: sc, verdict: PatchBelow, line: 5},
		"a field an element by position may be":      {nodes: []KustomizePatchNode{set(under(index(0), key("image")), 1, 2)}, q: under(name("web"), key("image")), verdict: PatchUnknown},
		"a field two patches set": {
			nodes: append(oneSet[:len(oneSet):len(oneSet)], set(privileged, 2, 9)), q: privileged, verdict: PatchUnknown,
		},
		"a field two patches merge into": {
			nodes: []KustomizePatchNode{merge(sc, 1, 5), merge(sc, 2, 8), set(append(sc[:len(sc):len(sc)], key("runAsUser")), 2, 9)}, q: sc, verdict: PatchBelow,
		},
		"a mapping another patch also writes under": {
			nodes: []KustomizePatchNode{merge(sc, 1, 5), set(append(sc[:len(sc):len(sc)], key("runAsUser")), 2, 9)}, q: sc, verdict: PatchBelow,
		},
		"a field a deletion may reach": {
			nodes: []KustomizePatchNode{{Path: under(element(0, "web")), Kind: PatchOpaque, Group: 1}}, q: privileged, verdict: PatchUnknown,
		},
		"a field set without a known line": {nodes: []KustomizePatchNode{set(privileged, 1, 0)}, q: privileged, verdict: PatchUnknown},
		"a field missing from a value a patch sets": {
			nodes: []KustomizePatchNode{set(sc, 1, 5)}, q: privileged, verdict: PatchUnknown,
		},
		"a JSON patch token for a position": {nodes: []KustomizePatchNode{set(under(number(0), key("image")), 1, 2)}, q: under(index(0), key("image")), verdict: PatchWritten, line: 2},
		"a JSON patch position written with a leading zero": {
			nodes: []KustomizePatchNode{set(under(KustomizePatchStep{Kind: PatchNumber, Key: "01", Index: 1}, key("image")), 1, 2)},
			q:     under(index(1), key("image")), verdict: PatchWritten, line: 2,
		},
		"a JSON patch token for a key":   {nodes: []KustomizePatchNode{set(path(key("data"), number(0)), 1, 2)}, q: path(key("data"), key("0")), verdict: PatchWritten, line: 2},
		"an element a patch cannot tell": {nodes: []KustomizePatchNode{set(under(any, key("image")), 1, 2)}, q: under(name("web"), key("image")), verdict: PatchUnknown},
		"a key against an element":       {nodes: []KustomizePatchNode{set(under(key("web")), 1, 2)}, q: under(index(0)), verdict: PatchUnknown},
		"a key against an element, then other keys": {
			nodes: []KustomizePatchNode{{Path: under(any, key("env"), any, key("valueFrom")), Kind: PatchOpaque, Group: 1}},
			q:     under(key("env"), key("valueFrom")), verdict: PatchUnknown,
		},
		"a key against a JSON patch position, then other keys": {
			nodes: []KustomizePatchNode{{Path: under(number(1), key("env"), number(0), key("valueFrom")), Kind: PatchOpaque, Group: 1}},
			q:     under(name("app"), key("env"), key("valueFrom"), key("secretKeyRef")), verdict: PatchUnknown,
		},
		"a key against a JSON patch position": {
			nodes: []KustomizePatchNode{{Path: path(key("spec"), key("rules"), number(0), key("http")), Kind: PatchOpaque, Group: 1}},
			q:     path(key("spec"), key("rules"), key("http"), key("paths"), key("backend")), verdict: PatchUnknown,
		},
		"a field a patch writes, of the element a search key selects by it": {
			nodes: []KustomizePatchNode{{Path: path(key("spec"), key("ports"), any, key("port")), Kind: PatchOpaque, Group: 1}},
			q:     path(key("spec"), key("ports"), KustomizePatchStep{Kind: PatchAnyElement, Key: "port"}, key("protocol")), verdict: PatchUnknown,
		},
		"another field a patch writes, of an element a search key selects": {
			nodes: []KustomizePatchNode{{Path: path(key("spec"), key("ports"), any, key("targetPort")), Kind: PatchOpaque, Group: 1}},
			q:     path(key("spec"), key("ports"), KustomizePatchStep{Kind: PatchAnyElement, Key: "port"}, key("protocol")), verdict: PatchUntouched,
		},
		"an element against an element, then a key against an element": {
			nodes: []KustomizePatchNode{{Path: under(any, key("env"), any, key("valueFrom"), key("fieldRef"), key("fieldPath")), Kind: PatchOpaque, Group: 1}},
			q:     under(index(0), key("env"), key("valueFrom"), key("fieldRef")), verdict: PatchUnknown,
		},
		"an element against an element, then other keys": {
			nodes: []KustomizePatchNode{{Path: under(any, key("image")), Kind: PatchOpaque, Group: 1}},
			q:     under(index(0), key("resources")), verdict: PatchUntouched,
		},
		"a position another patch may move": {
			nodes: oneSet, reordered: []KustomizePatchList{{Path: containers, Group: 2}},
			q: under(index(0), key("securityContext"), key("privileged")), verdict: PatchUnknown,
		},
		"a position the patch writing it moves": {
			nodes: oneSet, reordered: []KustomizePatchList{{Path: containers, Group: 1}},
			q: under(index(0), key("securityContext"), key("privileged")), verdict: PatchWritten, line: 6,
		},
		"another position the patch writing an element moves": {
			nodes: oneSet, reordered: []KustomizePatchList{{Path: containers, Group: 1}},
			q: under(index(1), key("securityContext"), key("privileged")), verdict: PatchUnknown,
		},
		"a source position in a moved list": {
			reordered: []KustomizePatchList{{Path: containers, Group: 1}}, q: under(index(1), key("image")), verdict: PatchUnknown,
		},
		"a name in a moved list": {
			reordered: []KustomizePatchList{{Path: containers, Group: 1}}, q: under(name("side"), key("image")), verdict: PatchUntouched,
		},
	} {
		t.Run(label, func(t *testing.T) {
			p := &KustomizePatches{Nodes: tc.nodes, Reordered: tc.reordered}
			verdict, node := p.Locate(tc.q)
			require.Equal(t, tc.verdict, verdict)
			if tc.line == 0 {
				require.Nil(t, node)
				return
			}
			require.NotNil(t, node)
			require.Equal(t, tc.line, node.Line)
		})
	}
	verdict, node := (*KustomizePatches)(nil).Locate(privileged)
	require.Equal(t, PatchUntouched, verdict, "an object without followed patches")
	require.Nil(t, node)
}

// TestKustomizePatchesWritesElement: a patch writes an element under a list
// when it records that element, by name, at the list's path.
func TestKustomizePatchesWritesElement(t *testing.T) {
	key := func(k string) KustomizePatchStep { return KustomizePatchStep{Key: k} }
	list := []KustomizePatchStep{key("spec"), key("initContainers")}
	setup := KustomizePatchStep{Kind: PatchElement, Index: 0, Key: "setup"}
	p := &KustomizePatches{Nodes: []KustomizePatchNode{
		{Path: append(append([]KustomizePatchStep(nil), list...), setup, key("image")), Kind: PatchSet, Line: 10},
		{Path: []KustomizePatchStep{key("roleRef"), key("name")}, Kind: PatchSet, Line: 7},
	}}
	require.True(t, p.WritesElement(list, "setup"))
	require.False(t, p.WritesElement(list, "other"), "another element")
	require.False(t, p.WritesElement([]KustomizePatchStep{key("roleRef")}, "name"), "a field, not an element")
	require.False(t, (*KustomizePatches)(nil).WritesElement(list, "setup"))
}

func TestKustomizeWritersMayWrite(t *testing.T) {
	privileged := append(keys("spec", "template", "spec", "containers"),
		PathSegment{Index: 0, IsIndex: true}, PathSegment{Key: "securityContext"}, PathSegment{Key: "privileged"})
	image := append(keys("spec", "template", "spec", "containers"),
		PathSegment{Index: 0, IsIndex: true}, PathSegment{Key: "image"})

	require.False(t, KustomizeWriters{}.MayWrite(privileged), "no transformer above the document")
	require.True(t, KustomizeWriters{Any: true}.MayWrite(privileged), "a patch may write any field")
	require.True(t, KustomizeWriters{Any: true}.MayWrite(nil))

	require.True(t, KustomizeWriters{Images: true}.MayWrite(image))
	ref := func(prefix ...string) SourcePath {
		path := keys(prefix...)
		path = append(path, PathSegment{Index: 0, IsIndex: true})
		return append(path, keys("image", "reference")...)
	}
	for name, path := range map[string]SourcePath{
		"a pod's image volume":             ref("spec", "volumes"),
		"a pod template's image volume":    ref("spec", "template", "spec", "volumes"),
		"as a search key picks the volume": append(keys("spec", "volumes"), keys("image", "reference")...),
	} {
		require.True(t, KustomizeWriters{Images: true}.MayWrite(path), name)
	}
	for name, path := range map[string]SourcePath{
		"a custom resource's image reference": keys("spec", "image", "reference"),
		"a volume of another place":           ref("spec", "other", "volumes"),
		"a reference of another field":        append(ref("spec", "volumes")[:3:3], keys("reference")...),
		"below the object's metadata":         append(keys("metadata"), ref("spec", "volumes")...),
	} {
		require.False(t, KustomizeWriters{Images: true}.MayWrite(path), name)
	}
	require.False(t, KustomizeWriters{Images: true}.MayWrite(privileged))
	require.True(t, KustomizeWriters{Replicas: true}.MayWrite(keys("spec", "replicas")))
	require.False(t, KustomizeWriters{Replicas: true}.MayWrite(privileged))
	require.True(t, KustomizeWriters{Names: true}.MayWrite(keys("metadata", "name")))
	require.True(t, KustomizeWriters{Names: true}.MayWrite(keys("spec", "template", "spec", "volumes", "configMap", "name")),
		"name references are rewritten wherever they appear")
	require.False(t, KustomizeWriters{Names: true}.MayWrite(privileged))
	// Kustomize's name references: fields that hold another object's name under
	// other keys, and annotations that name one.
	for _, path := range [][]string{{"spec", "template", "spec", "serviceAccountName"},
		{"spec", "template", "spec", "volumes", "secret", "secretName"},
		{"spec", "volumes", "persistentVolumeClaim", "claimName"}, {"spec", "storageClassName"},
		{"spec", "priorityClassName"}, {"spec", "serviceName"}, {"spec", "volumeName"}, {"spec", "ingressClassName"},
		{"rules", "resourceNames"}} {
		require.True(t, KustomizeWriters{Names: true}.MayWrite(keys(path...)), path)
		require.False(t, KustomizeWriters{Images: true, Replicas: true, Namespaces: true, Metadata: true}.MayWrite(
			keys(path...)), path)
	}
	// A container's name picks the container: no rename writes it, nor a field
	// that merely ends in a name.
	for _, path := range [][]string{{"spec", "template", "spec", "containers", "name"},
		{"spec", "template", "spec", "containers", "env", "name"}, {"spec", "template", "spec", "hostname"}} {
		require.False(t, KustomizeWriters{Names: true}.MayWrite(keys(path...)), path)
	}
	require.True(t, KustomizeWriters{Names: true}.MayWrite(keys("metadata", "annotations", "nginx.ingress.kubernetes.io/auth-secret")))
	// References whose key does not end in a name.
	for _, path := range [][]string{{"parameters", "secretRef"}, {"webhooks", "clientConfig", "service"}, {"subjects"},
		{"spec", "configSource", "configMap"}} {
		require.True(t, KustomizeWriters{Names: true}.MayWrite(keys(path...)), path)
	}
	require.True(t, KustomizeWriters{Namespaces: true}.MayWrite(keys("metadata", "namespace")))
	require.True(t, KustomizeWriters{Metadata: true}.MayWrite(keys("metadata", "labels", "app")))
	require.True(t, KustomizeWriters{Metadata: true}.MayWrite(keys("spec", "selector", "matchLabels", "app")))
	require.True(t, KustomizeWriters{Metadata: true}.MayWrite(keys("spec", "template", "metadata", "annotations", "a")))
	require.False(t, KustomizeWriters{Metadata: true}.MayWrite(privileged))
}
