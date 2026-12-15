package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/stretchr/testify/require"
)

func TestFileMetadata_JSONMarshalSkipsLazyState(t *testing.T) {
	fm := &FileMetadata{ID: "id", Document: Document{"k": "v"},
		ModuleAttributions: map[TerraformBlock]*ModuleAttribution{
			{Kind: "resource", Type: "aws_s3_bucket", Name: "this"}: {},
		},
	}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		return nil, nil
	})

	b, err := json.Marshal(fm)
	require.NoError(t, err)
	require.Contains(t, string(b), `"ID":"id"`)
	require.NotContains(t, string(b), "LineInfoLoader")
	require.NotContains(t, string(b), "ModuleAttributions")
}

func TestCombine_lineInfoFallbackOnEnsureFailure(t *testing.T) {
	ctx := context.Background()
	fm := &FileMetadata{
		ID:       "id",
		FilePath: "main.tf",
		Document: Document{"resource": map[string]interface{}{}},
	}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		return nil, errors.New("reparse failed")
	})

	out := FileMetadatas{fm}.Combine(ctx, true)
	require.Len(t, out.Documents, 1)
	require.Equal(t, "id", out.Documents[0]["id"])
	require.Equal(t, "main.tf", out.Documents[0]["file"])
	require.NotNil(t, out.Documents[0]["resource"])
}

func TestCombine_lineInfoAfterDocumentRelease(t *testing.T) {
	ctx := context.Background()
	fm := &FileMetadata{
		ID:       "id",
		FilePath: "pod.yaml",
		Document: nil,
	}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		return Document{"kind": "Pod"}, nil
	})

	out := FileMetadatas{fm}.Combine(ctx, true)
	require.Len(t, out.Documents, 1)
	require.Equal(t, "id", out.Documents[0]["id"])
	require.Equal(t, "pod.yaml", out.Documents[0]["file"])
	require.Equal(t, "Pod", out.Documents[0]["kind"])
}

func TestUseLineInfoDocument_discardReloads(t *testing.T) {
	ctx := context.Background()
	var loads atomic.Int32
	fm := &FileMetadata{FilePath: "workflow.yaml"}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		loads.Add(1)
		return Document{"_dd_lines": map[string]interface{}{"k": 1}}, nil
	})

	require.NoError(t, fm.UseLineInfoDocument(ctx, func(doc map[string]interface{}) error {
		require.NotNil(t, doc)
		return nil
	}))
	fm.DiscardLineInfoDocument()
	require.Nil(t, fm.LineInfoDocument)
	require.NoError(t, fm.UseLineInfoDocument(ctx, func(doc map[string]interface{}) error {
		require.NotNil(t, doc)
		return nil
	}))
	require.Equal(t, int32(2), loads.Load())
}

func planWithLineInfo(name string, loads *atomic.Int32, r *LineInfoRetention) *FileMetadata {
	fm := &FileMetadata{FilePath: name, Kind: KindTerraformPlan, OriginalData: "{}"}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		loads.Add(1)
		return Document{"resource": map[string]interface{}{}}, nil
	})
	fm.SetLineInfoRetention(r)
	return fm
}

func useLineInfo(t *testing.T, fm *FileMetadata) {
	t.Helper()
	require.NoError(t, fm.UseLineInfoDocument(context.Background(), func(doc map[string]interface{}) error {
		require.NotNil(t, doc)
		return nil
	}))
	fm.DiscardLineInfoDocument()
}

// TestLineInfoRetention_keepsRecentTreesLoaded checks that files in a
// retention keep their tree across decode passes, and that the least
// recently used tree is dropped beyond the capacity.
func TestLineInfoRetention_keepsRecentTreesLoaded(t *testing.T) {
	var loads atomic.Int32
	r := NewLineInfoRetention(2)
	a, b, c := planWithLineInfo("a.json", &loads, r), planWithLineInfo("b.json", &loads, r), planWithLineInfo("c.json", &loads, r)

	for range 3 {
		useLineInfo(t, a)
		useLineInfo(t, b)
	}
	require.Equal(t, int32(2), loads.Load(), "each tree is built once while both fit")

	useLineInfo(t, c) // displaces a, the least recently used
	require.Nil(t, a.LineInfoDocument)
	require.NotNil(t, b.LineInfoDocument)
	require.NotNil(t, c.LineInfoDocument)

	useLineInfo(t, a) // reloads, displacing b
	require.Equal(t, int32(4), loads.Load())
	require.Nil(t, b.LineInfoDocument)

	for _, fm := range []*FileMetadata{a, b, c} {
		fm.ReleasePostEvalData()
		require.Nil(t, fm.LineInfoDocument)
	}
}

// TestLineInfoRetention_staleEvictionKeepsReusedTree checks that a file
// displaced from the retention keeps its tree when it is used again before
// the displacement gets to drop it.
func TestLineInfoRetention_staleEvictionKeepsReusedTree(t *testing.T) {
	var loads atomic.Int32
	r := NewLineInfoRetention(1)
	a, b := planWithLineInfo("a.json", &loads, r), planWithLineInfo("b.json", &loads, r)

	useLineInfo(t, a)
	displaced := r.touch(b) // b displaces a; dropping a's tree is still pending
	require.Equal(t, []*FileMetadata{a}, displaced)
	useLineInfo(t, a) // a decodes again, and is retained again
	for _, f := range displaced {
		f.dropRetainedLineInfo()
	}
	require.NotNil(t, a.LineInfoDocument, "a was used again, so it stays loaded")
	require.Equal(t, int32(1), loads.Load())

	// A file that is still displaced does lose its tree.
	useLineInfo(t, b)
	require.Nil(t, a.LineInfoDocument)
}

// TestLineInfoRetention_parallelDecoders checks that decoders of different
// files, alternating between them, build each tree once when the retention
// holds as many trees as there are decoders, and never deadlock or race.
func TestLineInfoRetention_parallelDecoders(t *testing.T) {
	var loads atomic.Int32
	r := NewLineInfoRetention(4)
	files := make([]*FileMetadata, 4)
	for i := range files {
		files[i] = planWithLineInfo(fmt.Sprintf("%d.json", i), &loads, r)
	}
	var wg sync.WaitGroup
	for _, fm := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				useLineInfo(t, fm)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(len(files)), loads.Load())
}

// TestLineInfoRetention_overcommittedDecodersStayCorrect checks that
// decoders of more files than the retention holds evict each other's trees
// safely: a tree dropped between findings is rebuilt, never read half-dropped.
func TestLineInfoRetention_overcommittedDecodersStayCorrect(t *testing.T) {
	var loads atomic.Int32
	r := NewLineInfoRetention(1)
	var wg sync.WaitGroup
	for i := range 4 {
		fm := planWithLineInfo(fmt.Sprintf("%d.json", i), &loads, r)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				useLineInfo(t, fm)
			}
		}()
	}
	wg.Wait()
}

// TestUseLineInfoDocumentSections_buildsSectionsOnDemand checks that a section
// the loader leaves out is built the first time a finding asks for it, again
// after its tree is dropped, and not asked for again when it cannot be built.
func TestUseLineInfoDocumentSections_buildsSectionsOnDemand(t *testing.T) {
	ctx := context.Background()
	var loads, sectionLoads atomic.Int32
	r := NewLineInfoRetention(1)
	fm := planWithLineInfo("a.json", &loads, r)
	fm.SetLineInfoSectionLoader(func(_ context.Context, _ *FileMetadata, name string) (interface{}, bool) {
		sectionLoads.Add(1)
		return []interface{}{name}, name == "resource_changes"
	})
	has := func(doc map[string]interface{}, name string) bool { _, ok := doc[name]; return ok }
	use := func(sections ...string) (built bool) {
		require.NoError(t, fm.UseLineInfoDocumentSections(ctx, sections, func(doc map[string]interface{}) error {
			built = has(doc, "resource_changes")
			return nil
		}))
		return built
	}

	require.False(t, use(), "not built for a finding that does not need it")
	require.Equal(t, int32(0), sectionLoads.Load())
	require.True(t, use("resource_changes"))
	require.True(t, use("resource_changes"))
	require.Equal(t, int32(1), sectionLoads.Load(), "built once")

	other := planWithLineInfo("b.json", &loads, r)
	useLineInfo(t, other) // displaces a's tree, and its section with it
	require.True(t, use("resource_changes"))
	require.Equal(t, int32(2), sectionLoads.Load(), "rebuilt with the tree it belongs to")

	use("unbuildable")
	use("unbuildable")
	require.Equal(t, int32(3), sectionLoads.Load(), "a section that cannot be built is asked for once")
}

// TestLineInfoRetention_noneKeepsExportedTrees checks that without a
// retention, as in a scan exporting line-info documents, loading other plans
// never drops a tree.
func TestLineInfoRetention_noneKeepsExportedTrees(t *testing.T) {
	var loads atomic.Int32
	exported := planWithLineInfo("exported.json", &loads, nil)
	require.NoError(t, exported.EnsureLineInfoDocument(context.Background()))
	for i := range 8 {
		other := planWithLineInfo(fmt.Sprintf("%d.json", i), &loads, nil)
		require.NoError(t, other.EnsureLineInfoDocument(context.Background()))
	}
	require.NotNil(t, exported.LineInfoDocument)
	require.Equal(t, int32(9), loads.Load())
}

// TestDiscardLineInfoDocumentWithoutLoader verifies the no-op guard: without
// a lazy loader the tree can never be rebuilt, so discarding is refused
// rather than writing the field outside the state mutex (which would race
// concurrent readers).
func TestDiscardLineInfoDocumentWithoutLoader(t *testing.T) {
	fm := &FileMetadata{
		FilePath:         "doc.json",
		LineInfoDocument: Document{"_dd_lines": map[string]interface{}{"k": 1}},
	}
	fm.DiscardLineInfoDocument()
	require.NotNil(t, fm.LineInfoDocument, "tree without a loader must not be discarded")
}

func TestEnsureLineInfoDocument_concurrent(t *testing.T) {
	ctx := context.Background()
	var loads atomic.Int32
	fm := &FileMetadata{FilePath: "main.tf"}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		loads.Add(1)
		return Document{"_dd_lines": map[string]interface{}{}}, nil
	})

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			require.NoError(t, fm.EnsureLineInfoDocument(ctx))
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), loads.Load())
	require.NotNil(t, fm.LineInfoDocument)
}

func TestFileMetadata_ShallowCopyPreservesLazyLoader(t *testing.T) {
	src := &FileMetadata{FilePath: "mod.tf"}
	loader := func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		return Document{"x": 1}, nil
	}
	src.SetLineInfoLoader(loader)

	clone := src.ShallowCopy()
	require.NoError(t, clone.EnsureLineInfoDocument(context.Background()))
	require.Nil(t, src.LineInfoDocument)
	require.NoError(t, src.EnsureLineInfoDocument(context.Background()))
	require.NotNil(t, src.LineInfoDocument)
}

// Copies of one file (module instances) build its line-info tree once and
// share it until it is discarded; the file itself keeps its own tree.
func TestShallowCopy_SharesLineInfoAcrossCopies(t *testing.T) {
	ctx := context.Background()
	var loads atomic.Int32
	fm := &FileMetadata{ID: "id", FilePath: "main.tf", Kind: KindTerraform, OriginalData: "x"}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		loads.Add(1)
		return map[string]interface{}{"resource": map[string]interface{}{}}, nil
	})
	a, b := fm.ShallowCopy(), fm.ShallowCopy()
	require.Equal(t, a.LineInfoShareKey(), b.LineInfoShareKey())
	require.NotEqual(t, fm.LineInfoShareKey(), a.LineInfoShareKey())

	use := func(f *FileMetadata) {
		require.NoError(t, f.UseLineInfoDocument(ctx, func(doc map[string]interface{}) error {
			require.Contains(t, doc, "resource")
			return nil
		}))
		require.Nil(t, f.LineInfoDocument, "a copy only holds the shared tree while using it")
	}
	use(a)
	use(b)
	require.Equal(t, int32(1), loads.Load())

	a.DiscardLineInfoDocument()
	use(b)
	require.Equal(t, int32(2), loads.Load())

	require.NoError(t, fm.EnsureLineInfoDocument(ctx))
	require.Equal(t, int32(3), loads.Load())
	require.NotNil(t, fm.LineInfoDocument)
}

func TestShallowCopy_SharedLineInfoErrorIsKept(t *testing.T) {
	var loads atomic.Int32
	fm := &FileMetadata{ID: "id", FilePath: "main.tf", Kind: KindTerraform}
	fm.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		loads.Add(1)
		return nil, errors.New("reparse failed")
	})
	a, b := fm.ShallowCopy(), fm.ShallowCopy()
	noop := func(map[string]interface{}) error { return nil }
	require.Error(t, a.UseLineInfoDocument(context.Background(), noop))
	require.Error(t, b.UseLineInfoDocument(context.Background(), noop))
	require.Equal(t, int32(1), loads.Load())
}

// A file larger than maxCachedLineMatches lines keeps caching substrings past
// that number, and the results stay those of a scan.
func TestLinesContainingCachesPerLineInLargeFiles(t *testing.T) {
	var b strings.Builder
	n := 3 * maxCachedLineMatches
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "resource \"t\" \"r%d\" {}\n", i)
	}
	f := &FileMetadata{OriginalData: b.String()}
	f.SetLazyLines()
	for i := 0; i < n; i++ {
		got, ok := f.LinesContaining(fmt.Sprintf("\"r%d\"", i))
		require.True(t, ok)
		require.Equal(t, []int{i}, got)
	}
	require.Greater(t, len(f.linesLazy.matches), maxCachedLineMatches)
	got, _ := f.LinesContaining("\"r7\"")
	require.Equal(t, []int{7}, got)
}

func scanLinesContaining(lines []string, sub string) []int {
	var out []int
	for i, line := range lines {
		if strings.Contains(line, sub) {
			out = append(out, i)
		}
	}
	return out
}

// Once a file is indexed, every lookup returns what a scan of its lines does,
// for substrings within a line, spanning lines, or absent.
func TestLinesContainingIndexMatchesScan(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	const alphabet = "ab\" =\r\n{}"
	randomString := func(n int) string {
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(buf)
	}
	indexed := 0
	for run := 0; run < 200; run++ {
		f := &FileMetadata{OriginalData: randomString(rng.Intn(2000))}
		f.SetLazyLines()
		lines := f.Lines()
		for i := 0; i < 192; i++ {
			var sub string
			switch i % 4 {
			case 0:
				sub = randomString(1 + rng.Intn(4))
			case 1:
				if len(f.OriginalData) > 0 {
					start := rng.Intn(len(f.OriginalData))
					sub = f.OriginalData[start:min(len(f.OriginalData), start+1+rng.Intn(6))]
				}
			case 2:
				if len(lines) > 0 {
					line := lines[rng.Intn(len(lines))]
					if len(line) > 0 {
						start := rng.Intn(len(line))
						sub = line[start:min(len(line), start+1+rng.Intn(5))]
					}
				}
			}
			want := scanLinesContaining(lines, sub)
			got, ok := f.LinesContaining(sub)
			require.True(t, ok)
			require.Equal(t, want, got, "run %d sub %q", run, sub)
			if x := f.linesLazy.index; x != nil {
				if direct, ok := x.linesContaining(sub); ok {
					indexed++
					require.Equal(t, want, direct, "run %d sub %q (index)", run, sub)
				}
			}
		}
	}
	require.Greater(t, indexed, 1000)
}

// A line holding a newline could let an indexed match span two lines, so such
// a file is never indexed and lookups keep scanning.
func TestLinesContainingDoesNotIndexLinesWithNewlines(t *testing.T) {
	lines := []string{"a\nb", "ab"}
	f := &FileMetadata{LinesOriginalData: &lines}
	f.SetLazyLines()
	for i := 0; i < 2*substringIndexAfterScans; i++ {
		got, ok := f.LinesContaining(fmt.Sprintf("x%d", i))
		require.True(t, ok)
		require.Nil(t, got)
	}
	got, _ := f.LinesContaining("a\nb")
	require.Equal(t, []int{0}, got)
	require.Nil(t, f.linesLazy.index)
	require.True(t, f.linesLazy.noIndex)
}

func TestReleaseSubstringIndexDropsTheArrayAndSharesItAcrossCopies(t *testing.T) {
	var b strings.Builder
	for i := 0; i < substringIndexAfterScans; i++ {
		fmt.Fprintf(&b, "resource \"t\" \"r%d\" {}\n", i)
	}
	f := &FileMetadata{OriginalData: b.String()}
	f.SetLazyLines()
	clone := f.ShallowCopy()
	require.Same(t, f.linesLazy, clone.linesLazy)
	for i := 0; i < substringIndexAfterScans; i++ {
		got, ok := f.LinesContaining(fmt.Sprintf("\"r%d\"", i))
		require.True(t, ok)
		require.Equal(t, []int{i}, got)
	}
	require.NotNil(t, f.linesLazy.index)

	clone.ReleaseSubstringIndex()
	require.Nil(t, f.linesLazy.index)
	got, ok := f.LinesContaining("\"r0\"")
	require.True(t, ok)
	require.Equal(t, []int{0}, got)
	require.Nil(t, f.linesLazy.index, "a cached lookup must not rebuild the array")

	_, ok = f.LinesContaining("absent")
	require.True(t, ok)
	require.Nil(t, f.linesLazy.index)
	require.Equal(t, 1, f.linesLazy.scans)
}

func TestShallowCopySharesSplitLines(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"zero lines", ""},
		{"one line", "resource \"t\" \"r\" {}\n"},
		{"several lines", "a\nb\nc\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []int{1, 2, 8} {
				f := &FileMetadata{OriginalData: tc.content}
				f.SetLazyLines()
				copies := make([]*FileMetadata, n)
				for i := range copies {
					copies[i] = f.ShallowCopy()
				}
				// The first caller computes; every other copy must reuse it.
				want := copies[0].Lines()
				for i := 1; i < n; i++ {
					got := copies[i].Lines()
					require.Len(t, got, len(want))
					require.Equal(t, want, got)
					require.True(t, &got[0] == &want[0],
						"%d clones must reuse the same split, not recompute it", n)
					require.Nil(t, copies[i].LinesOriginalData,
						"a copy must not hold its own split of the file")
				}
				require.Nil(t, f.LinesOriginalData,
					"the source file never called Lines() and holds no split")
			}
		})
	}
}

func TestLinesConcurrentAcrossCopies(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "resource \"t\" \"r%d\" {}\n", i)
	}
	f := &FileMetadata{OriginalData: b.String()}
	f.SetLazyLines()
	want := f.Lines()
	var wg sync.WaitGroup
	for c := 0; c < 16; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			clone := f.ShallowCopy()
			for g := 0; g < 4; g++ {
				got := clone.Lines()
				if &got[0] != &want[0] {
					t.Errorf("copy %d: split not shared with the source file", c)
					return
				}
			}
		}(c)
	}
	wg.Wait()
}

func TestLinesContainingIndexConcurrent(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&b, "resource \"t\" \"r%d\" {}\n", i)
	}
	f := &FileMetadata{OriginalData: b.String()}
	f.SetLazyLines()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < 400; i += 3 {
				got, ok := f.LinesContaining(fmt.Sprintf("\"r%d\"", i))
				if !ok || len(got) != 1 || got[0] != i {
					t.Errorf("r%d: %v %v", i, got, ok)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestLineInfoReleasePreservesRequiredSource(t *testing.T) {
	const source = "# comment\rjob:\n  script: run\n"
	for _, tc := range []struct {
		kind     FileKind
		platform string
		retain   bool
	}{
		{KindYAML, platforms.CICD, true}, {KindTerraform, platforms.Terraform, true},
		{KindTerraformPlan, platforms.Terraform, true}, {KindYAML, platforms.Kubernetes, false},
	} {
		t.Run(fmt.Sprint(tc.kind, tc.platform), func(t *testing.T) {
			f := &FileMetadata{Kind: tc.kind, Platform: tc.platform, OriginalData: source}
			f.SetLazyLines()
			f.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
				return map[string]interface{}{}, nil
			})
			f.SetReleaseOriginalDataAfterLineInfo(true)
			require.NoError(t, f.EnsureLineInfoDocument(t.Context()))
			if tc.retain {
				require.Equal(t, source, f.OriginalData)
			} else {
				require.Empty(t, f.OriginalData)
			}
			require.Equal(t, []string{"# commentjob:", "  script: run", ""}, f.Lines())
			f.ReleasePostEvalData()
			require.Empty(t, f.OriginalData, "original source can be released after detection")
		})
	}
}

func TestLineInfoLoadsRetryCancellation(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, loadErr := range []error{context.Canceled, context.DeadlineExceeded, fmt.Errorf("reparse: %w", context.Canceled), errors.New("invalid source")} {
			t.Run(fmt.Sprintf("shared=%t/%v", shared, loadErr), func(t *testing.T) {
				loads := 0
				file := &FileMetadata{ID: "id", FilePath: "main.tf", Kind: KindTerraform}
				file.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
					loads++
					if loads == 1 {
						return nil, loadErr
					}
					return map[string]interface{}{"resource": map[string]interface{}{}}, nil
				})
				next := file
				if shared {
					file, next = file.ShallowCopy(), file.ShallowCopy()
				}
				noop := func(map[string]interface{}) error { return nil }
				require.ErrorIs(t, file.UseLineInfoDocument(context.Background(), noop), loadErr)
				err := next.UseLineInfoDocument(context.Background(), noop)
				if errors.Is(loadErr, context.Canceled) || errors.Is(loadErr, context.DeadlineExceeded) {
					require.NoError(t, err)
					require.Equal(t, 2, loads)
				} else {
					require.ErrorIs(t, err, loadErr)
					require.Equal(t, 1, loads, "permanent parse errors remain cached")
				}
			})
		}
	}
}

func TestCanceledLineInfoLoadsDoNotPublishPartialState(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprint(shared), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			loads := 0
			file := &FileMetadata{ID: "id", FilePath: "main.tf", Kind: KindTerraform}
			file.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
				loads++
				if loads == 1 {
					cancel()
					return map[string]interface{}{"partial": true}, nil
				}
				return map[string]interface{}{"complete": true}, nil
			})
			if shared {
				file = file.ShallowCopy()
			}
			require.ErrorIs(t, file.EnsureLineInfoDocument(ctx), context.Canceled)
			require.Nil(t, file.LineInfoDocument)
			require.NoError(t, file.UseLineInfoDocument(context.Background(), func(doc map[string]interface{}) error {
				require.Contains(t, doc, "complete")
				require.NotContains(t, doc, "partial")
				return nil
			}))
			require.Equal(t, 2, loads)
		})
	}
}

func TestCanceledLineInfoSectionsRemainRetryable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	file := &FileMetadata{FilePath: "plan.json"}
	file.SetLineInfoLoader(func(context.Context, *FileMetadata) (map[string]interface{}, error) {
		return map[string]interface{}{}, nil
	})
	loads := 0
	file.SetLineInfoSectionLoader(func(context.Context, *FileMetadata, string) (interface{}, bool) {
		loads++
		if loads == 1 {
			cancel()
			return nil, false
		}
		return "complete", true
	})
	noop := func(map[string]interface{}) error { return nil }
	require.ErrorIs(t, file.UseLineInfoDocumentSections(ctx, []string{"resources"}, noop), context.Canceled)
	require.NoError(t, file.UseLineInfoDocumentSections(context.Background(), []string{"resources"}, func(doc map[string]interface{}) error {
		require.Equal(t, "complete", doc["resources"])
		return nil
	}))
	require.Equal(t, 2, loads)
}
