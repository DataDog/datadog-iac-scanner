package model

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDropShadowedRawFindings(t *testing.T) {
	repoDir := t.TempDir()
	finding := func(file string, line int, rule string, mutate ...func(*Vulnerability)) Vulnerability {
		v := Vulnerability{FileName: file, Line: line, QueryID: rule, Platform: "Kubernetes"}
		for _, m := range mutate {
			m(&v)
		}
		return v
	}
	rendered := func(root string) func(*Vulnerability) {
		return func(v *Vulnerability) { v.RenderRoot = root; v.KustomizeResourceID = "Deployment|" + root }
	}
	suppressed := func(v *Vulnerability) { v.IsSuppressed = true }
	reportedAt := func(file string, line int) func(*Vulnerability) {
		return func(v *Vulnerability) { v.ReportLocation = &SourceLocation{Filename: file, LineStart: line} }
	}
	searchKey := func(key string) func(*Vulnerability) {
		return func(v *Vulnerability) { v.SearchKey = key }
	}
	severity := func(v *Vulnerability) { v.Severity = SeverityTrace }
	platform := func(name string) func(*Vulnerability) {
		return func(v *Vulnerability) { v.Platform = name }
	}

	tests := []struct {
		name  string
		in    []Vulnerability
		repo  string
		files []string // the files kept, as file:line:root
	}{
		{
			name: "a raw finding a render reports at its place is dropped",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a")),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a"},
		},
		{
			name: "the order of the findings does not matter",
			in: []Vulnerability{
				finding("p.yaml", 11, "r"),
				finding("p.yaml", 11, "r", rendered("a")),
			},
			files: []string{"p.yaml:11:a"},
		},
		{
			name: "another line, rule, file or platform is another place",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a")),
				finding("p.yaml", 12, "r"),
				finding("p.yaml", 11, "other"),
				finding("q.yaml", 11, "r"),
				finding("p.yaml", 11, "r", platform("Terraform")),
			},
			files: []string{"p.yaml:11:a", "p.yaml:12:", "p.yaml:11:", "q.yaml:11:", "p.yaml:11:"},
		},
		{
			name: "two subjects of one rule on one line are two places",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), searchKey("containers.name={{a}}")),
				finding("p.yaml", 11, "r", searchKey("containers.name={{a}}")),
				finding("p.yaml", 11, "r", searchKey("containers.name={{b}}")),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:"},
		},
		{
			name: "the object a search key names does not tell two places apart, its fields do",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), searchKey("metadata.name={{web}}.spec.containers.name={{c}}.privileged")),
				finding("p.yaml", 11, "r", searchKey("metadata.name={{placeholder}}.spec.containers.name={{c}}.privileged")),
				finding("p.yaml", 11, "r", searchKey("metadata.name={{placeholder}}.metadata.namespace={{x}}.spec.containers.name={{d}}.privileged")),
				finding("p.yaml", 11, "r", searchKey("metadata.name={{web}}.metadata.namespace={{x}}.spec.containers.name={{c}}.privileged")),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:"},
		},
		{
			name: "a render finding of severity trace is not reported and stands for nothing",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), severity),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:"},
		},
		{
			name: "findings of renders are never dropped, two roots of one place included",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a")),
				finding("p.yaml", 11, "r", rendered("b")),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:b"},
		},
		{
			name: "a raw finding with nothing at its place is kept",
			in: []Vulnerability{
				finding("p.yaml", 11, "r"),
				finding("q.yaml", 3, "r", rendered("a")),
			},
			files: []string{"p.yaml:11:", "q.yaml:3:a"},
		},
		{
			name: "a raw finding the render's suppressed finding alone stands for is kept",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), suppressed),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:"},
		},
		{
			name: "one unsuppressed render finding is enough to stand for it",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), suppressed),
				finding("p.yaml", 11, "r", rendered("b")),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:b"},
		},
		{
			name: "an unsuppressed render finding stands for it whatever the order of the renders",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a")),
				finding("p.yaml", 11, "r", rendered("b"), suppressed),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:b"},
		},
		{
			name: "a suppressed raw finding is dropped whatever the render's state",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), suppressed),
				finding("p.yaml", 11, "r", suppressed),
			},
			files: []string{"p.yaml:11:a"},
		},
		{
			name: "a finding reported elsewhere is placed where it is reported",
			in: []Vulnerability{
				finding("base/d.yaml", 5, "r", rendered("a"), reportedAt("overlay/kustomization.yaml", 2)),
				finding("overlay/kustomization.yaml", 2, "r"),
				finding("base/d.yaml", 5, "r"),
			},
			files: []string{"base/d.yaml:5:a", "base/d.yaml:5:"},
		},
		{
			name: "a path is the one the report names, whatever its form",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", reportedAt("p.yaml", 11), rendered("a")),
				finding(filepath.Join(repoDir, "p.yaml"), 11, "r"),
			},
			repo:  repoDir,
			files: []string{"p.yaml:11:a"},
		},
		{
			name: "a render finding detected at a place it is not reported at does not stand for it",
			in: []Vulnerability{
				finding("p.yaml", 11, "r", rendered("a"), reportedAt("k.yaml", 2)),
				finding("p.yaml", 11, "r"),
			},
			files: []string{"p.yaml:11:a", "p.yaml:11:"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := append([]Vulnerability(nil), tc.in...)
			out := DropShadowedRawFindings(tc.in, nil, tc.repo)
			var got []string
			for i := range out {
				file, line := out[i].FileName, out[i].Line
				if tc.repo != "" {
					file = resolvePath(file, nil, tc.repo)
				}
				got = append(got, file+":"+strconv.Itoa(line)+":"+out[i].RenderRoot)
			}
			require.Equal(t, tc.files, got)
			require.Equal(t, before, tc.in, "the input is not modified")
		})
	}
}

func TestDropShadowedRawFindingsKeepsWhatItDoesNotDrop(t *testing.T) {
	in := []Vulnerability{
		{FileName: "p.yaml", Line: 1, QueryID: "r", Platform: "Kubernetes"},
		{FileName: "p.yaml", Line: 1, QueryID: "r", Platform: "Kubernetes", RenderRoot: "a"},
		{FileName: "q.yaml", Line: 2, QueryID: "r", Platform: "Kubernetes"},
	}
	out := DropShadowedRawFindings(in, nil, "")
	require.Len(t, out, 2)
	require.Equal(t, in[1], out[0])
	require.Equal(t, in[2], out[1])

	same := DropShadowedRawFindings(in[1:], nil, "")
	require.Equal(t, in[1:], same)
	require.Same(t, &in[1], &same[0], "nothing to drop: the slice is returned as is")
}
