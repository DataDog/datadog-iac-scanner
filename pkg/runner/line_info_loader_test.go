package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser"
	jsonParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/json"
	terraformParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform"
	defaultYaml "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml/default"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
	"github.com/stretchr/testify/require"
)

func buildTestParser(t *testing.T, ctx context.Context, add func(*parser.Builder) *parser.Builder) *parser.Parser {
	t.Helper()
	ps, err := add(parser.NewBuilder(ctx)).Build([]string{""}, []string{""})
	require.NoError(t, err)
	require.Len(t, ps, 1)
	return ps[0]
}

func TestEnsureLineInfoDocument_matchesEagerParse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "main.tf")
	content := []byte(`resource "aws_s3_bucket" "logs" {
  bucket = "my-logs"
}
`)
	require.NoError(t, os.WriteFile(path, content, 0o600))

	p := buildTestParser(t, ctx, func(b *parser.Builder) *parser.Builder {
		return b.Add(terraformParser.NewDefault())
	})
	parsed, err := p.Parse(ctx, path, content, false, false, 15)
	require.NoError(t, err)
	require.Len(t, parsed.Docs, 1)

	file := &model.FileMetadata{
		OriginalData:      parsed.Content,
		Kind:              parsed.Kind,
		FilePath:          path,
		LinesOriginalData: utils.SplitLines(parsed.Content),
	}
	loader := newLineInfoLoader(p, path, 0, false, false, 15, false)
	lazyDoc, err := loader(ctx, file)
	require.NoError(t, err)

	eagerJ, err := json.Marshal(parsed.Docs[0])
	require.NoError(t, err)
	lazyJ, err := json.Marshal(lazyDoc)
	require.NoError(t, err)
	require.JSONEq(t, string(eagerJ), string(lazyJ))

	file.SetLineInfoLoader(loader)
	require.NoError(t, file.EnsureLineInfoDocument(ctx))
	require.True(t, reflect.DeepEqual(lazyDoc, file.LineInfoDocument))
}

func TestEnsureLineInfoDocument_minifiedTFPlanUsesOriginalData(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	minified := []byte(`{"format_version":"1.0","planned_values":{"root_module":{"resources":[{"address":"alicloud_db_instance.example","type":"alicloud_db_instance","name":"example","values":{"address":"0.0.0.0/0"}}]}}}`)
	require.NoError(t, os.WriteFile(path, minified, 0o600))

	jp := &jsonParser.Parser{}
	_, eagerFromMinified, _, _, err := jp.Parse(ctx, minified, path, false, 1)
	require.NoError(t, err)

	p := buildTestParser(t, ctx, func(b *parser.Builder) *parser.Builder {
		return b.Add(jp)
	})
	parsed, err := p.Parse(ctx, path, minified, false, false, 1)
	require.NoError(t, err)
	require.NotEqual(t, string(minified), parsed.Content)

	file := &model.FileMetadata{
		OriginalData:      parsed.Content,
		Kind:              model.KindTerraformPlan,
		FilePath:          path,
		LinesOriginalData: utils.SplitLines(parsed.Content),
	}
	loader := newLineInfoLoader(p, path, 0, false, false, 1, false)
	lazyDoc, err := loader(ctx, file)
	require.NoError(t, err)
	require.False(t, reflect.DeepEqual(eagerFromMinified[0], lazyDoc),
		"lazy reparse aligns _dd_lines with indented OriginalData, not the initial minified parse")

	// The lazy document holds the resource lines of a full reparse, the
	// only part of a plan line detection reads.
	reparsed, err := p.Parse(ctx, path, []byte(parsed.Content), false, false, 1)
	require.NoError(t, err)
	lazyJ, err := json.Marshal(lazyDoc)
	require.NoError(t, err)
	reparsedJ, err := json.Marshal(map[string]interface{}{"resource": reparsed.Docs[0]["resource"]})
	require.NoError(t, err)
	require.JSONEq(t, string(reparsedJ), string(lazyJ))

	// An exported line-info payload holds the whole reparse.
	exportedDoc, err := newLineInfoLoader(p, path, 0, false, false, 1, true)(ctx, file)
	require.NoError(t, err)
	exportedJ, err := json.Marshal(exportedDoc)
	require.NoError(t, err)
	wholeJ, err := json.Marshal(reparsed.Docs[0])
	require.NoError(t, err)
	require.JSONEq(t, string(wholeJ), string(exportedJ))
	require.Contains(t, exportedDoc, "_dd_tfplan_meta")

	file.SetLineInfoLoader(loader)
	require.NoError(t, file.EnsureLineInfoDocument(ctx))
	require.True(t, reflect.DeepEqual(lazyDoc, file.LineInfoDocument))
}

func TestYAMLAliasMetadataSurvivesSharedParse(t *testing.T) {
	for _, excessive := range []bool{false, true} {
		t.Run(fmt.Sprint(excessive), func(t *testing.T) {
			ctx := t.Context()
			p := buildTestParser(t, ctx, func(b *parser.Builder) *parser.Builder { return b.Add(&defaultYaml.Parser{}) })
			source := "kind: Pod\nspec: {hostNetwork: true}\n# *comment\n---\nkind: Role\nrules: [{verbs: ['*'], resources: [files/*.yaml]}]\n---\nvalue: &value true\ncopy: *value\n"
			if excessive {
				source += "v0: &v0 [one,two,three,four,five,six,seven,eight,nine,ten]\n"
				for i := 1; i <= 8; i++ {
					source += fmt.Sprintf("v%d: &v%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*v%d,", i-1), 10), ","))
				}
			}
			content := []byte(source)
			parsed, err := p.Parse(parser.WithLazyLineInfo(ctx), "first.yaml", content, false, false, 15)
			require.NoError(t, err)
			require.Equal(t, []bool{false, false, true}, parsed.YAMLAliasDocuments)
			require.Equal(t, []int{1, 5, 8}, parsed.YAMLSourceLines)
			require.Equal(t, parsed.YAMLSourceLines, parsed.YAMLTextLines)
			require.Equal(t, excessive, len(parsed.ParseDiagnostics) > 0)
			require.Equal(t, true, parsed.Docs[2]["copy"], "ordinary aliases remain expanded beside excessive aliases")
			svc := &Service{Parser: p, Tracker: noopTracker{}, Storage: nopLineInfoStorage{}}
			for _, filename := range []string{"first.yaml", "second.yaml"} {
				data := append([]byte(nil), content...)
				require.NoError(t, svc.sinkContent(ctx, filename, "scan", &Content{Content: &data}, nil, false, 15))
			}
			require.Len(t, svc.parsedShares, 1)
			require.Len(t, svc.files, 6)
			for i, file := range svc.files {
				require.Equal(t, i%3 == 2, file.HasYAMLAliases)
				require.Equal(t, []int{1, 5, 8}[i%3], file.YAMLSourceLine)
				require.Equal(t, []int{1, 5, 8}[i%3], file.YAMLTextLine)
				require.Equal(t, file.YAMLSourceLine, file.WithoutLineInfoView().YAMLSourceLine)
				require.Equal(t, file.Platform, file.WithoutLineInfoView().Platform)
				require.Equal(t, file.YAMLSourceLine, file.ShallowCopy().YAMLSourceLine)
				require.Equal(t, file.YAMLTextLine, file.ShallowCopy().YAMLTextLine)
				require.Equal(t, file.YAMLTextLine, file.WithoutLineInfoView().YAMLTextLine)
				require.Equal(t, file.HasYAMLAliases, file.ShallowCopy().HasYAMLAliases)
				require.Equal(t, file.HasYAMLAliases, file.WithoutLineInfoView().HasYAMLAliases)
				require.Equal(t, excessive, len(file.ParseDiagnostics) > 0)
				for _, diagnostic := range file.ParseDiagnostics {
					require.Equal(t, file.FilePath, diagnostic.FilePath)
					require.Positive(t, diagnostic.Line)
				}
				raw, err := json.Marshal(file.Document)
				require.NoError(t, err)
				require.NotContains(t, string(raw), "HasYAMLAliases")
				require.NotContains(t, string(raw), "YAMLSourceLine")
				require.NotContains(t, string(raw), "ParseDiagnostics")
			}
		})
	}
}
