package utils

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func Test_SplitLines(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected []string
	}{
		{
			name: "should split",
			content: `resource "aws_s3_bucket" "b" {
				bucket = "my-tf-test-bucket"
				acl    = "authenticated-read"
			}`,
			expected: []string{
				"resource \"aws_s3_bucket\" \"b\" {",
				"bucket = \"my-tf-test-bucket\"",
				"acl    = \"authenticated-read\"",
				"}",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := *SplitLines(test.content)
			for idx, s := range got {
				got[idx] = strings.ReplaceAll(s, "\t", "")
			}
			require.Equal(t, test.expected, got)
		})
	}
}

func TestYAMLTextLines(t *testing.T) {
	for _, sep := range []string{"\n", "\r\n", "\r", "\u0085", "\u2028", "\u2029", "\r\n\u2028\n\u0085\u2029"} {
		for _, count := range []int{0, 3, 20} {
			source := "# header" + strings.Repeat(sep, count) + "\nkey: value\n"
			var node yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(source), &node))
			mapping := NewYAMLTextLines(source)
			if sep == "\n" || sep == "\r\n" {
				require.Nil(t, mapping)
			}
			mapping.Apply(&node)
			expected := strings.Count(source[:strings.Index(source, "key:")], "\n") + 1
			require.Equal(t, expected, node.Content[0].Line)
			require.Equal(t, expected, node.Content[0].Content[0].Line)
			require.Equal(t, "value", node.Content[0].Content[1].Value)
		}
	}
}

func TestYAMLTextLinesDoesNotRevisitAliasTargets(t *testing.T) {
	source := "# head\u2028\n\nbase: &base {value: ok}\nuse: *base\n"
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(source), &node))
	target := node.Content[0].Content[1]
	alias := node.Content[0].Content[3]
	NewYAMLTextLines(source).Apply(&node)
	require.Same(t, target, alias.Alias)
	require.Equal(t, 3, target.Line)
	require.Equal(t, 4, alias.Line)
	require.Equal(t, "ok", target.Content[1].Value)
}
