/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// comment is a struct that holds the comment
type comment string

// Ignore is a struct that holds the lines to ignore
type Ignore struct {
	// Lines is the lines to ignore
	Lines []int
}

// build builds the ignore struct
func (i *Ignore) build(lines []int) {
	i.Lines = append(i.Lines, lines...)
}

// GetLines returns the lines to ignore
func (i *Ignore) GetLines() []int {
	return RemoveDuplicates(i.Lines)
}

// ignoreCommentsYAML sets the lines to ignore for a yaml file
func (ignore *Ignore) ignoreCommentsYAML(node *yaml.Node) {
	linesIgnore := make([]int, 0)
	if node.HeadComment != "" {
		// Squence Node - Head Comment comes in root node
		if node.Kind == yaml.MappingNode && (*comment)(&node.HeadComment).value() == IgnoreBlock {
			// A comment on the mapping itself owns the whole mapping.
			block := *node
			if block.Line == 0 && len(block.Content) > 0 {
				block.Line = block.Content[0].Line
			}
			linesIgnore = append(linesIgnore, processBlock(yaml.SequenceNode, []*yaml.Node{&block}, 0)...)
		} else {
			linesIgnore = append(linesIgnore, processCommentYAML((*comment)(&node.HeadComment), 0, node, node.Kind, false)...)
		}
		ignore.build(linesIgnore)
		return
	}
	// check if comment is in the content
	for i, content := range node.Content {
		if content.FootComment != "" && i+2 < len(node.Content) {
			linesIgnore = append(linesIgnore, processCommentYAML((*comment)(&content.FootComment), i+2, node, node.Kind, true)...)
		}
		if content.HeadComment == "" {
			continue
		}
		linesIgnore = append(linesIgnore, processCommentYAML((*comment)(&content.HeadComment), i, node, node.Kind, false)...)
	}

	ignore.build(linesIgnore)
}

// processCommentYAML returns the lines to ignore
func processCommentYAML(comment *comment, position int, content *yaml.Node, kind yaml.Kind, isFooter bool) (linesIgnore []int) {
	linesIgnore = make([]int, 0)
	switch com := (*comment).value(); com {
	case IgnoreLine:
		linesIgnore = append(linesIgnore, processLine(kind, content, position)...)
	case IgnoreBlock:
		if kind == yaml.ScalarNode || kind == yaml.AliasNode {
			linesIgnore = append(linesIgnore, processLine(kind, content, position)...)
		} else {
			linesIgnore = append(linesIgnore, processBlock(kind, content.Content, position)...)
		}
	default:
		linesIgnore = append(linesIgnore, processRegularLine(string(*comment), content, position, isFooter)...)
	}

	return
}

func getSeqLastLine(content *yaml.Node) int {
	if len(content.Content) == 0 {
		return content.Line
	}

	return content.Content[len(content.Content)-1].Line
}

func getFootComments(comment string, content *yaml.Node, position, commentsNumber int) (linesIgnore []int) {
	for { // get the right position where the comment is a foot comment
		// nolint:staticcheck
		if content.Content[position].FootComment == comment {
			break
		}
		position--
	}

	line := content.Content[position].Line

	if content.Content[position+1].Kind == yaml.SequenceNode {
		// get the last line of the sequence through the sequence after the content that has the comment as a foot comment
		// example:
		// - proto: tcp  // content.Content[position]
		//   ports:      // content.Content[position+1]
		//     - 80
		//     - 443    //  last line of the sequence
		//   # public ALB 80 + 443 must be access able from everywhere
		line = getSeqLastLine(content.Content[position+1])
	}

	for i := 1; i <= commentsNumber; i++ {
		linesIgnore = append(linesIgnore, line+i)
	}

	return
}

func processRegularLine(comment string, content *yaml.Node, position int, isFooter bool) (linesIgnore []int) {
	linesIgnore = make([]int, 0)

	if len(content.Content) == 0 {
		return linesIgnore
	}

	line := content.Content[position].Line
	commentsNumber := strings.Count(comment, "\n") + 1 // number of comments (coverage of nested comments)

	if isFooter { // comment is a foot comment
		return getFootComments(comment, content, position, commentsNumber)
	}

	// comment is not a foot comment

	if DDCommentRgxpYaml.MatchString(comment) {
		// has dd-iac-scan ignore at the end of the comment
		linesIgnore = append(linesIgnore, line)
	}
	for i := 1; i <= commentsNumber; i++ {
		linesIgnore = append(linesIgnore, line-i)
	}

	return linesIgnore
}

// processLine returns the lines to ignore for a line
func processLine(kind yaml.Kind, content *yaml.Node, position int) (linesIgnore []int) {
	linesIgnore = make([]int, 0)
	var nodeToIgnore *yaml.Node
	if kind == yaml.ScalarNode || kind == yaml.AliasNode {
		nodeToIgnore = content
	} else {
		nodeToIgnore = content.Content[position]
	}

	linesIgnore = append(linesIgnore, nodeToIgnore.Line-1, nodeToIgnore.Line)
	// A multiline alias use belongs to the key carrying the directive too.
	if kind == yaml.MappingNode && position+1 < len(content.Content) && content.Content[position+1].Kind == yaml.AliasNode {
		linesIgnore = append(linesIgnore, content.Content[position+1].Line)
	}
	return
}

// processBlock returns the lines to ignore for a block
func processBlock(kind yaml.Kind, content []*yaml.Node, position int) (linesIgnore []int) {
	linesIgnore = make([]int, 0)
	if position < 0 || position >= len(content) {
		return linesIgnore
	}
	var contentToIgnore []*yaml.Node
	switch kind {
	case yaml.SequenceNode:
		if position >= 0 && position < len(content) {
			contentToIgnore = content[position].Content
		}
	case yaml.MappingNode:
		if position == 0 {
			contentToIgnore = content
			break
		}
		if position+1 >= len(content) {
			return linesIgnore
		}
		contentToIgnore = content[position+1].Content
	default:
		contentToIgnore = content
	}

	if len(contentToIgnore) == 0 {
		linesIgnore = append(linesIgnore, content[position].Line, content[position].Line-1)
		return append(linesIgnore, yamlBlockValueLines(kind, content, position)...)
	}

	linesIgnore = append(linesIgnore, content[position].Line, content[position].Line-1)
	linesIgnore = append(linesIgnore, Range(contentToIgnore[0].Line,
		getNodeLastLine(contentToIgnore[len(contentToIgnore)-1]))...)
	return linesIgnore
}

// yamlBlockValueLines includes the value of a block directive attached to a key.
func yamlBlockValueLines(kind yaml.Kind, content []*yaml.Node, position int) []int {
	if kind != yaml.MappingNode || position+1 >= len(content) {
		return nil
	}
	value := content[position+1]
	if value.Kind == yaml.AliasNode {
		return []int{value.Line}
	}
	if value.Kind == yaml.ScalarNode && strings.Contains(value.Value, "\n") {
		return Range(value.Line, getNodeLastLine(value))
	}
	return nil
}

// getNodeLastLine returns the last line of a node
func getNodeLastLine(node *yaml.Node) (lastLine int) {
	lastLine = node.Line
	if len(node.Content) > 0 {
		for _, content := range node.Content {
			if content.Line > lastLine {
				lastLine = content.Line
			}
			if lineContent := getNodeLastLine(content); lineContent > lastLine {
				lastLine = lineContent
			}
		}
	} else if reflect.TypeOf(node.Value).Kind() == reflect.String {
		lastLine += strings.Count(node.Value, "\n")
	}

	return
}

// YAMLCommentCommand returns the command a YAML comment carries, as the YAML
// ignore logic reads it: the first ignore command it names.
func YAMLCommentCommand(text string) CommentCommand {
	return (*comment)(&text).value()
}

// value returns the value of the comment
func (c *comment) value() (value CommentCommand) {
	comment := strings.ToLower(string(*c))
	if isHelm(comment) {
		res := DDGetContentCommentRgxp.FindString(comment)
		if res != "" {
			comment = res
		}
	}
	// check if we are working with a dd-iac-scan command
	if DDCommentRgxp.MatchString(comment) {
		comment = DDCommentRgxp.ReplaceAllString(comment, "")
		comment = strings.Trim(comment, "\n")
		commands := strings.Split(strings.Trim(comment, "\r"), " ")
		value = ProcessCommands(commands)
		return
	}
	return CommentCommand(comment)
}

func isHelm(comment string) bool {
	return strings.Contains(comment, "helm")
}
