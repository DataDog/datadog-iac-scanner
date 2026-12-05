/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package docker

import (
	"bytes"
	"slices"
	"strings"

	"github.com/moby/buildkit/frontend/dockerfile/command"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/pkg/errors"
)

// EnvEntry is one key/value pair declared by an ENV instruction.
type EnvEntry struct {
	Key            string
	Value          string   // expanded against the environment before this ENV
	RawValue       string   // as written before expansion
	ReferencedVars []string // variable names referenced in RawValue
}

// Instruction is a single BuildKit Dockerfile AST instruction with both raw
// and scope-expanded values.
type Instruction struct {
	Cmd            string
	SubCmd         string
	Flags          []string
	RawValue       []string
	Value          []string // raw-quote expanded (for shell commands, etc.)
	UnquotedValue  []string // declaration-expanded (quotes/escapes removed)
	EnvEntries     []EnvEntry
	UnresolvedRefs []string // variable names referenced in RawValue not bound in scope
	Original       string
	OriginalLine   string // BuildKit logical line with \r and leading BOM stripped (matches docker detector)
	StartLine      int
	EndLine        int
	JSON           bool
	FileOrder      int // 0-based instruction index across the Dockerfile
	StageOrder     int // 0-based instruction index within its stage (-1 in preamble)
}

// Stage represents one FROM build stage in a Dockerfile.
type Stage struct {
	Index        int
	Alias        string // lowercased BuildKit stage alias, "" if unnamed
	ParentStage  int    // index of earlier stage referenced by FROM, or -1
	From         Instruction
	Instructions []Instruction
}

// ParsedDockerfile holds the structured stage-and-instruction representation of
// a Dockerfile produced by BuildKit's parser and pkg/parser/docker's scope
// tracker.
type ParsedDockerfile struct {
	EscapeToken rune
	Preamble    []Instruction
	Stages      []Stage
}

// ParseInstructions parses a Dockerfile into stages and instructions using
// BuildKit's AST parser and BuildKit-accurate ARG/ENV scoping.
func ParseInstructions(fileContent []byte) (*ParsedDockerfile, error) {
	parsed, err := parser.Parse(bytes.NewReader(fileContent))
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse Dockerfile")
	}

	lex := newWordExpander(parsed.EscapeToken, true)
	declarationLex := newWordExpander(parsed.EscapeToken, false)
	stages := newStageScopes()

	out := &ParsedDockerfile{
		EscapeToken: parsed.EscapeToken,
	}
	stageByAlias := make(map[string]int)
	currentStageIdx := -1

	for fileOrder, child := range parsed.AST.Children {
		cmd := commandFromNode(child)
		rawValue := slices.Clone(cmd.Value)

		inst := Instruction{
			Cmd:          cmd.Cmd,
			SubCmd:       cmd.SubCmd,
			Flags:        slices.Clone(cmd.Flags),
			RawValue:     rawValue,
			Original:     cmd.Original,
			OriginalLine: strings.TrimPrefix(strings.ReplaceAll(child.Original, "\r", ""), "\ufeff"),
			StartLine:    cmd.StartLine,
			EndLine:      cmd.EndLine,
			JSON:         cmd.JSON,
			FileOrder:    fileOrder,
		}

		if cmd.Cmd == command.From {
			inst.StageOrder = 0
			inst.Flags = expandValues(declarationLex, slices.Clone(cmd.Flags), stages.globals)
			inst.UnquotedValue = expandValues(declarationLex, slices.Clone(rawValue), stages.globals)
			inst.UnresolvedRefs = remainingUnresolvedRefs(inst.UnquotedValue, byte(parsed.EscapeToken))

			parentIdx := -1
			if len(inst.UnquotedValue) > 0 {
				if p, ok := stageByAlias[strings.ToLower(inst.UnquotedValue[0])]; ok {
					parentIdx = p
				}
			}
			alias := ""
			if len(rawValue) >= 3 && strings.EqualFold(rawValue[1], "as") {
				alias = strings.ToLower(rawValue[2])
			}

			stages.enter(child, declarationLex)
			stages.expandCommand(&cmd, lex, declarationLex)
			inst.Value = cmd.Value

			idx := len(out.Stages)
			out.Stages = append(out.Stages, Stage{
				Index:       idx,
				Alias:       alias,
				ParentStage: parentIdx,
				From:        inst,
			})
			if alias != "" {
				stageByAlias[alias] = idx
			}
			currentStageIdx = idx
			continue
		}

		beforeEnv := stages.current()
		if len(cmd.Flags) > 0 {
			inst.Flags = expandValues(declarationLex, slices.Clone(cmd.Flags), beforeEnv)
		}
		switch cmd.Cmd {
		case command.Env:
			inst.EnvEntries = parseEnvEntries(rawValue, declarationLex, byte(parsed.EscapeToken), beforeEnv)
		case command.Workdir, command.User, command.Expose, command.Copy, command.Add:
			inst.UnquotedValue = expandValues(declarationLex, slices.Clone(rawValue), beforeEnv)
			inst.UnresolvedRefs = remainingUnresolvedRefs(inst.UnquotedValue, byte(parsed.EscapeToken))
		}

		stages.expandCommand(&cmd, lex, declarationLex)
		inst.Value = cmd.Value

		if currentStageIdx < 0 {
			inst.StageOrder = -1
			out.Preamble = append(out.Preamble, inst)
		} else {
			st := &out.Stages[currentStageIdx]
			inst.StageOrder = len(st.Instructions) + 1
			st.Instructions = append(st.Instructions, inst)
		}
	}

	return out, nil
}

func parseEnvEntries(values []string, lex *wordExpander, escape byte, before *envNode) []EnvEntry {
	if len(values)%3 != 0 {
		return nil
	}
	entries := make([]EnvEntry, 0, len(values)/3)
	for i := 0; i+1 < len(values); i += 3 {
		key := expandValues(lex, []string{values[i]}, before)[0]
		rawVal := values[i+1]
		expandedVal := expandValues(lex, []string{rawVal}, before)[0]
		scan := scanWord(rawVal, escape)
		var refs []string
		if len(scan.refs) > 0 {
			seen := make(map[string]struct{}, len(scan.refs))
			for _, r := range scan.refs {
				if r.name == "" {
					continue
				}
				if _, dup := seen[r.name]; dup {
					continue
				}
				seen[r.name] = struct{}{}
				refs = append(refs, r.name)
			}
		}
		entries = append(entries, EnvEntry{
			Key:            key,
			Value:          expandedVal,
			RawValue:       rawVal,
			ReferencedVars: refs,
		})
	}
	return entries
}

// remainingUnresolvedRefs inspects post-expansion values for any variable
// references that remained unexpanded. Because expansion already evaluated
// transitive bindings and parameter-operator branches, this captures transitive
// unresolved references while avoiding false positives on dead fallback branches.
func remainingUnresolvedRefs(expanded []string, escape byte) []string {
	var out []string
	var seen map[string]struct{}
	for _, v := range expanded {
		if !strings.Contains(v, "$") {
			continue
		}
		scan := scanWord(v, escape)
		for _, r := range scan.refs {
			if r.name == "" {
				continue
			}
			if _, dup := seen[r.name]; dup {
				continue
			}
			if seen == nil {
				seen = make(map[string]struct{})
			}
			seen[r.name] = struct{}{}
			out = append(out, r.name)
		}
	}
	return out
}
