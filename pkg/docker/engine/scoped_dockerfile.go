/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package dockerengine

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/detector"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/docker"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/shell"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/moby/buildkit/frontend/dockerfile/command"
)

const (
	dockerfileResourceType = "dockerfile_container"
	dockerfileResourceName = "dockerfile_container"
	dockerfileStageType    = "dockerfile_stage"
	defaultAdjacentLines   = 3

	keyImage     = "image"
	keyIsScratch = "is_scratch"
	keyOrder     = "order"
	keyShell     = "shell"
	keyValue     = "value"
	keyText      = "text"
	keyName      = "name"
	keyRaw       = "raw"
	keyTag       = "tag"
	keyScope     = "scope"
	keyDeferred  = "deferred"
	keyKind      = "kind"
	keyCall      = "call"
	keyKnown     = "known"
)

var defaultShell = []string{"/bin/sh", "-c"}

type stageState struct {
	rootImage           map[string]any
	rootImageUnknown    any // nil, true, or map[string]any{"tag": true}
	isScratch           bool
	effectiveUser       string
	effectiveUserIsRoot bool
	userUnknown         bool
	hasUser             bool
	hasHealthcheck      bool
	effectiveShell      []string
	effectiveWorkdir    string
	workdirUnknown      bool
}

type pendingCopyRef struct {
	res       *engine.ScopedResource
	fromFlag  string
	stageIdx  int
	stageName string
}

// BuildDockerfileScopedUnit projects one Dockerfile into a canonical
// engine.ScopedUnit using BuildKit's AST, pkg/parser/docker's scope expansion,
// and pkg/parser/shell's command/package/pipeline analyzer.
func BuildDockerfileScopedUnit(file *model.FileMetadata, repoPath string) (*engine.ScopedUnit, error) {
	if file == nil {
		return nil, nil
	}
	parsed, err := docker.ParseInstructions([]byte(file.OriginalData))
	if err != nil {
		return nil, err
	}

	unit := &engine.ScopedUnit{
		ID:        scopedUnitID(file.FilePath, repoPath),
		Platform:  platforms.Dockerfile,
		Resources: make(map[string][]*engine.ScopedResource),
		ByID:      make(map[string]*engine.ScopedResource),
	}

	// Preamble instructions (before the first FROM).
	preambleCounts := make(map[string]int)
	for i := range parsed.Preamble {
		inst := &parsed.Preamble[i]
		idx := preambleCounts[inst.Cmd]
		preambleCounts[inst.Cmd]++
		resID := fmt.Sprintf("preamble.%s[%d]", inst.Cmd, idx)
		res := buildInstructionResource(file, inst, resID, "", true, false, defaultShell, "", false)
		addResource(unit, "dockerfile_"+inst.Cmd, res)
	}

	// Precompute stage IDs and alias -> stage ID map for ref linking.
	stageIDs := make([]string, len(parsed.Stages))
	stageRes := make([]*engine.ScopedResource, len(parsed.Stages))
	aliasToStageID := make(map[string]string, len(parsed.Stages))
	for i := range parsed.Stages {
		stageIDs[i] = fmt.Sprintf("stage[%d]", i)
		if parsed.Stages[i].Alias != "" {
			aliasToStageID[parsed.Stages[i].Alias] = stageIDs[i]
		}
	}

	// Process each stage in BuildKit execution order, propagating inherited state.
	states := make([]stageState, len(parsed.Stages))
	lastStageIdx := len(parsed.Stages) - 1
	var pendingCopies []pendingCopyRef

	for i := range parsed.Stages {
		states[i] = projectStage(file, unit, &parsed.Stages[i], i == lastStageIdx, stageIDs, stageRes, states, &pendingCopies)
	}

	// Link COPY --from=<stage> after all stages exist so forward stage refs
	// and duplicate-alias self-refs resolve accurately.
	for _, pc := range pendingCopies {
		if targetIdx, found := resolveCopyStageRef(pc.fromFlag, pc.stageIdx, pc.stageName, aliasToStageID, stageIDs); found {
			addRef(pc.res, stageRes[targetIdx], dockerfileStageType, "from_stage", stageIDs[targetIdx])
		}
	}

	if len(unit.ByID) == 0 {
		return nil, nil
	}
	return unit, nil
}

func projectStage(
	file *model.FileMetadata,
	unit *engine.ScopedUnit,
	st *docker.Stage,
	isFinal bool,
	stageIDs []string,
	stageRes []*engine.ScopedResource,
	states []stageState,
	pendingCopies *[]pendingCopyRef,
) stageState {
	stageID := stageIDs[st.Index]
	rawImg := firstSliceVal(st.From.UnquotedValue, st.From.Value)
	img := parseImageRef(rawImg)
	isStageRef := st.ParentStage >= 0
	isScratch := !isStageRef && strings.EqualFold(rawImg, "scratch")

	var stageUnknowns map[string]any
	var imgUnknown any
	if len(st.From.UnresolvedRefs) > 0 {
		stageUnknowns = imageUnknowns(rawImg)
		if stageUnknowns != nil {
			imgUnknown = stageUnknowns[keyImage]
		}
	}

	state := initStageState(img, imgUnknown, isScratch, isStageRef, st.ParentStage, states)
	lastUserPos := lastUserIndex(st.Instructions)

	stageAttrs := map[string]any{
		"index":        st.Index,
		"alias":        st.Alias,
		keyImage:       img,
		"flags":        parseInstructionFlags(st.From.Flags),
		keyIsScratch:   isScratch,
		"is_stage_ref": isStageRef,
		"is_final":     isFinal,
	}

	sr := &engine.ScopedResource{
		ID:       stageID,
		Attrs:    stageAttrs,
		Unknowns: stageUnknowns,
		Type:     dockerfileResourceType,
		Name:     dockerfileResourceName,
		FileID:   file.ID,
		Locate:   newDockerfileScopedLocator(file, st.From.StartLine, st.From.EndLine, st.From.OriginalLine),
	}
	if isStageRef {
		addRef(sr, stageRes[st.ParentStage], dockerfileStageType, "from_stage", stageIDs[st.ParentStage])
	}
	stageRes[st.Index] = sr
	addResource(unit, dockerfileStageType, sr)

	cmdCounts := make(map[string]int)
	for j := range st.Instructions {
		inst := &st.Instructions[j]
		cmdIdx := cmdCounts[inst.Cmd]
		cmdCounts[inst.Cmd]++
		resID := fmt.Sprintf("%s.%s[%d]", stageID, inst.Cmd, cmdIdx)

		isLastUser := inst.Cmd == command.User && j == lastUserPos
		res := buildInstructionResource(
			file, inst, resID, stageID, false, isLastUser, state.effectiveShell, state.effectiveUser, state.userUnknown,
		)
		addRef(res, sr, dockerfileStageType, "stage", stageID)
		if inst.Cmd == command.Copy {
			flags, _ := res.Attrs["flags"].(map[string]any)
			if fromFlag, _ := flags["from"].(string); fromFlag != "" {
				*pendingCopies = append(*pendingCopies, pendingCopyRef{
					res:       res,
					fromFlag:  fromFlag,
					stageIdx:  st.Index,
					stageName: st.Alias,
				})
			}
		}
		addResource(unit, "dockerfile_"+inst.Cmd, res)
		advanceStageState(&state, inst)
	}

	sr.Computed = buildStageComputed(&state)
	sr.ComputedUnknowns = buildStageComputedUnknowns(&state)
	return state
}

func initStageState(img map[string]any, imgUnknown any, isScratch, isStageRef bool, parentIdx int, states []stageState) stageState {
	if !isStageRef {
		return stageState{
			rootImage:        img,
			rootImageUnknown: imgUnknown,
			isScratch:        isScratch,
			effectiveShell:   slices.Clone(defaultShell),
		}
	}
	parent := states[parentIdx]
	return stageState{
		rootImage:           parent.rootImage,
		rootImageUnknown:    parent.rootImageUnknown,
		isScratch:           parent.isScratch,
		effectiveUser:       parent.effectiveUser,
		effectiveUserIsRoot: parent.effectiveUserIsRoot,
		userUnknown:         parent.userUnknown,
		hasUser:             parent.hasUser,
		hasHealthcheck:      parent.hasHealthcheck,
		effectiveShell:      slices.Clone(parent.effectiveShell),
		effectiveWorkdir:    parent.effectiveWorkdir,
		workdirUnknown:      parent.workdirUnknown,
	}
}

func lastUserIndex(instructions []docker.Instruction) int {
	pos := -1
	for j := range instructions {
		if instructions[j].Cmd == command.User {
			pos = j
		}
	}
	return pos
}

func resolveCopyStageRef(fromFlag string, curIdx int, curAlias string, aliasToStageID map[string]string, stageIDs []string) (int, bool) {
	if curAlias != "" && strings.EqualFold(fromFlag, curAlias) {
		return curIdx, true
	}
	return resolveStageRef(fromFlag, aliasToStageID, stageIDs)
}

func advanceStageState(state *stageState, inst *docker.Instruction) {
	switch inst.Cmd {
	case command.User:
		rawUser := firstSliceVal(inst.UnquotedValue, inst.Value)
		u, _, isRoot := parseUserSpec(rawUser)
		state.effectiveUser = u
		state.effectiveUserIsRoot = isRoot
		state.userUnknown = len(inst.UnresolvedRefs) > 0 && strings.Contains(u, "$")
		state.hasUser = true
	case command.Shell:
		if len(inst.Value) > 0 {
			state.effectiveShell = slices.Clone(inst.Value)
		}
	case command.Workdir:
		p := firstSliceVal(inst.UnquotedValue, inst.Value)
		if len(inst.UnresolvedRefs) > 0 {
			state.workdirUnknown = true
			state.effectiveWorkdir = p
			return
		}
		if p != "" {
			if isAbsoluteWorkdir(p) {
				state.workdirUnknown = false
				state.effectiveWorkdir = p
			} else if state.effectiveWorkdir == "" {
				state.effectiveWorkdir = "/" + strings.TrimLeft(p, "/")
			} else {
				state.effectiveWorkdir = strings.TrimRight(state.effectiveWorkdir, "/") + "/" + p
			}
		}
	case command.Healthcheck:
		state.hasHealthcheck = len(inst.Value) == 0 || !strings.EqualFold(inst.Value[0], "none")
	}
}

func buildStageComputed(st *stageState) map[string]any {
	computed := map[string]any{
		"root_image":        st.rootImage,
		keyIsScratch:        st.isScratch,
		"has_user":          st.hasUser,
		"has_healthcheck":   st.hasHealthcheck,
		"effective_shell":   stringsToAny(st.effectiveShell),
		"effective_workdir": st.effectiveWorkdir,
	}
	if st.hasUser {
		computed["effective_user"] = st.effectiveUser
		computed["effective_user_is_root"] = st.effectiveUserIsRoot
	}
	return computed
}

func buildStageComputedUnknowns(st *stageState) map[string]any {
	var u map[string]any
	set := func(k string, v any) {
		if u == nil {
			u = make(map[string]any)
		}
		u[k] = v
	}
	if st.rootImageUnknown != nil {
		set("root_image", st.rootImageUnknown)
	}
	if st.userUnknown {
		set("effective_user", true)
		set("effective_user_is_root", true)
	}
	if st.workdirUnknown {
		set("effective_workdir", true)
	}
	return u
}

func buildInstructionResource(
	file *model.FileMetadata,
	inst *docker.Instruction,
	resID string,
	_ string,
	inPreamble bool,
	isLastUser bool,
	effectiveShell []string,
	effectiveUser string,
	effectiveUserUnknown bool,
) *engine.ScopedResource {
	attrs := map[string]any{
		keyOrder:     inst.StageOrder,
		"file_order": inst.FileOrder,
	}
	if inPreamble {
		attrs["in_preamble"] = true
	}

	res := &engine.ScopedResource{
		ID:     resID,
		Attrs:  attrs,
		Type:   dockerfileResourceType,
		Name:   dockerfileResourceName,
		FileID: file.ID,
		Locate: newDockerfileScopedLocator(file, inst.StartLine, inst.EndLine, inst.OriginalLine),
	}

	switch inst.Cmd {
	case command.Run:
		populateRun(res, inst, effectiveShell, effectiveUser, effectiveUserUnknown)
	case command.Copy, command.Add:
		populateCopyOrAdd(res, inst)
	case command.User:
		populateUser(res, inst, isLastUser)
	case command.Expose:
		populateExpose(res, inst)
	case command.Env:
		populateEnv(res, inst)
	case command.Arg:
		populateArg(res, inst, inPreamble)
	case command.Workdir:
		populateWorkdir(res, inst)
	case command.Healthcheck:
		populateHealthcheck(res, inst)
	case command.Shell:
		attrs["argv"] = stringsToAny(inst.Value)
	case command.Cmd, command.Entrypoint:
		populateCmdOrEntrypoint(res, inst)
	case command.Onbuild:
		attrs["trigger_cmd"] = inst.SubCmd
		attrs["trigger_args"] = stringsToAny(inst.Value)
	default:
		attrs[keyValue] = stringsToAny(inst.Value)
		attrs["flags"] = parseInstructionFlags(inst.Flags)
		attrs["form"] = instructionForm(inst.JSON)
	}

	return res
}

func populateRun(
	res *engine.ScopedResource,
	inst *docker.Instruction,
	effectiveShell []string,
	effectiveUser string,
	effectiveUserUnknown bool,
) {
	attrs := res.Attrs
	attrs["form"] = instructionForm(inst.JSON)
	attrs["flags"] = parseInstructionFlags(inst.Flags)
	attrs["effective_shell"] = stringsToAny(effectiveShell)
	if effectiveUser != "" {
		attrs["effective_user"] = effectiveUser
		if effectiveUserUnknown {
			res.Unknowns = map[string]any{"effective_user": true}
		}
	}

	var facts *shell.Facts
	if inst.JSON {
		attrs["argv"] = stringsToAny(inst.Value)
		facts = shell.AnalyzeArgv(inst.Value)
	} else {
		script := strings.Join(inst.Value, " ")
		attrs["script"] = script
		facts = shell.AnalyzeShell(script, effectiveShell)
	}

	if facts != nil {
		computed, precedesTruncated := shellFactsToMap(facts)
		res.Computed = computed
		if !facts.Complete || precedesTruncated {
			res.ComputedUnknowns = make(map[string]any, 2)
			if !facts.Complete {
				res.ComputedUnknowns[keyShell] = true
			}
			if precedesTruncated {
				res.ComputedUnknowns["precedes"] = true
			}
		}
	}
}

func populateCopyOrAdd(res *engine.ScopedResource, inst *docker.Instruction) {
	attrs := res.Attrs
	vals := inst.UnquotedValue
	if len(vals) == 0 {
		vals = inst.Value
	}
	var sources []any
	dest := ""
	if len(vals) >= 2 {
		sources = stringsToAny(vals[:len(vals)-1])
		dest = vals[len(vals)-1]
	} else {
		sources = []any{}
		if len(vals) == 1 {
			dest = vals[0]
		}
	}
	attrs["sources"] = sources
	attrs["destination"] = dest
	attrs["flags"] = parseInstructionFlags(inst.Flags)
	attrs["form"] = instructionForm(inst.JSON)
	if len(inst.UnresolvedRefs) > 0 {
		res.Unknowns = map[string]any{"sources": true, "destination": true}
	}
}

func populateUser(res *engine.ScopedResource, inst *docker.Instruction, isLastInStage bool) {
	raw := firstSliceVal(inst.UnquotedValue, inst.Value)
	user, group, isRoot := parseUserSpec(raw)
	res.Attrs["user"] = user
	res.Attrs["group"] = group
	res.Attrs[keyRaw] = raw
	res.Attrs["is_root"] = isRoot
	res.Attrs["is_last_in_stage"] = isLastInStage
	if len(inst.UnresolvedRefs) > 0 {
		u := make(map[string]any, 3)
		if strings.Contains(user, "$") {
			u["user"] = true
			u["is_root"] = true
		}
		if strings.Contains(group, "$") {
			u["group"] = true
		}
		if len(u) > 0 {
			res.Unknowns = u
		}
	}
}

func populateExpose(res *engine.ScopedResource, inst *docker.Instruction) {
	vals := inst.UnquotedValue
	if len(vals) == 0 {
		vals = inst.Value
	}
	ports, unknownPorts := parseExposePorts(vals)
	res.Attrs["ports"] = ports
	if unknownPorts || len(inst.UnresolvedRefs) > 0 {
		res.Unknowns = map[string]any{"ports": true}
	}
}

func populateEnv(res *engine.ScopedResource, inst *docker.Instruction) {
	entries := make([]any, 0, len(inst.EnvEntries))
	for _, e := range inst.EnvEntries {
		entries = append(entries, map[string]any{
			"key":             e.Key,
			keyValue:          e.Value,
			"raw_value":       e.RawValue,
			"referenced_vars": stringsToAny(e.ReferencedVars),
		})
	}
	res.Attrs["entries"] = entries
}

func populateArg(res *engine.ScopedResource, inst *docker.Instruction, isGlobal bool) {
	entries := make([]any, 0, len(inst.RawValue))
	for _, raw := range inst.RawValue {
		name, defVal, hasDef := strings.Cut(raw, "=")
		entry := map[string]any{
			keyName:       name,
			"has_default": hasDef,
		}
		if hasDef {
			entry["default"] = defVal
		}
		entries = append(entries, entry)
	}
	res.Attrs["entries"] = entries
	res.Attrs["is_global"] = isGlobal
}

func populateWorkdir(res *engine.ScopedResource, inst *docker.Instruction) {
	p := firstSliceVal(inst.UnquotedValue, inst.Value)
	rawP := ""
	if len(inst.RawValue) > 0 {
		rawP = inst.RawValue[0]
	}
	isAbs := isAbsoluteWorkdir(p)
	res.Attrs["path"] = p
	res.Attrs["raw_path"] = rawP
	res.Attrs["is_absolute"] = isAbs
	if len(inst.UnresolvedRefs) > 0 {
		u := map[string]any{"path": true}
		if !isAbs {
			u["is_absolute"] = true
		}
		res.Unknowns = u
	}
}

func populateHealthcheck(res *engine.ScopedResource, inst *docker.Instruction) {
	attrs := res.Attrs
	isNone := len(inst.Value) > 0 && strings.EqualFold(inst.Value[0], "none")
	attrs["none"] = isNone
	attrs["flags"] = parseInstructionFlags(inst.Flags)
	attrs["form"] = instructionForm(inst.JSON)
	if !isNone {
		vals := inst.Value
		if len(vals) > 0 && strings.EqualFold(vals[0], "cmd") {
			vals = vals[1:]
		}
		if inst.JSON {
			attrs["argv"] = stringsToAny(vals)
		} else {
			attrs["script"] = strings.Join(vals, " ")
		}
	}
}

func populateCmdOrEntrypoint(res *engine.ScopedResource, inst *docker.Instruction) {
	attrs := res.Attrs
	attrs["form"] = instructionForm(inst.JSON)
	if inst.JSON {
		attrs["argv"] = stringsToAny(inst.Value)
	} else {
		attrs["script"] = strings.Join(inst.Value, " ")
	}
}

func parseImageRef(raw string) map[string]any {
	ref := raw
	digest := ""
	if before, after, ok := strings.Cut(ref, "@"); ok {
		ref = before
		digest = after
	}

	registry := ""
	rest := ref
	if before, after, ok := strings.Cut(ref, "/"); ok {
		if strings.ContainsAny(before, ".:") || before == "localhost" {
			registry = before
			rest = after
		}
	}

	tag := ""
	repo := rest
	if colonIdx := lastColonOutsideBraces(rest); colonIdx >= 0 {
		tag = rest[colonIdx+1:]
		repo = rest[:colonIdx]
	}

	return map[string]any{
		keyRaw:       raw,
		"registry":   registry,
		"repository": repo,
		keyTag:       tag,
		"digest":     digest,
	}
}

func imageUnknowns(rawImg string) map[string]any {
	if !strings.Contains(rawImg, "$") {
		return nil
	}
	// If the digest contains an unresolved variable, mark the whole image unknown.
	beforeAt, afterAt, _ := strings.Cut(rawImg, "@")
	if strings.Contains(afterAt, "$") {
		return map[string]any{keyImage: true}
	}
	// If only the tag portion (after ':' with no '/' in suffix, so not a
	// registry:port/repo colon) contains an unresolved variable, mark only
	// image.tag unknown so registry/repository checks still work.
	if colonIdx := lastColonOutsideBraces(beforeAt); colonIdx >= 0 {
		prefix := beforeAt[:colonIdx]
		suffix := beforeAt[colonIdx+1:]
		if !strings.Contains(suffix, "/") && !strings.Contains(prefix, "$") && strings.Contains(suffix, "$") {
			return map[string]any{
				keyImage: map[string]any{keyTag: true},
			}
		}
	}
	return map[string]any{keyImage: true}
}

// lastColonOutsideBraces returns the index of the last ':' in s that is not
// nested inside `${...}` parameter expansion braces, or -1 if none exists.
func lastColonOutsideBraces(s string) int {
	depth := 0
	last := -1
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			depth++
			i++
			continue
		}
		if s[i] == '}' && depth > 0 {
			depth--
			continue
		}
		if s[i] == ':' && depth == 0 {
			last = i
		}
	}
	return last
}

func parseInstructionFlags(flags []string) map[string]any {
	out := make(map[string]any, len(flags))
	for _, f := range flags {
		trimmed := strings.TrimPrefix(f, "--")
		key, val, hasVal := strings.Cut(trimmed, "=")
		if !hasVal {
			val = "true"
		}
		key = strings.ToLower(key)
		if existing, exists := out[key]; exists {
			if slice, ok := existing.([]any); ok {
				out[key] = append(slice, val)
			} else {
				out[key] = []any{existing, val}
			}
		} else {
			out[key] = val
		}
	}
	return out
}

func parseUserSpec(raw string) (user, group string, isRoot bool) {
	raw = strings.TrimSpace(raw)
	user, group, _ = strings.Cut(raw, ":")
	isRoot = user == "root" || user == "0"
	return user, group, isRoot
}

func parseExposePorts(values []string) ([]any, bool) {
	ports := make([]any, 0, len(values))
	hasUnknown := false
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		portPart, proto, hasProto := strings.Cut(raw, "/")
		if !hasProto {
			proto = "tcp"
		} else {
			proto = strings.ToLower(proto)
		}
		entry := map[string]any{
			keyRaw:     raw,
			"protocol": proto,
		}
		if strings.Contains(portPart, "$") {
			hasUnknown = true
		} else if n, err := strconv.Atoi(portPart); err == nil {
			entry["port"] = n
		}
		ports = append(ports, entry)
	}
	return ports, hasUnknown
}

func isAbsoluteWorkdir(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	// Windows drive path (e.g. C:\app or C:/app).
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) &&
		p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func resolveStageRef(fromFlag string, aliasToStageID map[string]string, stageIDs []string) (int, bool) {
	if id, ok := aliasToStageID[strings.ToLower(fromFlag)]; ok {
		for idx, sid := range stageIDs {
			if sid == id {
				return idx, true
			}
		}
	}
	if idx, err := strconv.Atoi(fromFlag); err == nil && idx >= 0 && idx < len(stageIDs) {
		return idx, true
	}
	return -1, false
}

func shellFactsToMap(f *shell.Facts) (map[string]any, bool) {
	const maxPrecedesCalls = 256
	precedesTruncated := len(f.Calls) > maxPrecedesCalls
	var precedesByCall [][]any
	if !precedesTruncated && len(f.Calls) > 1 {
		precedesByCall = computePrecedesLists(f)
	}

	calls := make([]any, 0, len(f.Calls))
	for i := range f.Calls {
		cm := shellCallToMap(&f.Calls[i])
		if i < len(precedesByCall) && len(precedesByCall[i]) > 0 {
			cm["precedes"] = precedesByCall[i]
		}
		calls = append(calls, cm)
	}

	pkgCmds := make([]any, 0, len(f.PackageCommands))
	for i := range f.PackageCommands {
		p := &f.PackageCommands[i]
		opts := make([]any, 0, len(p.Options))
		for _, o := range p.Options {
			om := map[string]any{keyName: o.Name}
			if o.Value != "" {
				om[keyValue] = o.Value
			}
			opts = append(opts, om)
		}
		pkgs := make([]any, 0, len(p.Packages))
		for _, pk := range p.Packages {
			pkgs = append(pkgs, map[string]any{
				keyName:  pk.Name,
				"pinned": pk.Pinned,
			})
		}
		pkgCmds = append(pkgCmds, map[string]any{
			keyCall:      p.Call,
			"manager":    p.Manager,
			"subcommand": p.Subcommand,
			"action":     p.Action,
			"options":    opts,
			"packages":   pkgs,
			"assume_yes": p.AssumeYes,
			keyKnown:     p.Known,
		})
	}

	pipelines := make([]any, 0, len(f.Pipelines))
	for _, pl := range f.Pipelines {
		pipelines = append(pipelines, map[string]any{
			keyScope:    pl.Scope,
			keyShell:    pl.Shell,
			"pipefail":  pl.Pipefail,
			keyKnown:    pl.Known,
			keyDeferred: pl.Deferred,
		})
	}

	scopes := make([]any, 0, len(f.Scopes))
	for _, sc := range f.Scopes {
		scopes = append(scopes, map[string]any{
			"id":     sc.ID,
			"parent": sc.Parent,
			keyKind:  string(sc.Kind),
		})
	}

	out := map[string]any{
		"calls":            calls,
		"package_commands": pkgCmds,
		"pipelines":        pipelines,
		"scopes":           scopes,
		"complete":         f.Complete,
	}
	if len(f.Assignments) > 0 {
		assigns := make([]any, 0, len(f.Assignments))
		for i := range f.Assignments {
			a := &f.Assignments[i]
			val := shellValueToMap(&a.Value)
			assigns = append(assigns, map[string]any{
				keyName:  a.Name,
				keyValue: val[keyValue],
				keyText:  val[keyText],
				keyKnown: val[keyKnown],
				keyScope: a.Scope,
			})
		}
		out["assignments"] = assigns
	}
	if f.EnvironmentMayChange {
		out["environment_may_change"] = true
	}
	return out, precedesTruncated
}

// computePrecedesLists computes for each call i the sorted list of later calls
// j guaranteed to execute after i if i runs, using one O(N * E) forward pass
// over same-scope success guards instead of O(N^3) repeated traversals.
func computePrecedesLists(f *shell.Facts) [][]any {
	inPipeline, inCond := classifyScopes(f.Scopes)
	const words = 4
	anc := make([][words]uint64, len(f.Calls))
	scopeCalls := make(map[int][]int)
	out := make([][]any, len(f.Calls))

	for j := range f.Calls {
		sc := f.Calls[j].Scope
		if sc >= 0 && sc < len(inPipeline) && inPipeline[sc] {
			continue
		}
		prevInScope := scopeCalls[sc]
		condScope := sc >= 0 && sc < len(inCond) && inCond[sc]
		recordSuccessAncestors(f.Calls, j, sc, anc)
		if !condScope && !f.Calls[j].Conditional {
			for _, i := range prevInScope {
				if !f.Calls[i].Conditional || anc[j][i/64]&(1<<(uint(i)%64)) != 0 {
					out[i] = append(out[i], j)
				}
			}
		} else {
			for _, i := range prevInScope {
				if anc[j][i/64]&(1<<(uint(i)%64)) != 0 {
					out[i] = append(out[i], j)
				}
			}
		}
		scopeCalls[sc] = append(prevInScope, j)
	}
	return out
}

func classifyScopes(scopes []shell.Scope) (inPipeline, inCond []bool) {
	inPipeline = make([]bool, len(scopes))
	inCond = make([]bool, len(scopes))
	for id := range scopes {
		for cur := id; cur >= 0 && cur < len(scopes); cur = scopes[cur].Parent {
			if scopes[cur].Kind == shell.ScopePipeline {
				inPipeline[id] = true
			}
			if scopes[cur].Kind == shell.ScopeConditional {
				inCond[id] = true
			}
		}
	}
	return inPipeline, inCond
}

func recordSuccessAncestors(calls []shell.Invocation, j, sc int, anc [][4]uint64) {
	for _, g := range calls[j].Guards {
		if g.Kind != shell.GuardSuccess || g.Call < 0 || g.Call >= j || calls[g.Call].Scope != sc {
			continue
		}
		anc[j][g.Call/64] |= 1 << (uint(g.Call) % 64)
		for w := range anc[j] {
			anc[j][w] |= anc[g.Call][w]
		}
	}
}

func shellCallToMap(c *shell.Invocation) map[string]any {
	var skip map[int]struct{}
	if len(c.ExpandedArgs) > 0 {
		skip = make(map[int]struct{}, len(c.ExpandedArgs))
		for _, idx := range c.ExpandedArgs {
			skip[idx] = struct{}{}
		}
	}
	args := make([]any, 0, len(c.Arguments))
	for i := range c.Arguments {
		if _, expanded := skip[i]; expanded {
			continue
		}
		args = append(args, shellValueToMap(&c.Arguments[i]))
	}
	cm := map[string]any{
		keyName:       c.Name,
		"executable":  shellValueToMap(&c.Executable),
		"arguments":   args,
		keyScope:      c.Scope,
		keyOrder:      c.Order,
		"function":    c.Function,
		keyDeferred:   c.Deferred,
		"conditional": c.Conditional,
	}
	if len(c.Wrappers) > 0 {
		cm["wrappers"] = stringsToAny(c.Wrappers)
	}
	if c.CDPath != nil {
		cm["cd_path"] = shellValueToMap(c.CDPath)
	}
	if c.DynamicArguments {
		cm["dynamic_arguments"] = true
	}
	if len(c.Guards) > 0 {
		guards := make([]any, 0, len(c.Guards))
		for _, g := range c.Guards {
			guards = append(guards, map[string]any{
				keyKind: string(g.Kind),
				keyCall: g.Call,
			})
		}
		cm["guards"] = guards
	}
	return cm
}

func shellValueToMap(v *shell.Value) map[string]any {
	text := v.Text
	if !v.Known {
		if v.Pattern != "" {
			text = v.Pattern
		} else if v.HasStaticText {
			text = v.StaticText
		} else {
			text = v.Raw
		}
	}
	m := map[string]any{
		keyValue: v.Text,
		keyText:  text,
		keyKnown: v.Known,
	}
	if v.Raw != "" {
		m[keyRaw] = v.Raw
	}
	if v.Pattern != "" {
		m["pattern"] = v.Pattern
	}
	return m
}

func newDockerfileScopedLocator(file *model.FileMetadata, startLine, endLine int, logicalLine string) engine.ScopedLocator {
	return func(
		_ context.Context,
		_ []any,
		_ *detector.DetectLine,
	) (model.VulnerabilityLines, *model.FileMetadata, *model.TerraformOverrideFinding) {
		line := startLine
		if line < 1 {
			line = 1
		}
		end := endLine
		if end < line {
			end = line
		}

		lines := file.Lines()
		// Mirror pkg/detector/docker/instructions.go: retain the physical line's
		// indentation/trailing whitespace whenever BuildKit's logical line appears
		// verbatim on the physical line (without a leading UTF-8 BOM).
		lineText := logicalLine
		if line-1 < len(lines) {
			cleanPhysical := strings.ReplaceAll(lines[line-1], "\r", "")
			if lineText == "" || (strings.Contains(cleanPhysical, lineText) && !strings.HasPrefix(cleanPhysical, "\ufeff")) {
				lineText = cleanPhysical
			}
		}
		endCol := 1
		if end-1 < len(lines) {
			endCol = len(lines[end-1]) + 1
		}

		loc := model.ResourceLocation{
			Start: model.ResourceLine{Line: line, Col: 1},
			End:   model.ResourceLine{Line: end, Col: endCol},
		}
		return model.VulnerabilityLines{
			Line:                   line,
			LineWithVulnerability:  lineText,
			VulnLines:              detector.GetAdjacentVulnLines(line-1, defaultAdjacentLines, lines),
			ResolvedFile:           file.FilePath,
			BlockLocation:          loc,
			VulnerablilityLocation: loc,
		}, file, nil
	}
}

func addResource(unit *engine.ScopedUnit, schemaType string, res *engine.ScopedResource) {
	unit.Resources[schemaType] = append(unit.Resources[schemaType], res)
	unit.ByID[res.ID] = res
}

func addRef(from, to *engine.ScopedResource, targetType, attrPath, targetID string) {
	if from == nil || to == nil {
		return
	}
	if from.Refs == nil {
		from.Refs = make(map[string]map[string][]string)
	}
	if from.Refs[targetType] == nil {
		from.Refs[targetType] = make(map[string][]string)
	}
	from.Refs[targetType][attrPath] = append(from.Refs[targetType][attrPath], targetID)

	// Record symmetric reverse edge on the target resource.
	fromType := "dockerfile_" + strings.SplitN(strings.TrimPrefix(from.ID, "preamble."), "[", 2)[0]
	if strings.Contains(from.ID, ".") {
		parts := strings.SplitN(from.ID, ".", 2)
		fromType = "dockerfile_" + strings.SplitN(parts[1], "[", 2)[0]
	} else if strings.HasPrefix(from.ID, "stage[") {
		fromType = dockerfileStageType
	}
	if to.ReferencedBy == nil {
		to.ReferencedBy = make(map[string]map[string][]string)
	}
	if to.ReferencedBy[fromType] == nil {
		to.ReferencedBy[fromType] = make(map[string][]string)
	}
	to.ReferencedBy[fromType][attrPath] = append(to.ReferencedBy[fromType][attrPath], from.ID)
}

func instructionForm(isJSON bool) string {
	if isJSON {
		return "exec"
	}
	return keyShell
}

func firstSliceVal(a, b []string) string {
	if len(a) > 0 {
		return a[0]
	}
	if len(b) > 0 {
		return b[0]
	}
	return ""
}

func stringsToAny(src []string) []any {
	out := make([]any, len(src))
	for i, s := range src {
		out[i] = s
	}
	return out
}

func scopedUnitID(filePath, repoPath string) string {
	if repoPath != "" {
		if rel, err := filepath.Rel(repoPath, filePath); err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(filepath.Clean(filePath))
}
