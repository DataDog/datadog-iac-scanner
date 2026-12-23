/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

// Package cdk synthesizes AWS CDK apps offline and places the findings of the
// templates they synthesize in the app's source.
package cdk

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
)

const (
	// Tool is the evaluate.Evaluator tool name.
	Tool = "cdk"
	// Format is the output format: a cloud assembly holding only its manifests,
	// templates and metadata.
	Format = "cdk-assembly/v1"

	projectFile = "cdk.json"
	contextFile = "cdk.context.json"
	// AssemblyDir is the directory of a project's output that holds its assembly.
	AssemblyDir = "cdk.out"

	// SynthTimeout bounds one synth.
	SynthTimeout = 5 * time.Minute

	// placeholderAccount and placeholderRegion are the environment of stacks that
	// do not set one; nothing is deployed.
	placeholderAccount = "123456789012"
	placeholderRegion  = "us-east-1"

	// exitCommandNotFound is the exit code of sh for a command it cannot find.
	exitCommandNotFound = 127
)

// offlineContext is the context the scanner always sets, over the project's.
var offlineContext = map[string]any{
	// Every template resource names its construct (aws:cdk:path).
	"aws:cdk:enable-path-metadata": true,
	// Bundle no asset: bundling runs Docker or a build and reaches the network.
	"aws:cdk:bundling-stacks": []string{},
	// Asset metadata and version reporting add nothing to scan.
	"aws:cdk:enable-asset-metadata": false,
	"aws:cdk:version-reporting":     false,
	// Constructs keep the stack trace of where they were created.
	"aws:cdk:disable-creation-stack-traces": false,
}

// Evaluator synthesizes AWS CDK apps.
type Evaluator struct {
	// Timeout bounds one synth; zero means none.
	Timeout time.Duration
}

const gitDir = ".git"

// skippedDirs are never searched for projects.
var skippedDirs = map[string]bool{gitDir: true, "node_modules": true, AssemblyDir: true, venvDirs[0]: true, venvDirs[1]: true}

// venvDirs are where a Python project keeps its virtual environment.
var venvDirs = []string{".venv", venvModule}

// Detect lists the directories under root that hold a cdk.json.
func (Evaluator) Detect(root string) ([]string, error) {
	var projects []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (skippedDirs[d.Name()] || strings.HasPrefix(d.Name(), AssemblyDir)) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == projectFile && d.Type().IsRegular() {
			rel, err := filepath.Rel(root, filepath.Dir(p))
			if err != nil {
				return err
			}
			projects = append(projects, filepath.ToSlash(rel))
		}
		return nil
	})
	return projects, err
}

type projectConfig struct {
	App     string         `json:"app"`
	Context map[string]any `json:"context"`
}

// Synthesis is the run of one app. Collect reads what it wrote only once
// every process the app started is gone, and Close removes its files.
type Synthesis struct {
	req   evaluate.Request
	start time.Time
	// scratch holds what the app writes. root, opened on it before the app
	// ran, is how it is read back: confined to that directory, whatever the
	// app renames or links.
	scratch string
	root    *os.Root
	// failed is the outcome of a synthesis that wrote nothing to collect.
	failed *evaluate.Outcome
}

const (
	traceDir  = "pyhook"
	traceFile = "traces.json"
)

// Synthesize runs the app of req.Project. Collect its output once the
// processes it started are gone.
func (e Evaluator) Synthesize(ctx context.Context, req evaluate.Request) *Synthesis {
	s := &Synthesis{req: req, start: time.Now()}
	s.failed = e.synthesize(ctx, s)
	return s
}

func (e Evaluator) synthesize(ctx context.Context, s *Synthesis) *evaluate.Outcome {
	dir := filepath.Join(s.req.Root, filepath.FromSlash(s.req.Project))
	cfg, synthContext, err := readProject(dir)
	if err != nil {
		return failure(evaluate.ReasonInvalidProject, err.Error())
	}
	if s.scratch, err = os.MkdirTemp("", "cdk-synth-"); err == nil {
		s.root, err = os.OpenRoot(s.scratch)
	}
	if err != nil {
		return failure(evaluate.ReasonInternal, err.Error())
	}
	env, err := e.environment(s.scratch, dir, filepath.Join(s.scratch, AssemblyDir), synthContext)
	if err != nil {
		return failure(evaluate.ReasonInternal, err.Error())
	}
	hook, err := installTraceHook(s.scratch)
	if err != nil {
		return failure(evaluate.ReasonInternal, err.Error())
	}
	env = append(env, "PYTHONPATH="+hook, traceFileEnv+"="+filepath.Join(hook, traceFile), "PYTHONDONTWRITEBYTECODE=1")
	res, err := evaluate.Run(ctx, &evaluate.Command{
		Name: "sh", Args: []string{flagC, cfg.App}, Dir: dir, Env: env, Timeout: e.Timeout,
	})
	if errors.Is(err, syscall.E2BIG) {
		return failure(evaluate.ReasonInvalidProject, "the project's context is too large to pass to the app")
	}
	if err != nil {
		return failure(evaluate.ReasonMissingRuntime, err.Error())
	}
	return classify(res)
}

// Collect publishes the assembly the app wrote into req.OutDir/cdk.out and
// returns the app's outcome. Call it only once no process of the app runs.
func (s *Synthesis) Collect() evaluate.Outcome {
	out := s.collect()
	out.Tool, out.Format, out.Project = Tool, Format, s.req.Project
	out.DurationMS = time.Since(s.start).Milliseconds()
	return out
}

func (s *Synthesis) collect() evaluate.Outcome {
	if s.failed != nil {
		return *s.failed
	}
	missing, err := publishAssembly(s.root, s.req, readTraces(s.root))
	if errors.Is(err, fs.ErrNotExist) {
		return unevaluated(evaluate.ReasonNoOutput, "the app wrote no cloud assembly")
	}
	if errors.Is(err, errIncomplete) {
		return unevaluated(evaluate.ReasonNoOutput, err.Error())
	}
	if err != nil {
		return unevaluated(evaluate.ReasonInternal, err.Error())
	}
	return evaluate.Outcome{Status: evaluate.StatusEvaluated, Output: path.Join(s.req.Project, AssemblyDir), Unresolved: missing}
}

// Close removes what the app wrote.
func (s *Synthesis) Close() error {
	if s.root != nil {
		_ = s.root.Close()
	}
	if s.scratch == "" {
		return nil
	}
	return os.RemoveAll(s.scratch)
}

// publishAssembly copies the assembly the app wrote in scratch into the
// output of req, whole or not at all: the scan reads every template there, so
// a partial copy would report part of an app it says was not evaluated.
func publishAssembly(scratch *os.Root, req evaluate.Request, traces map[string][]string) ([]string, error) {
	synthOut, err := scratch.OpenRoot(AssemblyDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = synthOut.Close() }()
	staged, err := os.MkdirTemp(req.OutDir, ".staging-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(staged) }()
	stagedRoot, err := os.OpenRoot(staged)
	if err != nil {
		return nil, err
	}
	missing, err := copyAssembly(synthOut, stagedRoot)
	_ = stagedRoot.Close()
	if err == nil {
		err = writeEvaluation(staged, req.Root, req.Project, traces)
	}
	if err == nil {
		err = os.Rename(staged, filepath.Join(req.OutDir, AssemblyDir))
	}
	return missing, err
}

// readProject reads cdk.json and the context the CDK CLI would give the app:
// cdk.json's, then cdk.context.json's over it, then the scanner's over both.
func readProject(dir string) (projectConfig, map[string]any, error) {
	var cfg projectConfig
	data, err := evaluate.ReadFileIn(dir, projectFile)
	if err != nil {
		return cfg, nil, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, nil, errors.New(projectFile + ": " + err.Error())
	}
	if strings.TrimSpace(cfg.App) == "" {
		return cfg, nil, errors.New(projectFile + " names no app")
	}
	merged := map[string]any{}
	maps.Copy(merged, cfg.Context)
	if data, err := evaluate.ReadFileIn(dir, contextFile); err == nil {
		var saved map[string]any
		if err := json.Unmarshal(data, &saved); err != nil {
			return cfg, nil, errors.New(contextFile + ": " + err.Error())
		}
		maps.Copy(merged, saved)
	}
	maps.Copy(merged, offlineContext)
	return cfg, merged, nil
}

// environment is what the app runs with: the base environment, a project
// virtual environment if there is one, and what the CDK CLI would set.
func (Evaluator) environment(scratch, dir, synthOut string, synthContext map[string]any) ([]string, error) {
	env, err := evaluate.BaseEnv(scratch)
	if err != nil {
		return nil, err
	}
	contextJSON, err := json.Marshal(synthContext)
	if err != nil {
		return nil, err
	}
	for _, venv := range venvDirs {
		bin := filepath.Join(dir, venv, "bin")
		if info, err := os.Stat(bin); err == nil && info.IsDir() {
			env[0] = "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
			env = append(env, "VIRTUAL_ENV="+filepath.Join(dir, venv))
			break
		}
	}
	return append(env,
		"CDK_OUTDIR="+synthOut,
		"CDK_CONTEXT_JSON="+string(contextJSON),
		"CDK_DEFAULT_ACCOUNT="+placeholderAccount,
		"CDK_DEFAULT_REGION="+placeholderRegion,
		"CDK_DEBUG=true",
		// Trace deep enough to reach the app's own code; map compiled frames to their source.
		// The whole stack, so the app's frame is in it however deep the
		// libraries nest: CDK folds their frames into one line each.
		"NODE_OPTIONS=--stack-trace-limit="+strconv.Itoa(math.MaxInt32)+" --enable-source-maps",
		// Fail fast instead of waiting on a registry.
		"npm_config_offline=true",
		"PIP_NO_INDEX=1",
	), nil
}

// missingDependency is error output that means a package the app imports is not installed.
var missingDependency = []string{"Cannot find module", "ERR_MODULE_NOT_FOUND", "ModuleNotFoundError", "No module named"}

func classify(res evaluate.Result) *evaluate.Outcome {
	var out evaluate.Outcome
	switch {
	case res.TimedOut:
		out = unevaluated(evaluate.ReasonTimeout, "")
	case res.ExitCode == 0:
		return nil
	case res.ExitCode == exitCommandNotFound:
		out = unevaluated(evaluate.ReasonMissingRuntime, res.Stderr)
	case containsAny(res.Stderr, missingDependency):
		out = unevaluated(evaluate.ReasonMissingDependencies, res.Stderr)
	default:
		out = unevaluated(evaluate.ReasonProgramError, res.Stderr)
	}
	return &out
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func failure(reason evaluate.Reason, detail string) *evaluate.Outcome {
	out := unevaluated(reason, detail)
	return &out
}

func unevaluated(reason evaluate.Reason, detail string) evaluate.Outcome {
	return evaluate.Outcome{Status: evaluate.StatusUnevaluated, Reason: reason, Detail: detail}
}

const (
	// traceFileEnv names the file the Python trace hook writes.
	traceFileEnv = "DD_IAC_CDK_TRACE_FILE"
)

// traceHook records, in a Python app, the Python stack each construct is
// created from: CDK records only the JavaScript side of a jsii call. It is
// loaded as sitecustomize and does nothing outside an app that uses jsii.
//
//go:embed tracehook.py
var traceHook []byte

// installTraceHook writes the hook in scratch and returns its directory.
func installTraceHook(scratch string) (string, error) {
	dir := filepath.Join(scratch, traceDir)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return "", err
	}
	return dir, os.WriteFile(filepath.Join(dir, "sitecustomize.py"), traceHook, filePerm)
}

// readTraces reads what the hook wrote in scratch, nil when it wrote nothing usable.
func readTraces(scratch *os.Root) map[string][]string {
	data, err := evaluate.ReadRegularIn(scratch, filepath.Join(traceDir, traceFile))
	if err != nil {
		return nil
	}
	var traces map[string][]string
	if json.Unmarshal(data, &traces) != nil {
		return nil
	}
	return traces
}
