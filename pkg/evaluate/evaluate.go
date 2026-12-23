/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */

// Package evaluate runs the program of a program-based infrastructure-as-code
// project, such as an AWS CDK app, to produce the documents the scanner reads.
//
// Running a project runs code from the scanned repository. The caller decides
// where: a scan never evaluates anything, only the iac-eval command does, and a
// hosted evaluation runs it in a sandbox with no network.
package evaluate

import "context"

// Status says whether a project was evaluated.
type Status string

const (
	StatusEvaluated   Status = "evaluated"
	StatusUnevaluated Status = "unevaluated"
)

// Reason says why a project was not evaluated.
type Reason string

const (
	// ReasonInvalidProject: the project file is unreadable or names no program.
	ReasonInvalidProject Reason = "invalid_project"
	// ReasonMissingRuntime: the program's interpreter or tool is not installed.
	ReasonMissingRuntime Reason = "missing_runtime"
	// ReasonMissingDependencies: a package the program imports is not installed.
	ReasonMissingDependencies Reason = "missing_dependencies"
	// ReasonProgramError: the program failed.
	ReasonProgramError Reason = "program_error"
	// ReasonTimeout: the program ran out of time and was killed.
	ReasonTimeout Reason = "timeout"
	// ReasonNoOutput: the program succeeded but wrote nothing that can be scanned.
	ReasonNoOutput Reason = "no_output"
	// ReasonIsolationUnavailable: the program could not be cut off the network, so it was not run.
	ReasonIsolationUnavailable Reason = "isolation_unavailable"
	// ReasonUnsupportedDependencies: the project's dependencies are declared in
	// a way that cannot be installed without running code or leaving the public registries.
	ReasonUnsupportedDependencies Reason = "unsupported_dependencies"
	// ReasonInstallFailed: installing the project's dependencies failed.
	ReasonInstallFailed Reason = "install_failed"
	// ReasonInternal: the evaluation itself failed (disk, permissions).
	ReasonInternal Reason = "internal_error"
	// ReasonInterrupted: the run was stopped before or while the project ran.
	ReasonInterrupted Reason = "interrupted"
)

// Request is one project to evaluate.
type Request struct {
	// Root is the repository checkout.
	Root string
	// Project is the project directory, a slash path relative to Root.
	Project string
	// OutDir is an empty directory that receives the output.
	OutDir string
}

// Outcome is the result of evaluating one project. Every project gets one, so
// a project that was not evaluated is reported rather than silently missed.
type Outcome struct {
	Tool    string `json:"tool"`
	Format  string `json:"format"`
	Project string `json:"project"`
	Status  Status `json:"status"`
	Reason  Reason `json:"reason,omitempty"`
	// Detail is the end of the program's error output, for a failed program.
	Detail string `json:"detail,omitempty"`
	// Output is where the output is, a slash path relative to the command's output directory.
	Output string `json:"output,omitempty"`
	// Unresolved lists the lookups the program made that an offline evaluation
	// answered with placeholders, such as the VPC an AWS CDK app looks up.
	Unresolved []string `json:"unresolved,omitempty"`
	DurationMS int64    `json:"duration_ms"`
}

// Evaluator is one tool's way to evaluate its projects.
type Evaluator interface {
	// Tool names the tool, such as "cdk".
	Tool() string
	// Format names the output format, such as "cdk-assembly/v1".
	Format() string
	// Detect lists the project directories under root, as slash paths relative to it.
	// It reads files only.
	Detect(root string) ([]string, error)
	// Evaluate runs one project.
	Evaluate(ctx context.Context, req Request) Outcome
}

// Installer installs what the projects of an Evaluator import, without
// running any of their code, into the projects of a Workspace.
type Installer interface {
	// Install installs the dependencies of req.Project. A project that cannot
	// be evaluated gets its outcome; nil means it is ready to run.
	Install(ctx context.Context, req Request) *Outcome
}
