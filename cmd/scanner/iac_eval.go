package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/DataDog/datadog-iac-scanner/internal/constants"
	"github.com/DataDog/datadog-iac-scanner/pkg/cdk"
	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
	cli "github.com/urfave/cli/v3"
)

const (
	iacEvalPathFlag    = "path"
	iacEvalOutputFlag  = "output-path"
	iacEvalDirPerm     = 0o700
	iacEvalInstallFlag = "install-dependencies"
	iacEvalGateFlag    = "offline-gate"
	defaultGateTimeout = 2 * time.Minute
)

// iacEvalAction runs the AWS CDK apps of a repository to produce what scan
// reads. It runs code from the repository: only in a sandbox whose host takes
// the network away at the offline gate.
var iacEvalAction = &cli.Command{
	Name:   "iac-eval",
	Usage:  "Runs the AWS CDK apps of a repository to write their templates (experimental)",
	Hidden: true,
	Flags: []cli.Flag{
		&cli.StringFlag{Name: "tool", Usage: "the tool whose projects are run: cdk", Value: cdk.Tool},
		&cli.StringFlag{Name: iacEvalPathFlag, Aliases: []string{"p"}, Usage: "the repository", Required: true},
		&cli.StringFlag{Name: iacEvalOutputFlag, Aliases: []string{"o"},
			Usage: "an empty directory in the repository for the output, then scanned with scan --plan-dir and --x-cdk"},
		&cli.DurationFlag{Name: "timeout", Usage: "how long one project may run", Value: cdk.DefaultTimeout},
		&cli.BoolFlag{Name: iacEvalInstallFlag,
			Usage: "first install the apps' dependencies from the public registries, running none of their code"},
		&cli.DurationFlag{Name: "install-timeout", Usage: "how long one install may run", Value: cdk.DefaultInstallTimeout},
		&cli.StringFlag{Name: iacEvalGateFlag, Required: true,
			Usage: "a directory where, once the dependencies are installed, the host is told to take the network away " +
				"and answers; the apps then run with the host's network as it is"},
		&cli.DurationFlag{Name: "offline-gate-timeout", Usage: "how long to wait for the host's answer", Value: defaultGateTimeout},
		&cli.StringSliceFlag{Name: "offline-probe",
			Usage: "a host:port reachable before the gate; no app runs if it still accepts a connection after it"},
	},
	Action: iacEval,
}

func iacEval(ctx context.Context, c *cli.Command) error {
	// Stopped, the command still kills the apps and removes its copy of the repository.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if tool := c.String("tool"); tool != cdk.Tool {
		return fmt.Errorf("unknown tool %q", tool)
	}
	evaluator := cdk.Evaluator{Timeout: c.Duration("timeout")}
	// Resolved: a link to the repository would be walked as a file.
	repo, err := resolvedPath(c.String(iacEvalPathFlag))
	if err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// Nothing there stops what the programs start once they are over.
		return fmt.Errorf("iac-eval runs no program on Windows")
	}
	out, err := outputDir(c, repo)
	if err != nil {
		return err
	}
	if err := evaluate.AdoptDescendants(); err != nil {
		return err
	}
	workspace, err := newWorkspace(repo, out)
	if err != nil {
		return err
	}
	defer func() { _ = workspace.Remove() }()
	outcomes, err := evaluateWorkspace(ctx, c, evaluator, workspace.Root, out)
	// Nothing the programs started may outlive them and write afterwards.
	// Exit 125 says the repository can no longer be trusted unchanged: the
	// programs kept running, or the copy could not be compared with it.
	if kerr := evaluate.KillDescendants(); kerr != nil {
		clearDir(out)
		return errorWithExitCode(kerr, constants.RepositoryModifiedCode)
	}
	if verr := workspace.Verify(); verr != nil {
		clearDir(out)
		return errorWithExitCode(verr, constants.RepositoryModifiedCode)
	}
	if err != nil {
		// No assembly of a failed run is left for a scan to read.
		clearDir(out)
		return err
	}
	if err := evaluate.WriteOutcomes(out, outcomes); err != nil {
		return err
	}
	if ctx.Err() != nil {
		// Stopped: the programs it did not get to are not in the outcomes as done.
		return errorWithExitCode(ctx.Err(), constants.SignalInterruptCode)
	}
	return nil
}

// outputDir returns the resolved output directory, which must be empty and in
// the repository, where scan --plan-dir reads it.
func outputDir(c *cli.Command, repo string) (string, error) {
	out := c.String(iacEvalOutputFlag)
	if out == "" {
		return "", fmt.Errorf("--output-path is required")
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if err := emptyDir(out); err != nil {
		return "", err
	}
	if out, err = filepath.EvalSymlinks(out); err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(repo, out); err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("--output-path must be in --path, where scan --plan-dir reads it")
	}
	return out, nil
}

func resolvedPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// newWorkspace copies the repository next to it, on its disk, rather than in
// a temporary directory that may be in memory. The output, in the repository,
// is neither copied nor verified.
func newWorkspace(repo, out string) (*evaluate.Workspace, error) {
	rel, err := filepath.Rel(repo, out)
	if err != nil {
		return nil, err
	}
	skip := filepath.ToSlash(rel)
	workspace, err := evaluate.NewWorkspace(repo, filepath.Dir(repo), skip)
	if err != nil {
		workspace, err = evaluate.NewWorkspace(repo, os.TempDir(), skip)
	}
	return workspace, err
}

// evaluateWorkspace runs the projects of the copy of the repository at root,
// each into its directory under out.
func evaluateWorkspace(ctx context.Context, c *cli.Command, evaluator cdk.Evaluator, root, out string) ([]evaluate.Outcome, error) {
	projects, err := evaluator.Detect(root)
	if err != nil {
		return nil, err
	}
	requests := make([]evaluate.Request, len(projects))
	for i, project := range projects {
		requests[i] = evaluate.Request{Root: root, Project: project, OutDir: filepath.Join(out, filepath.FromSlash(project))}
		if err := os.MkdirAll(requests[i].OutDir, iacEvalDirPerm); err != nil {
			return nil, err
		}
	}
	return evaluateAll(ctx, c, evaluator, requests), nil
}

// evaluateAll installs the dependencies of every project if asked, waits for
// the offline gate if there is one, then runs each project.
func evaluateAll(ctx context.Context, c *cli.Command, evaluator cdk.Evaluator, requests []evaluate.Request) []evaluate.Outcome {
	failed := make([]*evaluate.Outcome, len(requests))
	if c.Bool(iacEvalInstallFlag) {
		installer := &cdk.Dependencies{Timeout: c.Duration("install-timeout")}
		for i := range requests {
			failed[i] = interrupted(ctx, installer.Install(ctx, requests[i]))
		}
		// Nothing an installer left running may outlive the network.
		_ = evaluate.KillDescendants()
	}
	var offline error
	if gate := c.String(iacEvalGateFlag); gate != "" {
		offline = evaluate.AwaitOffline(ctx, gate, c.Duration("offline-gate-timeout"), c.StringSlice("offline-probe"))
	}
	outcomes := make([]evaluate.Outcome, 0, len(requests))
	for i, req := range requests {
		switch {
		case failed[i] != nil:
			outcomes = append(outcomes, withProject(failed[i], req.Project))
		case offline != nil:
			outcomes = append(outcomes, withProject(interrupted(ctx, &evaluate.Outcome{
				Status: evaluate.StatusUnevaluated, Reason: evaluate.ReasonIsolationUnavailable, Detail: offline.Error(),
			}), req.Project))
		default:
			out := evaluator.Evaluate(ctx, req)
			outcomes = append(outcomes, *interrupted(ctx, &out))
		}
	}
	return outcomes
}

// interrupted reports out, a failure, as the interruption once the run was
// stopped: what failed then failed because it was stopped.
func interrupted(ctx context.Context, out *evaluate.Outcome) *evaluate.Outcome {
	if out == nil || ctx.Err() == nil || out.Status == evaluate.StatusEvaluated {
		return out
	}
	o := *out
	o.Reason, o.Detail = evaluate.ReasonInterrupted, ctx.Err().Error()
	return &o
}

func withProject(out *evaluate.Outcome, project string) evaluate.Outcome {
	o := *out
	o.Tool, o.Format, o.Project = cdk.Tool, cdk.Format, project
	return o
}

// clearDir removes what dir holds.
func clearDir(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// emptyDir makes dir, which must not exist or be empty.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return os.MkdirAll(dir, iacEvalDirPerm)
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	return nil
}
