package main

import (
	"context"
	"errors"
	"os/signal"
	"syscall"

	"github.com/DataDog/datadog-iac-scanner/internal/constants"
	"github.com/DataDog/datadog-iac-scanner/pkg/cdk"
	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
	cli "github.com/urfave/cli/v3"
)

const (
	iacEvalPathFlag   = "path"
	iacEvalOutputFlag = "output-path"
	iacEvalGateFlag   = "offline-gate"
)

// iacEvalAction runs the AWS CDK apps of a repository to produce what scan
// reads. It runs code from the repository: only in a sandbox whose host takes
// the network away at the offline gate.
var iacEvalAction = &cli.Command{
	Name:   "iac-eval",
	Usage:  "Runs the AWS CDK apps of a repository to write their templates (experimental)",
	Hidden: true,
	Flags: []cli.Flag{
		&cli.StringFlag{Name: iacEvalPathFlag, Aliases: []string{"p"}, Usage: "the repository", Required: true},
		&cli.StringFlag{Name: iacEvalOutputFlag, Aliases: []string{"o"}, Required: true,
			Usage: "an empty directory in the repository for the output, then scanned with scan --plan-dir and --x-cdk"},
		&cli.StringFlag{Name: iacEvalGateFlag, Required: true,
			Usage: "an empty directory outside the repository where, once the dependencies are installed, " +
				"the host is told to take the network away and answers"},
	},
	Action: iacEval,
}

func iacEval(ctx context.Context, c *cli.Command) error {
	// Stopped, the command still kills the apps and removes its copy of the repository.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	session, err := evaluate.Open(c.String(iacEvalPathFlag), c.String(iacEvalOutputFlag))
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()
	outcomes, err := evaluateCDK(ctx, session, c.String(iacEvalGateFlag))
	if err == nil {
		err = session.Publish(outcomes)
	}
	// Exit 125 says the output can no longer be trusted: the repository changed,
	// or what the apps started could not all be killed.
	if errors.Is(err, evaluate.ErrRepositoryModified) || errors.Is(err, evaluate.ErrProcessesSurvived) {
		return errorWithExitCode(err, constants.RepositoryModifiedCode)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		// Stopped: the apps it did not get to are not in the outcomes as done.
		return errorWithExitCode(ctx.Err(), constants.SignalInterruptCode)
	}
	return nil
}

// evaluateCDK installs the dependencies of every CDK app of the session,
// waits at the offline gate, then runs each app.
func evaluateCDK(ctx context.Context, session *evaluate.Session, gateDir string) ([]evaluate.Outcome, error) {
	gate, err := session.Gate(gateDir)
	if err != nil {
		return nil, err
	}
	evaluator := cdk.Evaluator{Timeout: cdk.SynthTimeout}
	projects, err := evaluator.Detect(session.Root())
	if err != nil {
		return nil, err
	}
	requests := make([]evaluate.Request, len(projects))
	for i, project := range projects {
		out, err := session.OutDir(project)
		if err != nil {
			return nil, err
		}
		requests[i] = evaluate.Request{Root: session.Root(), Project: project, OutDir: out}
	}
	installer := &cdk.Dependencies{Timeout: cdk.InstallTimeout}
	failed := make([]*evaluate.Outcome, len(requests))
	if err := session.Step(func() {
		for i := range requests {
			failed[i] = interrupted(ctx, installer.Install(ctx, requests[i]))
		}
	}); err != nil {
		return nil, err
	}
	offline := gate.AwaitOffline(ctx, evaluate.GateTimeout, installer.Registries())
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
			out, err := synthesize(ctx, session, evaluator, req)
			if err != nil {
				return nil, err
			}
			outcomes = append(outcomes, *interrupted(ctx, &out))
		}
	}
	return outcomes, nil
}

// synthesize runs the app of req, then collects what it wrote once every
// process it started is gone: none can change it while it is read.
func synthesize(ctx context.Context, session *evaluate.Session, evaluator cdk.Evaluator, req evaluate.Request) (evaluate.Outcome, error) {
	var synthesis *cdk.Synthesis
	err := session.Step(func() { synthesis = evaluator.Synthesize(ctx, req) })
	defer func() { _ = synthesis.Close() }()
	if err != nil {
		return evaluate.Outcome{}, err
	}
	return synthesis.Collect(), nil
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
