/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package cicdengine

import (
	"context"
	"strings"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/internal/tracker"
	"github.com/DataDog/datadog-iac-scanner/pkg/config"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	yamlParser "github.com/DataDog/datadog-iac-scanner/pkg/parser/yaml"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/stretchr/testify/require"
)

func makeCICDFile(path, content string) *model.FileMetadata {
	lines := strings.Split(content, "\n")
	_, ignoreLines, _ := yamlParser.ParseStrictNoResolve(context.Background(), []byte(content), path)
	return &model.FileMetadata{
		ID:                "file-1",
		FilePath:          path,
		Platform:          platforms.CICD,
		Kind:              model.KindYAML,
		OriginalData:      content,
		LinesOriginalData: &lines,
		LinesIgnore:       ignoreLines,
	}
}

func TestBuildCICDScopedUnitWorkflowInheritanceAndRefs(t *testing.T) {
	src := `name: CI
on:
  pull_request_target:
    types: [opened]
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
cache-mode: write-only
env:
  GLOBAL_VAR: global
  SHARED_VAR: from-workflow
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      SHARED_VAR: from-job
    container:
      image: node:20
    services:
      db:
        image: postgres:16@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    steps:
      - name: Checkout
        uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
      - name: Local step
        uses: ./local/action
      - name: Run build
        env:
          STEP_VAR: ${{ github.event.pull_request.title }}
        run: |
          echo "VAL=$STEP_VAR" >> $GITHUB_ENV
          echo "${{ github.head_ref }}" | tee -a $GITHUB_PATH
  deploy:
    needs: build
    permissions:
      contents: write
    uses: org/repo/.github/workflows/deploy.yml@v2
    secrets: inherit
`
	file := makeCICDFile(".github/workflows/ci.yml", src)
	unit, err := BuildCICDScopedUnit(context.Background(), file, "")
	require.NoError(t, err)
	require.NotNil(t, unit)
	require.Equal(t, platforms.CICD, unit.Platform)

	// Workflow resource
	wf := unit.ByID["workflow"]
	require.NotNil(t, wf)
	require.Equal(t, "github_workflow", wf.Type)
	require.Equal(t, "CI", wf.Name)
	require.Equal(t, []any{"pull_request_target", "push"}, wf.Computed["triggers"])
	require.Equal(t, true, wf.Computed["has_permissions"])
	require.Equal(t, false, wf.Computed["all_jobs_have_permissions"])
	require.Equal(t, true, wf.Computed["any_job_has_permissions"])
	require.NotContains(t, wf.Attrs, "jobs")

	// Build job inherits workflow permissions & cache-mode, uses container sh default
	buildJob := unit.ByID[`job["build"]`]
	require.NotNil(t, buildJob)
	require.Equal(t, "github_job", buildJob.Type)
	require.Equal(t, "build", buildJob.Name)
	require.Equal(t, false, buildJob.Computed["has_permissions"])
	require.Equal(t, "sh", buildJob.Computed["effective_shell"])
	require.Equal(t, "write-only", buildJob.Computed["effective_cache_mode"])
	effPerms, ok := buildJob.Computed["effective_permissions"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "write", effPerms["id-token"])
	img, ok := buildJob.Computed["container_image"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "node", img["name"])
	require.Equal(t, "20", img["tag"])
	require.Equal(t, false, img["is_digest_pinned"])

	// Deploy job overrides workflow permissions (no id-token) and links needs -> build
	deployJob := unit.ByID[`job["deploy"]`]
	require.NotNil(t, deployJob)
	require.Equal(t, true, deployJob.Computed["has_permissions"])
	deployPerms, ok := deployJob.Computed["effective_permissions"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "write", deployPerms["contents"])
	require.NotContains(t, deployPerms, "id-token")
	require.Equal(t, true, deployJob.Computed["is_reusable_call"])
	deployUses, ok := deployJob.Computed["uses"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "org", deployUses["owner"])
	require.Equal(t, "repo", deployUses["repo"])
	require.Equal(t, "v2", deployUses["ref"])
	require.Equal(t, false, deployUses["is_full_sha"])
	require.Equal(t, []string{`job["build"]`}, deployJob.Refs["github_job"]["needs"])

	// Service resource
	dbSvc := unit.ByID[`job["build"].service["db"]`]
	require.NotNil(t, dbSvc)
	require.Equal(t, "github_service", dbSvc.Type)
	require.Equal(t, "build.db", dbSvc.Name)
	dbImg, ok := dbSvc.Computed["image"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, dbImg["is_digest_pinned"])

	// Step 0: SHA-pinned action
	step0 := unit.ByID[`job["build"].step[0]`]
	require.NotNil(t, step0)
	step0Uses, ok := step0.Computed["uses"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "repository", step0Uses["kind"])
	require.Equal(t, "actions/checkout", step0Uses["action"])
	require.Equal(t, true, step0Uses["is_full_sha"])

	// Step 1: local action
	step1 := unit.ByID[`job["build"].step[1]`]
	require.NotNil(t, step1)
	step1Uses, ok := step1.Computed["uses"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "local", step1Uses["kind"])
	require.Equal(t, true, step1Uses["is_local"])

	// Step 2: effective_env inheritance + shell redirects + pipeline + expressions
	step2 := unit.ByID[`job["build"].step[2]`]
	require.NotNil(t, step2)
	effEnv, ok := step2.Computed["effective_env"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "workflow", effEnv["GLOBAL_VAR"].(map[string]any)["scope"])
	require.Equal(t, "job", effEnv["SHARED_VAR"].(map[string]any)["scope"])
	require.Equal(t, "step", effEnv["STEP_VAR"].(map[string]any)["scope"])

	shMap, ok := step2.Computed["shell"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, shMap["complete"])
	calls, ok := shMap["calls"].([]any)
	require.True(t, ok)
	require.Len(t, calls, 3)

	// First call: echo "VAL=$STEP_VAR" >> $GITHUB_ENV
	call0 := calls[0].(map[string]any)
	require.Equal(t, "echo", call0["name"])
	redirs := call0["redirects"].([]any)
	require.Len(t, redirs, 1)
	r0 := redirs[0].(map[string]any)
	require.Equal(t, ">>", r0["operator"])
	require.Equal(t, "GITHUB_ENV", r0["target_var"])
	arg0 := call0["arguments"].([]any)[0].(map[string]any)
	require.Equal(t, false, arg0["known"])
	require.Equal(t, []any{"STEP_VAR"}, arg0["vars"])

	// Second & third calls share pipeline 0 (echo "${{ github.head_ref }}" | tee -a $GITHUB_PATH)
	call1 := calls[1].(map[string]any)
	call2 := calls[2].(map[string]any)
	require.Equal(t, 0, call1["pipeline"])
	require.Equal(t, 0, call2["pipeline"])
	call1Arg := call1["arguments"].([]any)[0].(map[string]any)
	require.Equal(t, false, call1Arg["known"])
	require.Contains(t, call1Arg["text"], "${{ github.head_ref }}")
	require.Equal(t, []any{"github.head_ref"}, call1Arg["expr_contexts"])
	require.Equal(t, true, shMap["parsed"])
	require.Equal(t, "tee", call2["name"])
}

func TestBuildCICDScopedUnitMatrixExpansionAndShellParsedFlag(t *testing.T) {
	src := `name: Matrix
on: push
jobs:
  test:
    strategy:
      matrix:
        os: [ubuntu-latest, self-hosted]
        image:
          - node:18@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          - node:20
    runs-on: ${{ matrix.os }}
    container:
      image: ${{ matrix.image }}
    steps:
      - name: Bash with source
        run: |
          source ./env.sh
          echo "$FOO" >> $GITHUB_ENV
      - name: PowerShell step
        shell: pwsh
        run: Write-Output "hi"
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".github/workflows/matrix.yml", src), "")
	require.NoError(t, err)
	require.NotNil(t, unit)

	job := unit.ByID[`job["test"]`]
	require.NotNil(t, job)
	runner := job.Computed["runner"].(map[string]any)
	require.Equal(t, []any{"ubuntu-latest", "self-hosted"}, runner["matrix_labels"])

	img := job.Computed["container_image"].(map[string]any)
	mImgs := img["matrix_images"].([]any)
	require.Len(t, mImgs, 2)
	require.Equal(t, true, mImgs[0].(map[string]any)["is_digest_pinned"])
	require.Equal(t, false, mImgs[1].(map[string]any)["is_digest_pinned"])

	// Bash with `source` has parsed=true even though complete=false
	bashStep := unit.ByID[`job["test"].step[0]`]
	bashShell := bashStep.Computed["shell"].(map[string]any)
	require.Equal(t, true, bashShell["parsed"])
	require.Equal(t, false, bashShell["complete"])

	// PowerShell has parsed=false and complete=false
	pwshStep := unit.ByID[`job["test"].step[1]`]
	pwshShell := pwshStep.Computed["shell"].(map[string]any)
	require.Equal(t, false, pwshShell["parsed"])
	require.Equal(t, false, pwshShell["complete"])
}

func TestBuildCICDScopedUnitCompositeActionAndDependabot(t *testing.T) {
	actionSrc := `name: My Composite
runs:
  using: composite
  steps:
    - name: Greet
      shell: bash
      run: echo "${{ inputs.who }}"
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile("my-action/action.yml", actionSrc), "")
	require.NoError(t, err)
	require.NotNil(t, unit)
	require.NotNil(t, unit.ByID["action"])
	step := unit.ByID["action.step[0]"]
	require.NotNil(t, step)
	require.Equal(t, "composite_action", step.Computed["scope"])
	require.Equal(t, "action.step[0]", step.Name)
	exprs := step.Computed["expressions"].([]any)
	require.Len(t, exprs, 1)
	require.Equal(t, []any{"inputs.who"}, exprs[0].(map[string]any)["contexts"])

	depSrc := `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 3
`
	depUnit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".github/dependabot.yml", depSrc), "")
	require.NoError(t, err)
	require.NotNil(t, depUnit)
	upd := depUnit.ByID["dependabot.update[0]"]
	require.NotNil(t, upd)
	require.Equal(t, "dependabot_update", upd.Type)
	require.Equal(t, "update-0", upd.Name)
}

func TestBuildCICDScopedUnitExpressionASTAndLeakFree(t *testing.T) {
	src := `name: Exprs
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    if: contains('main,dev', github.ref_name)
    env:
      ALL: ${{ toJSON(secrets) }}
      PARSED: ${{ fromJSON(secrets.BLOB).token }}
    steps:
      - run: echo ok
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".github/workflows/exprs.yml", src), "")
	require.NoError(t, err)
	job := unit.ByID[`job["check"]`]
	require.NotNil(t, job)

	// Leak-free check: no internal keys anywhere in Attrs
	for k := range job.Attrs {
		require.False(t, strings.HasPrefix(k, "_"), "internal key leaked: %s", k)
	}

	exprs := job.Computed["expressions"].([]any)
	require.Len(t, exprs, 3)

	var sawContains, sawToJSON, sawFromJSON bool
	for _, raw := range exprs {
		em := raw.(map[string]any)
		p := em["path"].([]any)
		switch p[0] {
		case "if":
			calls := em["calls"].([]any)
			require.Len(t, calls, 1)
			c := calls[0].(map[string]any)
			require.Equal(t, "contains", c["name"])
			args := c["args"].([]any)
			require.Len(t, args, 2)
			require.Equal(t, true, args[0].(map[string]any)["is_literal"])
			require.Equal(t, []any{"github.ref_name"}, args[1].(map[string]any)["contexts"])
			sawContains = true
		case "env":
			if p[1] == "ALL" {
				require.Equal(t, true, em["has_secrets_expansion"])
				sawToJSON = true
			}
			if p[1] == "PARSED" {
				calls := em["calls"].([]any)
				require.Len(t, calls, 1)
				c := calls[0].(map[string]any)
				require.Equal(t, "fromjson", c["name"])
				require.Equal(t, []any{"secrets.blob"}, c["args"].([]any)[0].(map[string]any)["contexts"])
				sawFromJSON = true
			}
		}
	}
	require.True(t, sawContains && sawToJSON && sawFromJSON)
}

func TestScopedCICDEndToEndInspectAndSuppression(t *testing.T) {
	src := `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Unpinned
        uses: some-org/some-action@v1
      - name: Suppressed
        # dd-iac-scan ignore-line
        uses: some-org/other-action@v1
`
	file := makeCICDFile(".github/workflows/ci.yml", src)
	query := model.QueryMetadata{
		Query:    "test_unpinned",
		Platform: "CICD",
		Content: `package datadog

import data.datadog.output as dd_output
import rego.v1

results contains result if {
	some _, step in input.resources.github_step
	uses := step.computed.uses
	uses.kind == "repository"
	not uses.is_full_sha
	result := dd_output.format(step, ["uses"], null)
}
`,
		Metadata: map[string]any{
			"id":        "cicd-test-unpinned",
			"queryName": "Test unpinned action",
			"severity":  "MEDIUM",
			"platform":  "CICD",
		},
	}

	tr, err := tracker.NewTracker(3)
	require.NoError(t, err)
	inspector, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
		QueriesSource: &inlineQuerySource{queries: []model.QueryMetadata{query}},
		VulnBuilder:   engine.DefaultVulnerabilityBuilder,
		Tracker:       tr,
		QueryParams:   &source.QueryInspectorParameters{FlagEvaluator: featureflags.NewLocalEvaluator()},
		RuleConfigs:   map[string]config.IacRuleConfig{},
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		PlatformHook:  engine.CombinePlatformHooks(NewOrchestrator()),
	})
	require.NoError(t, err)

	vulns, err := inspector.Inspect(context.Background(), "scan-1", model.FileMetadatas{file}, []string{"CICD"})
	require.NoError(t, err)
	require.Len(t, vulns, 2)

	byLine := map[int]model.Vulnerability{}
	for _, v := range vulns {
		byLine[v.Line] = v
	}
	active := byLine[8]
	require.False(t, active.IsSuppressed)
	require.Equal(t, "CICD", active.Platform)
	require.Equal(t, "github_step", active.ResourceType)
	require.Equal(t, "build.step[0]", active.ResourceName)

	suppressed := byLine[11]
	require.True(t, suppressed.IsSuppressed)
}

func TestBuildCICDScopedUnitAdversarialEdgeCases(t *testing.T) {
	// 1. Content-detected workflow path (e.g. positive.yaml) is accepted, while GitLab/Azure are excluded.
	wfSrc := `name: Content Detected
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Repeated
        uses: docker://alpine:3.20
      - name: Repeated
        shell: bash
        run: |
          echo "${INPUT:-$GITHUB_TOKEN}" >> "${GITHUB_ENV}.bak"
          echo "$MSG" >> "$GITHUB_ENV" > /dev/null
          cat untrusted.txt | head -n 100 >> "$GITHUB_ENV"
      - name: Implicit bash
        run: echo "${{ github['event']['pull_request']['title'] }}" | cat
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile("positive.yaml", wfSrc), "")
	require.NoError(t, err)
	require.NotNil(t, unit)

	gitlabUnit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".gitlab-ci.yml", wfSrc), "")
	require.NoError(t, err)
	require.Nil(t, gitlabUnit)

	// 2. Repeated step names get distinct ResourceNames; Docker uses gets action="docker://alpine:3.20".
	s0 := unit.ByID[`job["build"].step[0]`]
	s1 := unit.ByID[`job["build"].step[1]`]
	require.Equal(t, "build.step[0]", s0.Name)
	require.Equal(t, "build.step[1]", s1.Name)
	require.Equal(t, "docker://alpine:3.20", s0.Computed["uses"].(map[string]any)["action"])

	// 3. Explicit `shell: bash` sets pipefail=true; implicit runner bash sets pipefail=false.
	s1Shell := s1.Computed["shell"].(map[string]any)
	s1Pipes := s1Shell["pipelines"].([]any)
	require.Len(t, s1Pipes, 1)
	require.Equal(t, true, s1Pipes[0].(map[string]any)["pipefail"])

	s2 := unit.ByID[`job["build"].step[2]`]
	s2Shell := s2.Computed["shell"].(map[string]any)
	s2Pipes := s2Shell["pipelines"].([]any)
	require.Len(t, s2Pipes, 1)
	require.Equal(t, false, s2Pipes[0].(map[string]any)["pipefail"])

	// 4. Nested param expansion collects both INPUT & GITHUB_TOKEN; compound redirect "${GITHUB_ENV}.bak" has no target_var;
	// overridden redirect `>> "$GITHUB_ENV" > /dev/null` resolves to /dev/null; pipeline sink has pipeline_stage=1.
	s1Calls := s1Shell["calls"].([]any)
	require.Len(t, s1Calls, 4)

	c0 := s1Calls[0].(map[string]any)
	c0Arg := c0["arguments"].([]any)[0].(map[string]any)
	require.Equal(t, []any{"INPUT", "GITHUB_TOKEN"}, c0Arg["vars"])
	c0Redir := c0["redirects"].([]any)[0].(map[string]any)
	require.NotContains(t, c0Redir, "target_var")

	c1 := s1Calls[1].(map[string]any)
	c1Redirs := c1["redirects"].([]any)
	require.Len(t, c1Redirs, 1)
	require.Equal(t, "/dev/null", c1Redirs[0].(map[string]any)["target"].(map[string]any)["text"])

	c3 := s1Calls[3].(map[string]any)
	require.Equal(t, "head", c3["name"])
	require.Equal(t, 1, c3["pipeline_stage"])
	require.Equal(t, "GITHUB_ENV", c3["redirects"].([]any)[0].(map[string]any)["target_var"])

	// 5. Bracket-indexed context normalizes to dot notation without bare identifier `github`.
	s2Exprs := s2.Computed["expressions"].([]any)
	require.Len(t, s2Exprs, 1)
	require.Equal(t, []any{"github.event.pull_request.title"}, s2Exprs[0].(map[string]any)["contexts"])
	require.Empty(t, s2Exprs[0].(map[string]any)["bare_identifiers"])
}

func TestBuildCICDScopedUnitRound1AdversarialFixes(t *testing.T) {
	src := `name: Adversarial
on: push
jobs:
  build:
    if: github.ref == 'refs/heads/main'
    strategy:
      matrix:
        repo: [node]
        tag: [18, 20]
        os: [ubuntu-latest, self-hosted]
        exclude:
          - os: self-hosted
    runs-on:
      - ubuntu-latest
      - ${{ matrix.os }}
    container:
      image: ${{ matrix.repo }}:${{ matrix.tag }}
    env:
      _path: /opt/bin
      _dd_service: api
    steps:
      - name: Dynamic & numeric contexts
        run: |
          echo "${{ github.event.commits[0].author.name }}"
          echo "${{ fromJSON(secrets[matrix.key]) }}"
          echo "$FOO${{ github.sha }}" >> "$GITHUB_ENV${{ inputs.sfx }}"
      - name: Compound pipeline, heredoc, sh -c, FD dup, cmdsubst
        run: |
          { echo "$UNTRUSTED" | cat > /dev/null; } >> "$GITHUB_ENV"
          cat <<EOF >> "$GITHUB_ENV"
          TITLE=${{ github.event.pull_request.title }}
          BODY=$UNTRUSTED_VAR
          EOF
          sh -c 'echo "VAL=$UNTRUSTED"' >> "$GITHUB_ENV"
          echo "$UNTRUSTED" 2>> "$GITHUB_ENV" 1>&2
          curl -s https://example.com | grep "$(sh -c 'echo version')"
      - name: Malformed digest
        uses: docker://alpine@sha256:bad
      - name: Valid digest
        uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".github/workflows/adv.yml", src), "")
	require.NoError(t, err)
	require.NotNil(t, unit)

	job := unit.ByID[`job["build"]`]
	// User env keys `_path` and `_dd_service` are preserved.
	jobEnv := job.Attrs["env"].(map[string]any)
	require.Equal(t, "/opt/bin", jobEnv["_path"])
	require.Equal(t, "api", jobEnv["_dd_service"])

	// Positional array unknowns and implicit `if` unknown.
	require.Equal(t, true, job.Unknowns["if"])
	require.Equal(t, []any{nil, true}, job.Unknowns["runs-on"])

	// Matrix expansion: exclude removes self-hosted; multi-expr template expands numeric tags.
	runner := job.Computed["runner"].(map[string]any)
	require.Equal(t, []any{"ubuntu-latest"}, runner["matrix_labels"])
	cImg := job.Computed["container_image"].(map[string]any)
	mImgs := cImg["matrix_images"].([]any)
	require.Len(t, mImgs, 2)
	require.Equal(t, "node:18", mImgs[0].(map[string]any)["raw"])
	require.Equal(t, "node:20", mImgs[1].(map[string]any)["raw"])

	// Step 0: numeric & dynamic subscripts retained; placeholder scrubbed from vars/exact_var/target_var.
	s0 := unit.ByID[`job["build"].step[0]`]
	s0Exprs := s0.Computed["expressions"].([]any)
	require.Equal(t, []any{"github.event.commits.0.author.name"}, s0Exprs[0].(map[string]any)["contexts"])
	s0Call := s0Exprs[1].(map[string]any)["calls"].([]any)[0].(map[string]any)
	require.Equal(t, "fromjson", s0Call["name"])
	require.Contains(t, s0Call["args"].([]any)[0].(map[string]any)["contexts"], "secrets.*")

	s0ShellCalls := s0.Computed["shell"].(map[string]any)["calls"].([]any)
	s0c2 := s0ShellCalls[2].(map[string]any)
	s0c2Arg := s0c2["arguments"].([]any)[0].(map[string]any)
	require.NotContains(t, s0c2Arg, "vars")
	require.NotContains(t, s0c2Arg, "exact_var")
	s0c2Redir := s0c2["redirects"].([]any)[0].(map[string]any)
	require.NotContains(t, s0c2Redir, "target_var")

	// Step 1: compound pipeline does NOT attach >> $GITHUB_ENV to stage-0 echo;
	// heredoc body preserves vars + expr_contexts; sh -c inner echo inherits >> $GITHUB_ENV;
	// 2>> $GITHUB_ENV 1>&2 duplicates GITHUB_ENV onto FD 1; cmdsubst sh has no pipeline.
	s1 := unit.ByID[`job["build"].step[1]`]
	s1Calls := s1.Computed["shell"].(map[string]any)["calls"].([]any)

	// Call 0: stage-0 echo in `{ echo "$UNTRUSTED" | cat > /dev/null; } >> "$GITHUB_ENV"`
	require.NotContains(t, s1Calls[0].(map[string]any), "redirects")
	// Call 2: `cat <<EOF >> "$GITHUB_ENV"`
	catRedirs := s1Calls[2].(map[string]any)["redirects"].([]any)
	var sawHdoc bool
	for _, rr := range catRedirs {
		rm := rr.(map[string]any)
		if hdoc, ok := rm["hdoc"].(map[string]any); ok {
			require.Equal(t, []any{"UNTRUSTED_VAR"}, hdoc["vars"])
			require.Equal(t, []any{"github.event.pull_request.title"}, hdoc["expr_contexts"])
			sawHdoc = true
		}
	}
	require.True(t, sawHdoc)

	// Call 4: inner `echo` of `sh -c 'echo "VAL=$UNTRUSTED"' >> "$GITHUB_ENV"`
	innerEcho := s1Calls[4].(map[string]any)
	require.Equal(t, "echo", innerEcho["name"])
	require.Equal(t, "GITHUB_ENV", innerEcho["redirects"].([]any)[0].(map[string]any)["target_var"])

	// Call 5: `echo "$UNTRUSTED" 2>> "$GITHUB_ENV" 1>&2` -> FD 1 gets target_var GITHUB_ENV
	fdDupEcho := s1Calls[5].(map[string]any)
	require.Equal(t, "GITHUB_ENV", fdDupEcho["redirects"].([]any)[0].(map[string]any)["target_var"])

	// Last calls: `curl | grep "$(sh -c 'echo version')"` -> inner sh/echo must NOT have pipeline
	for _, rawC := range s1Calls[6:] {
		cm := rawC.(map[string]any)
		if cm["name"] == "sh" || cm["name"] == "echo" {
			require.NotContains(t, cm, "pipeline")
		}
	}

	// Step 2 & 3: Docker digest pinning validation
	s2Uses := unit.ByID[`job["build"].step[2]`].Computed["uses"].(map[string]any)
	require.Equal(t, false, s2Uses["is_pinned"])
	s3Uses := unit.ByID[`job["build"].step[3]`].Computed["uses"].(map[string]any)
	require.Equal(t, true, s3Uses["is_pinned"])

	// Composite action without `shell:` stays unparsed (parsed=false)
	compSrc := "runs:\n  using: composite\n  steps:\n    - run: echo hi\n"
	compUnit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile("action.yml", compSrc), "")
	require.NoError(t, err)
	compShell := compUnit.ByID["action.step[0]"].Computed["shell"].(map[string]any)
	require.Equal(t, false, compShell["parsed"])
}

func TestBuildCICDScopedUnitRound2AdversarialFixes(t *testing.T) {
	src := `name: Round2
on: push
jobs:
  matrix_arr:
    strategy:
      matrix:
        runner:
          - [self-hosted, linux, x64]
          - [ubuntu-latest]
        repo: [node]
        include:
          - tag: "20"
    runs-on: ${{ matrix.runner }}
    container:
      image: ${{ matrix.repo }}:${{ matrix.tag }}
    steps:
      - name: Top-down FD & mixed pipes & quoted heredoc
        run: |
          { echo "$UNTRUSTED" 2>&1 1>/dev/null; } >> "$GITHUB_ENV"
          { echo "$UNTRUSTED" | cat |& grep foo; } 2>> "$GITHUB_ENV"
          cat <<'EOF' >> "$GITHUB_ENV"
          WIN_PATH=C:\Users\runner
          CFG={"a": 1}
          EOF
      - name: Unterminated expr
        run: |
          echo ${{ github.event.pull_request.title
          echo "$UNTRUSTED" >> "$GITHUB_ENV"
      - name: Dynamic exec
        run: ${{ inputs.cmd }} arg1
  win:
    runs-on: windows-11-arm
    steps:
      - run: Add-Content -Path $env:GITHUB_ENV -Value "FOO=$bar"
`
	unit, err := BuildCICDScopedUnit(context.Background(), makeCICDFile(".github/workflows/r2.yml", src), "")
	require.NoError(t, err)
	require.NotNil(t, unit)

	// Matrix array runner labels & non-overlapping include merge into base rows
	mj := unit.ByID[`job["matrix_arr"]`]
	require.Equal(t, []any{"self-hosted", "linux", "x64", "ubuntu-latest"}, mj.Computed["runner"].(map[string]any)["matrix_labels"])
	mImgs := mj.Computed["container_image"].(map[string]any)["matrix_images"].([]any)
	require.Len(t, mImgs, 1)
	require.Equal(t, "node:20", mImgs[0].(map[string]any)["raw"])

	// Top-down FD resolution: `{ echo 2>&1 1>/dev/null; } >> $GITHUB_ENV` keeps FD 2 -> GITHUB_ENV, FD 1 -> /dev/null
	s0Calls := unit.ByID[`job["matrix_arr"].step[0]`].Computed["shell"].(map[string]any)["calls"].([]any)
	c0Redirs := s0Calls[0].(map[string]any)["redirects"].([]any)
	require.Len(t, c0Redirs, 2)
	require.Equal(t, "/dev/null", c0Redirs[0].(map[string]any)["target"].(map[string]any)["text"])
	require.Equal(t, "2", c0Redirs[1].(map[string]any)["fd"])
	require.Equal(t, "GITHUB_ENV", c0Redirs[1].(map[string]any)["target_var"])

	// Mixed pipe `{ echo | cat |& grep; } 2>> $GITHUB_ENV`: stage-0 echo keeps FD 2 -> GITHUB_ENV
	c1Redirs := s0Calls[1].(map[string]any)["redirects"].([]any)
	require.Len(t, c1Redirs, 1)
	require.Equal(t, "2", c1Redirs[0].(map[string]any)["fd"])
	require.Equal(t, "GITHUB_ENV", c1Redirs[0].(map[string]any)["target_var"])

	// Quoted heredoc preserves literal backslashes and JSON braces with known=true
	catRedirs := s0Calls[4].(map[string]any)["redirects"].([]any)
	var hdoc map[string]any
	for _, rr := range catRedirs {
		if h, ok := rr.(map[string]any)["hdoc"].(map[string]any); ok {
			hdoc = h
		}
	}
	require.NotNil(t, hdoc)
	require.Equal(t, true, hdoc["known"])
	require.Contains(t, hdoc["text"], `WIN_PATH=C:\Users\runner`)
	require.Contains(t, hdoc["text"], `CFG={"a": 1}`)

	// Unterminated expression -> parsed=false, complete=false
	s1Shell := unit.ByID[`job["matrix_arr"].step[1]`].Computed["shell"].(map[string]any)
	require.Equal(t, false, s1Shell["parsed"])
	require.Equal(t, false, s1Shell["complete"])

	// Dynamic ${{ inputs.cmd }} executable -> complete=false, environment_may_change=true
	s2Shell := unit.ByID[`job["matrix_arr"].step[2]`].Computed["shell"].(map[string]any)
	require.Equal(t, false, s2Shell["complete"])
	require.Equal(t, true, s2Shell["environment_may_change"])

	// windows-11-arm resolves to pwsh (parsed=false)
	winStep := unit.ByID[`job["win"].step[0]`]
	require.Equal(t, "pwsh", winStep.Computed["effective_shell"])
	require.Equal(t, false, winStep.Computed["shell"].(map[string]any)["parsed"])
}

func TestBuildCICDScopedUnitRound3AdversarialFixes(t *testing.T) {
	// 1. Leading skipped YAML doc + duplicate YAML keys + `.*` wildcard filter + parenthesized context chain
	src := `---
# leading empty/comment-only document
---
name: WildcardAndDup
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      FOO: first
      FOO: second
    steps:
      - name: Wildcard and parens
        run: |
          echo "${{ github.event.commits.*.message }}"
          echo "${{ (github).event.pull_request.title }}"
`
	file := makeCICDFile(".github/workflows/r3.yml", src)
	file.YAMLSourceLine = 4
	unit, err := BuildCICDScopedUnit(context.Background(), file, "")
	require.NoError(t, err)
	require.NotNil(t, unit)
	// Single non-skipped doc should NOT have a doc[0]. prefix
	require.Equal(t, "WildcardAndDup", unit.ByID["workflow"].Name)
	// Duplicate key keeps last-key-wins semantics
	require.Equal(t, "second", unit.ByID[`job["build"]`].Attrs["env"].(map[string]any)["FOO"])

	exprs := unit.ByID[`job["build"].step[0]`].Computed["expressions"].([]any)
	require.Len(t, exprs, 2)
	require.Equal(t, []any{"github.event.commits.*.message"}, exprs[0].(map[string]any)["contexts"])
	require.Equal(t, []any{"github.event.pull_request.title"}, exprs[1].(map[string]any)["contexts"])
}

type inlineQuerySource struct {
	queries []model.QueryMetadata
}

func (s *inlineQuerySource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *inlineQuerySource) GetQueryLibrary(_ context.Context, plat string) (source.RegoLibraries, error) {
	return source.RegoLibraries{LibraryCode: "package generic." + strings.ToLower(plat) + "\n"}, nil
}
