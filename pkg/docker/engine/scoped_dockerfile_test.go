/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package dockerengine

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
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/docker"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/stretchr/testify/require"
)

func parseTestDockerfile(t *testing.T, filePath, content string) *model.FileMetadata {
	t.Helper()
	p := &docker.Parser{}
	_, docs, ignoreLines, _, err := p.Parse(context.Background(), []byte(content), filePath, 1)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	return &model.FileMetadata{
		ID:           "doc-1",
		FilePath:     filePath,
		Kind:         model.KindDOCKER,
		Platform:     platforms.Dockerfile,
		Document:     docs[0],
		OriginalData: content,
		LinesIgnore:  ignoreLines,
	}
}

func TestBuildDockerfileScopedUnit_MultiStageInheritanceAndRefs(t *testing.T) {
	t.Parallel()
	content := strings.TrimSpace(`
ARG BASE_TAG=3.11
ARG UNSET_TAG
FROM public.ecr.aws/lambda/python:${BASE_TAG} AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /app
USER appuser
HEALTHCHECK CMD curl -f http://localhost/ || exit 1
RUN apt-get update && apt-get install -y curl | cat

FROM builder AS runtime
COPY --from=builder /app/bin /app/bin
HEALTHCHECK NONE
RUN echo "hello" | cat

FROM ubuntu:${UNSET_TAG}
USER 0
EXPOSE 22/tcp 8080
`) + "\n"

	fm := parseTestDockerfile(t, "/repo/services/api/Dockerfile", content)
	unit, err := BuildDockerfileScopedUnit(fm, "/repo")
	require.NoError(t, err)
	require.NotNil(t, unit)
	require.Equal(t, "services/api/Dockerfile", unit.ID)
	require.Equal(t, platforms.Dockerfile, unit.Platform)

	// Preamble ARGs
	require.Contains(t, unit.ByID, "preamble.arg[0]")
	require.Contains(t, unit.ByID, "preamble.arg[1]")
	require.Equal(t, true, unit.ByID["preamble.arg[0]"].Attrs["is_global"])
	require.Equal(t, true, unit.ByID["preamble.arg[0]"].Attrs["in_preamble"])

	// Stage 0: builder
	s0 := unit.ByID["stage[0]"]
	require.NotNil(t, s0)
	require.Equal(t, "builder", s0.Attrs["alias"])
	require.Equal(t, false, s0.Attrs["is_final"])
	require.Equal(t, false, s0.Attrs["is_stage_ref"])
	require.Equal(t, false, s0.Attrs["is_scratch"])
	img0 := s0.Attrs["image"].(map[string]any)
	require.Equal(t, "public.ecr.aws/lambda/python:3.11", img0["raw"])
	require.Equal(t, "public.ecr.aws", img0["registry"])
	require.Equal(t, "lambda/python", img0["repository"])
	require.Equal(t, "3.11", img0["tag"])
	require.Equal(t, true, s0.Computed["has_user"])
	require.Equal(t, "appuser", s0.Computed["effective_user"])
	require.Equal(t, false, s0.Computed["effective_user_is_root"])
	require.Equal(t, true, s0.Computed["has_healthcheck"])
	require.Equal(t, "/app", s0.Computed["effective_workdir"])

	// Stage 1: runtime inherits from builder, overrides HEALTHCHECK NONE
	s1 := unit.ByID["stage[1]"]
	require.NotNil(t, s1)
	require.Equal(t, true, s1.Attrs["is_stage_ref"])
	require.Equal(t, []string{"stage[0]"}, s1.Refs["dockerfile_stage"]["from_stage"])
	require.Equal(t, []string{"stage[1]"}, s0.ReferencedBy["dockerfile_stage"]["from_stage"])
	require.Equal(t, true, s1.Computed["has_user"])
	require.Equal(t, "appuser", s1.Computed["effective_user"])
	require.Equal(t, false, s1.Computed["has_healthcheck"])
	rootImg1 := s1.Computed["root_image"].(map[string]any)
	require.Equal(t, "public.ecr.aws/lambda/python:3.11", rootImg1["raw"])

	// Stage 1 RUN inherits SHELL ["/bin/bash", "-o", "pipefail", "-c"]
	run1 := unit.ByID["stage[1].run[0]"]
	require.NotNil(t, run1)
	pipelines1 := run1.Computed["pipelines"].([]any)
	require.Len(t, pipelines1, 1)
	pl1 := pipelines1[0].(map[string]any)
	require.Equal(t, "bash", pl1["shell"])
	require.Equal(t, true, pl1["pipefail"])
	require.Equal(t, true, pl1["known"])

	// COPY --from=builder ref
	copy1 := unit.ByID["stage[1].copy[0]"]
	require.NotNil(t, copy1)
	require.Equal(t, []string{"stage[0]"}, copy1.Refs["dockerfile_stage"]["from_stage"])
	require.Equal(t, []string{"stage[1]"}, copy1.Refs["dockerfile_stage"]["stage"])

	// Stage 2: final stage with unresolved tag -> unknowns.image.tag = true
	s2 := unit.ByID["stage[2]"]
	require.NotNil(t, s2)
	require.Equal(t, true, s2.Attrs["is_final"])
	require.Equal(t, map[string]any{"image": map[string]any{"tag": true}}, s2.Unknowns)
	require.Equal(t, true, s2.Computed["effective_user_is_root"])

	user2 := unit.ByID["stage[2].user[0]"]
	require.NotNil(t, user2)
	require.Equal(t, true, user2.Attrs["is_root"])
	require.Equal(t, true, user2.Attrs["is_last_in_stage"])

	expose2 := unit.ByID["stage[2].expose[0]"]
	require.NotNil(t, expose2)
	ports := expose2.Attrs["ports"].([]any)
	require.Len(t, ports, 2)
	require.Equal(t, 22, ports[0].(map[string]any)["port"])
	require.Equal(t, "tcp", ports[0].(map[string]any)["protocol"])
	require.Equal(t, 8080, ports[1].(map[string]any)["port"])

	// Stage 0 RUN has structured package_commands from pkg/parser/shell
	run0 := unit.ByID["stage[0].run[0]"]
	require.NotNil(t, run0)
	pkgCmds := run0.Computed["package_commands"].([]any)
	require.Len(t, pkgCmds, 2)
	require.Equal(t, "apt-get", pkgCmds[1].(map[string]any)["manager"])
	require.Equal(t, "install", pkgCmds[1].(map[string]any)["action"])
	require.Equal(t, true, pkgCmds[1].(map[string]any)["assume_yes"])
}

type staticQuerySource struct {
	queries []model.QueryMetadata
}

func (s *staticQuerySource) GetQueries(_ context.Context, _ *source.QueryInspectorParameters) ([]model.QueryMetadata, error) {
	return s.queries, nil
}

func (s *staticQuerySource) GetQueryLibrary(_ context.Context, plat string) (source.RegoLibraries, error) {
	return source.RegoLibraries{
		LibraryCode:      "package generic." + strings.ToLower(plat) + "\n",
		LibraryInputData: "{}",
	}, nil
}

func TestDockerfileScopedEndToEnd_FingerprintAndSuppressions(t *testing.T) {
	t.Parallel()
	dockerfile := strings.TrimSpace(`
FROM ubuntu:latest
# dd-iac-scan ignore-line
RUN apk add curl
RUN apk add git
`) + "\n"

	fm := parseTestDockerfile(t, "app/Dockerfile", dockerfile)

	scopedRule := `package datadog
import rego.v1
import data.datadog.output as dd_output

results contains result if {
	some _, run in input.resources.dockerfile_run
	some pkg in run.computed.package_commands
	pkg.manager == "apk"
	pkg.action == "install"
	not has_no_cache(pkg)
	result := dd_output.format(run, [], null)
}

has_no_cache(pkg) if {
	some opt in pkg.options
	opt.name == "--no-cache"
}
`
	legacyRule := `package datadog
import rego.v1

DatadogPolicy contains result if {
	some i, name
	cmd := input.document[i].command[name][_]
	cmd.Cmd == "run"
	contains(cmd.Value[0], "apk add")
	result := {
		"documentId": input.document[i].id,
		"searchKey": sprintf("FROM={{%s}}.{{%s}}", [name, cmd.Original]),
		"resourceName": "dockerfile_container",
		"resourceType": "dockerfile_container",
	}
}
`

	runRule := func(code string) []model.Vulnerability {
		q := model.QueryMetadata{
			Query:       "apk_no_cache",
			Content:     code,
			Platform:    platforms.Dockerfile,
			Aggregation: 1,
			Metadata: map[string]any{
				"id":              "test-apk-rule",
				"queryName":       "APK Add Without No-Cache",
				"severity":        "MEDIUM",
				"platform":        "Dockerfile",
				"descriptionText": "desc",
			},
		}
		tr, err := tracker.NewTracker(3)
		require.NoError(t, err)
		ins, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
			QueriesSource: &staticQuerySource{queries: []model.QueryMetadata{q}},
			VulnBuilder:   engine.DefaultVulnerabilityBuilder,
			Tracker:       tr,
			QueryParams:   &source.QueryInspectorParameters{FlagEvaluator: featureflags.NewLocalEvaluator()},
			RuleConfigs:   map[string]config.IacRuleConfig{},
			FlagEvaluator: featureflags.NewLocalEvaluator(),
			PlatformHook:  engine.CombinePlatformHooks(NewOrchestrator()),
		})
		require.NoError(t, err)
		vulns, err := ins.Inspect(context.Background(), "scan-1", model.FileMetadatas{fm}, []string{platforms.Dockerfile})
		require.NoError(t, err)
		return vulns
	}

	scopedVulns := runRule(scopedRule)
	legacyVulns := runRule(legacyRule)

	// Line 3 (`RUN apk add curl`) is marked suppressed by `# dd-iac-scan ignore-line`;
	// Line 4 (`RUN apk add git`) is active. Both must match legacy in suppression
	// state, location, and byte-identical SARIF fingerprint.
	require.Len(t, scopedVulns, 2)
	require.Len(t, legacyVulns, 2)

	byLine := func(vs []model.Vulnerability) map[int]model.Vulnerability {
		m := make(map[int]model.Vulnerability, len(vs))
		for _, v := range vs {
			m[v.Line] = v
		}
		return m
	}
	sByLine := byLine(scopedVulns)
	lByLine := byLine(legacyVulns)

	require.True(t, sByLine[3].IsSuppressed)
	require.True(t, lByLine[3].IsSuppressed)
	require.False(t, sByLine[4].IsSuppressed)
	require.False(t, lByLine[4].IsSuppressed)

	sv := sByLine[4]
	lv := lByLine[4]
	require.Equal(t, lv.Line, sv.Line)
	require.Equal(t, lv.FileName, sv.FileName)
	require.Equal(t, lv.Platform, sv.Platform)
	require.Equal(t, lv.ResourceType, sv.ResourceType)
	require.Equal(t, lv.ResourceName, sv.ResourceName)

	sci := model.SCIInfo{RepositoryCommitInfo: model.RepositoryCommitInfo{RepositoryUrl: "https://example.invalid/repo.git"}}
	require.Equal(t, lv.LineWithVulnerability, sv.LineWithVulnerability)
	scopedFP := model.GetDatadogFingerprintHash(sci, sv.FileName, sv.Platform, sv.ResourceType, sv.ResourceName, sv.QueryID, sv.LineWithVulnerability, sv.ModuleCallChain)
	legacyFP := model.GetDatadogFingerprintHash(sci, lv.FileName, lv.Platform, lv.ResourceType, lv.ResourceName, lv.QueryID, lv.LineWithVulnerability, lv.ModuleCallChain)
	require.Equal(t, legacyFP, scopedFP)
}

func TestDockerfileScoped_MultiLineContinuationsDistinctAndByteIdenticalFP(t *testing.T) {
	t.Parallel()
	dockerfile := strings.TrimSpace(`
FROM alpine:3.20
RUN \
    apk add curl
RUN \
    apk add git
`) + "\n"

	fm := parseTestDockerfile(t, "app/Dockerfile", dockerfile)
	scopedRule := `package datadog
import rego.v1
import data.datadog.output as dd_output

results contains result if {
	some run in input.resources.dockerfile_run
	some pkg in run.computed.package_commands
	pkg.manager == "apk"
	pkg.action == "install"
	result := dd_output.format(run, [], null)
}
`
	q := model.QueryMetadata{
		Query:       "apk_multiline",
		Content:     scopedRule,
		Platform:    platforms.Dockerfile,
		Aggregation: 1,
		Metadata:    map[string]any{"id": "apk-multiline", "queryName": "APK", "severity": "MEDIUM", "platform": "Dockerfile"},
	}
	tr, err := tracker.NewTracker(3)
	require.NoError(t, err)
	ins, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
		QueriesSource: &staticQuerySource{queries: []model.QueryMetadata{q}},
		VulnBuilder:   engine.DefaultVulnerabilityBuilder,
		Tracker:       tr,
		QueryParams:   &source.QueryInspectorParameters{FlagEvaluator: featureflags.NewLocalEvaluator()},
		RuleConfigs:   map[string]config.IacRuleConfig{},
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		PlatformHook:  NewOrchestrator(),
	})
	require.NoError(t, err)
	vulns, err := ins.Inspect(context.Background(), "scan-1", model.FileMetadatas{fm}, []string{platforms.Dockerfile})
	require.NoError(t, err)
	// Both twin `RUN \` instructions must produce distinct findings (no identity collision)
	// with joined logical lines.
	require.Len(t, vulns, 2)
	require.NotEqual(t, vulns[0].LineWithVulnerability, vulns[1].LineWithVulnerability)
	require.Contains(t, vulns[0].LineWithVulnerability, "apk add")
	require.Contains(t, vulns[1].LineWithVulnerability, "apk add")
}

func TestDockerfileScoped_LeakFreeInput(t *testing.T) {
	t.Parallel()
	fm := parseTestDockerfile(t, "/secret/customer/path/Dockerfile", "FROM alpine:3.19\nRUN echo hi\n")

	// Rule asserts that input has ONLY "resources" at top level and no internal keys.
	leakCheckRule := `package datadog
import rego.v1
import data.datadog.output as dd_output

results contains result if {
	some k, _ in input
	not k in {"resources", "incomplete"}
	some _, s in input.resources.dockerfile_stage
	result := dd_output.format(s, [], null)
}

results contains result if {
	some _, bucket in input.resources
	some _, res in bucket
	some k, _ in res
	startswith(k, "_dd_")
	result := dd_output.format(res, [], null)
}
`
	q := model.QueryMetadata{
		Query:       "leak_check",
		Content:     leakCheckRule,
		Platform:    platforms.Dockerfile,
		Aggregation: 1,
		Metadata:    map[string]any{"id": "leak-check", "queryName": "Leak Check", "severity": "HIGH", "platform": "Dockerfile"},
	}
	tr, err := tracker.NewTracker(3)
	require.NoError(t, err)
	ins, err := engine.NewInspector(context.Background(), &engine.InspectorOptions{
		QueriesSource: &staticQuerySource{queries: []model.QueryMetadata{q}},
		VulnBuilder:   engine.DefaultVulnerabilityBuilder,
		Tracker:       tr,
		QueryParams:   &source.QueryInspectorParameters{FlagEvaluator: featureflags.NewLocalEvaluator()},
		RuleConfigs:   map[string]config.IacRuleConfig{},
		FlagEvaluator: featureflags.NewLocalEvaluator(),
		PlatformHook:  NewOrchestrator(),
	})
	require.NoError(t, err)
	vulns, err := ins.Inspect(context.Background(), "scan-1", model.FileMetadatas{fm}, []string{platforms.Dockerfile})
	require.NoError(t, err)
	require.Empty(t, vulns)
}

func TestBuildDockerfileScopedUnit_FlagExpansionAndCleanShellArgs(t *testing.T) {
	t.Parallel()
	content := strings.TrimSpace(`
ARG PLAT=linux/amd64
FROM --platform=${PLAT} alpine:3.20 AS builder
ARG SRC=builder
COPY --from=${SRC} /a /b
RUN sh -c 'rm -rf /var/lib/apt/lists/*'
`) + "\n"

	fm := parseTestDockerfile(t, "Dockerfile", content)
	unit, err := BuildDockerfileScopedUnit(fm, "")
	require.NoError(t, err)
	require.NotNil(t, unit)

	// FROM --platform and COPY --from expand ARG values.
	s0 := unit.ByID["stage[0]"]
	require.Equal(t, "linux/amd64", s0.Attrs["flags"].(map[string]any)["platform"])
	cp := unit.ByID["stage[0].copy[0]"]
	require.Equal(t, "builder", cp.Attrs["flags"].(map[string]any)["from"])
	require.Equal(t, []string{"stage[0]"}, cp.Refs["dockerfile_stage"]["from_stage"])

	// Outer `sh -c` omits the expanded script string from arguments; inner `rm` carries `text` for globs.
	run := unit.ByID["stage[0].run[0]"]
	calls := run.Computed["calls"].([]any)
	require.Len(t, calls, 2)

	shCall := calls[0].(map[string]any)
	require.Equal(t, "sh", shCall["name"])
	shArgs := shCall["arguments"].([]any)
	require.Len(t, shArgs, 1) // only "-c", expanded script omitted
	require.Equal(t, "-c", shArgs[0].(map[string]any)["text"])

	rmCall := calls[1].(map[string]any)
	require.Equal(t, "rm", rmCall["name"])
	rmArgs := rmCall["arguments"].([]any)
	require.Len(t, rmArgs, 2)
	globArg := rmArgs[1].(map[string]any)
	require.Equal(t, "/var/lib/apt/lists/*", globArg["text"])
	require.Equal(t, false, globArg["known"])
}

func TestBuildDockerfileScopedUnit_ShellPrecedesRespectsConditions(t *testing.T) {
	t.Parallel()
	content := strings.TrimSpace(`
FROM debian:12
RUN apt-get install -y curl && apt-get clean
RUN apt-get install -y curl || apt-get clean
`) + "\n"

	fm := parseTestDockerfile(t, "Dockerfile", content)
	unit, err := BuildDockerfileScopedUnit(fm, "")
	require.NoError(t, err)

	// `&&` establishes precedence (call 0 precedes call 1).
	andCalls := unit.ByID["stage[0].run[0]"].Computed["calls"].([]any)
	require.Equal(t, []any{1}, andCalls[0].(map[string]any)["precedes"])

	// `||` does NOT establish unconditional/success precedence.
	orCalls := unit.ByID["stage[0].run[1]"].Computed["calls"].([]any)
	require.NotContains(t, orCalls[0].(map[string]any), "precedes")
}

func TestBuildDockerfileScopedUnit_EdgeCases(t *testing.T) {
	t.Parallel()
	content := strings.TrimSpace(`
ARG UNSET
ARG BASE=ubuntu:${UNSET}
FROM ${BASE} AS base
ENV KNOWN_USER=app
USER ${KNOWN_USER:-$MISSING_FALLBACK}
HEALTHCHECK CMD ["curl", "-f", "http://localhost/"]
COPY --from=later /x /y

FROM ubuntu:${UNSET:-22.04} AS later
SHELL ["/usr/bin/env", "bash", "-c"]
RUN URL=http://example.invalid && curl "$URL"

FROM scratch AS empty_base
FROM empty_base AS derived_scratch
`) + "\n"

	fm := parseTestDockerfile(t, "Dockerfile", content)
	unit, err := BuildDockerfileScopedUnit(fm, "")
	require.NoError(t, err)

	// Transitive ARG unknown on stage 0, dead fallback branch on USER is NOT unknown.
	s0 := unit.ByID["stage[0]"]
	require.Equal(t, map[string]any{"image": map[string]any{"tag": true}}, s0.Unknowns)
	u0 := unit.ByID["stage[0].user[0]"]
	require.Nil(t, u0.Unknowns)
	require.Equal(t, "app", u0.Attrs["user"])

	// HEALTHCHECK CMD strips leading "CMD" token.
	hc0 := unit.ByID["stage[0].healthcheck[0]"]
	require.Equal(t, []any{"curl", "-f", "http://localhost/"}, hc0.Attrs["argv"])

	// Forward COPY --from=later links to stage[1].
	cp0 := unit.ByID["stage[0].copy[0]"]
	require.Equal(t, []string{"stage[1]"}, cp0.Refs["dockerfile_stage"]["from_stage"])

	// Colon inside ${UNSET:-22.04} does not split repository/tag.
	s1 := unit.ByID["stage[1]"]
	img1 := s1.Attrs["image"].(map[string]any)
	require.Equal(t, "ubuntu", img1["repository"])
	require.Equal(t, "${UNSET:-22.04}", img1["tag"])
	require.Equal(t, map[string]any{"image": map[string]any{"tag": true}}, s1.Unknowns)

	// SHELL ["/usr/bin/env", "bash", "-c"] unwraps env and captures shell assignment.
	run1 := unit.ByID["stage[1].run[0]"]
	assigns := run1.Computed["assignments"].([]any)
	require.Len(t, assigns, 1)
	require.Equal(t, "http://example.invalid", assigns[0].(map[string]any)["text"])

	// Derived-from-scratch stage inherits computed.is_scratch = true.
	s3 := unit.ByID["stage[3]"]
	require.Equal(t, true, s3.Computed["is_scratch"])
}

func TestBuildDockerfileScopedUnit_Round2AuditRegressions(t *testing.T) {
	t.Parallel()
	content := strings.TrimSpace(`
ARG REPO
ARG TAG
ARG DIGEST
ARG DIR
ARG GRP
ARG USR
FROM myregistry:5000/${REPO} AS s0
WORKDIR ${DIR}
WORKDIR sub
USER app:${GRP}

FROM ubuntu:${TAG}@${DIGEST} AS s1
USER ${USR}
RUN false && apt-get update; apt-get install -y curl
RUN printf '%s\n' "$(sed 's|http://a.example|https://a.example|g' /etc/hosts)"
RUN sed -i "s|http://${REPO}|https://${REPO}|g" /etc/hosts
`) + "\n"

	fm := parseTestDockerfile(t, "Dockerfile", content)
	unit, err := BuildDockerfileScopedUnit(fm, "")
	require.NoError(t, err)

	// registry:5000/${REPO} and ubuntu:${TAG}@${DIGEST} mark whole image unknown (not tag-only).
	require.Equal(t, map[string]any{"image": true}, unit.ByID["stage[0]"].Unknowns)
	require.Equal(t, map[string]any{"image": true}, unit.ByID["stage[1]"].Unknowns)

	// Relative WORKDIR after unresolved WORKDIR keeps stage computed_unknowns.effective_workdir;
	// USER app:${GRP} marks group unknown without marking user/is_root unknown.
	require.Equal(t, map[string]any{"path": true, "is_absolute": true}, unit.ByID["stage[0].workdir[0]"].Unknowns)
	require.Equal(t, true, unit.ByID["stage[0]"].ComputedUnknowns["effective_workdir"])
	require.Equal(t, map[string]any{"group": true}, unit.ByID["stage[0].user[0]"].Unknowns)
	require.NotContains(t, unit.ByID["stage[0]"].ComputedUnknowns, "effective_user")

	// USER ${USR} marks user+is_root unknown and propagates to RUN.unknowns.effective_user.
	require.Equal(t, map[string]any{"user": true, "is_root": true}, unit.ByID["stage[1].user[0]"].Unknowns)
	require.Equal(t, map[string]any{"effective_user": true}, unit.ByID["stage[1].run[0]"].Unknowns)

	// `false && apt-get update; apt-get install` matches shell.Facts.Precedes: call 1 does NOT precede call 2.
	run0Calls := unit.ByID["stage[1].run[0]"].Computed["calls"].([]any)
	require.NotContains(t, run0Calls[1].(map[string]any), "precedes")

	// Active $(sed ...) body is omitted from outer printf's arg.text; outer double quotes are stripped on sed "${REPO}".
	run1Calls := unit.ByID["stage[1].run[1]"].Computed["calls"].([]any)
	printfCall := run1Calls[1].(map[string]any)
	require.Equal(t, "printf", printfCall["name"])
	require.Equal(t, "", printfCall["arguments"].([]any)[1].(map[string]any)["text"])

	run2Calls := unit.ByID["stage[1].run[2]"].Computed["calls"].([]any)
	sedArg := run2Calls[0].(map[string]any)["arguments"].([]any)[1].(map[string]any)
	require.Equal(t, "s|http://${REPO}|https://${REPO}|g", sedArg["text"])
}
