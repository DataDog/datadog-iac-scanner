/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
 */
package cdk

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/DataDog/datadog-iac-scanner/pkg/evaluate"
	"github.com/stretchr/testify/require"
)

// writeFile writes data to dir/rel.
func writeFile(t *testing.T, dir, rel, data string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(data), 0o600))
}

// synthApp writes a cloud assembly with the context it was given as its template.
const synthApp = `mkdir -p "$CDK_OUTDIR" &&
printf '{"artifacts":{"S":{"type":"aws:cloudformation:stack","properties":{"templateFile":"Stack.template.json"}}}}' > "$CDK_OUTDIR/manifest.json" &&
printf '%s' "$CDK_CONTEXT_JSON" > "$CDK_OUTDIR/Stack.template.json" &&
printf '%s' "$HOME" > "$CDK_OUTDIR/home.txt"`

func TestEvaluate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the apps are shell scripts")
	}
	for _, tc := range []struct {
		name, app string
		status    evaluate.Status
		reason    evaluate.Reason
	}{
		{"synthesized", synthApp, evaluate.StatusEvaluated, ""},
		{"missing dependency", "echo \"Error: Cannot find module 'aws-cdk-lib'\" >&2; exit 1", evaluate.StatusUnevaluated, evaluate.ReasonMissingDependencies},
		{"missing runtime", "no-such-runtime app.js", evaluate.StatusUnevaluated, evaluate.ReasonMissingRuntime},
		{"failing app", "echo boom >&2; exit 2", evaluate.StatusUnevaluated, evaluate.ReasonProgramError},
		{"no assembly", "true", evaluate.StatusUnevaluated, evaluate.ReasonNoOutput},
		// An app that swaps its output directory for one it filled elsewhere: what was opened is read.
		{"swapped output", `d=$(dirname "$CDK_OUTDIR") && o=$(mktemp -d) && CDK_OUTDIR="$o/cdk.out" sh -c '` + synthApp + `' &&
mv "$d" "$d.old" && ln -s "$o" "$d"`, evaluate.StatusUnevaluated, evaluate.ReasonNoOutput},
		{"timeout", "sleep 30", evaluate.StatusUnevaluated, evaluate.ReasonTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The scratch directory, and what an app moves it to, go with the test.
			t.Setenv("TMPDIR", t.TempDir())
			root, out := t.TempDir(), t.TempDir()
			writeFile(t, root, "app/app.sh", tc.app)
			writeFile(t, root, "app/cdk.json", `{"app":"sh app.sh","context":{"stage":"dev","aws:cdk:enable-path-metadata":false}}`)
			writeFile(t, root, "app/cdk.context.json", `{"stage":"prod"}`)

			projects, err := Evaluator{}.Detect(root)
			require.NoError(t, err)
			require.Equal(t, []string{"app"}, projects)
			synthesis := Evaluator{Timeout: time.Second}.Synthesize(context.Background(), evaluate.Request{Root: root, Project: "app", OutDir: out})
			got := synthesis.Collect()
			require.NoError(t, synthesis.Close())
			require.Equal(t, tc.status, got.Status, got.Detail)
			require.Equal(t, tc.reason, got.Reason)
			if tc.status != evaluate.StatusEvaluated {
				return
			}
			require.Equal(t, "app/cdk.out", got.Output)
			synthContext, err := os.ReadFile(filepath.Join(out, AssemblyDir, "Stack.template.json"))
			require.NoError(t, err)
			// cdk.context.json over cdk.json, and the scanner's settings over both.
			require.Contains(t, string(synthContext), `"stage":"prod"`)
			require.Contains(t, string(synthContext), `"aws:cdk:enable-path-metadata":true`)
			require.Contains(t, string(synthContext), `"aws:cdk:bundling-stacks":[]`)
			require.NoFileExists(t, filepath.Join(out, AssemblyDir, "home.txt"))
		})
	}
}
