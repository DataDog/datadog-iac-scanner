/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package runner

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/stretchr/testify/require"
)

// TestRenderRootLabelsAreDistinct: the label of a root is the identity of its
// documents in storage, so no two roots share one.
func TestRenderRootLabelsAreDistinct(t *testing.T) {
	deployed := func(dir, object string, document int) kustomize.PlannedRoot {
		return kustomize.PlannedRoot{Dir: "/repo/" + dir, Deployed: &kustomize.Deployment{
			Declaration: "/repo/argo/apps.yaml", Object: object, Document: document,
			Edits: kustomize.Edits{Kustomization: []byte("namePrefix: x-\n")},
		}}
	}
	plan := []kustomize.PlannedRoot{
		{Dir: "/repo/base"},
		deployed("base", "Application a", 0),
		deployed("base", "Application b", 1),
		// Two Applications of one name in one file, deploying one directory.
		deployed("twin", "Application t", 3),
		deployed("twin", "Application t", 4),
		deployed("solo", "Application s", 5),
	}
	labels := renderRootLabels("/repo", plan)
	seen := map[string]bool{}
	for _, l := range labels {
		require.False(t, seen[l], "label %q repeats", l)
		seen[l] = true
	}
	require.Equal(t, []string{
		"base",
		"base (deployed by argo/apps.yaml: Application a)",
		"base (deployed by argo/apps.yaml: Application b)",
		"twin (deployed by argo/apps.yaml: Application t, document 4)",
		"twin (deployed by argo/apps.yaml: Application t, document 5)",
		"solo (deployed by argo/apps.yaml)",
	}, labels)
}
