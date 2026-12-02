/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package runner

import (
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/resolver/kustomize"
	"github.com/stretchr/testify/require"
)

func deployedDoc(id string) model.ResolvedHelm {
	return model.ResolvedHelm{Kustomize: &model.KustomizeAttribution{DeployedID: id}}
}

// TestKeepUnoverriddenMergesByTheDeployedObject: the sources of an Application
// are merged by the objects as they are deployed, not by the identity findings
// keep across edits of a literal.
func TestKeepUnoverriddenMergesByTheDeployedObject(t *testing.T) {
	a := &applicationSources{later: map[string]map[string]struct{}{}, plain: map[string][]plainSource{}, ids: map[string][]string{}}
	// The later source deploys a generated secret and a deployment that names no
	// namespace, into the Application's destination namespace.
	a.keepUnoverridden([]model.ResolvedHelm{
		deployedDoc("/Secret||creds-aaaaaaaaaa"),
		deployedDoc("apps/Deployment||web"),
	}, "app", "dest")
	kept := a.keepUnoverridden([]model.ResolvedHelm{
		deployedDoc("/Secret||creds-bbbbbbbbbb"),
		deployedDoc("apps/Deployment|dest|web"),
		deployedDoc("apps/Deployment|other|web"),
	}, "app", "dest")
	require.Len(t, kept, 2)
	require.Equal(t, "/Secret||creds-bbbbbbbbbb", kept[0].Kustomize.DeployedID,
		"two secrets of one generated base name, with different content, are two objects")
	require.Equal(t, "apps/Deployment|other|web", kept[1].Kustomize.DeployedID,
		"the earlier deployment in the destination namespace is replaced; one of another namespace is not")
}

// TestRenderRootLabelsAreDistinct: the label of a root is the identity of its
// documents in storage, so no two roots share one.
func TestRenderRootLabelsAreDistinct(t *testing.T) {
	deployed := func(dir, object string, seq int, app string) kustomize.PlannedRoot {
		return kustomize.PlannedRoot{Dir: "/repo/" + dir, Deployed: &kustomize.Deployment{
			Declaration: "/repo/argo/apps.yaml", Object: object, Seq: seq, App: app,
			Edits: kustomize.Edits{NamePrefix: "x-"},
		}}
	}
	plan := []kustomize.PlannedRoot{
		{Dir: "/repo/base"},
		deployed("base", "Application a", 0, "f#a"),
		deployed("base", "Application b", 0, "f#b"),
		deployed("lib", "Application c", 0, "f#c"),
		deployed("lib", "Application c", 1, "f#c"),
	}
	labels := renderRootLabels("/repo", plan)
	seen := map[string]bool{}
	for _, l := range labels {
		require.False(t, seen[l], "label %q repeats", l)
		seen[l] = true
	}
	require.Equal(t, "base", labels[0])
	require.Equal(t, "base (deployed by argo/apps.yaml: Application a)", labels[1])
	require.Equal(t, "lib (deployed by argo/apps.yaml: Application c, source 1)", labels[3])
}
