package helm

import (
	"context"
	"fmt"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
)

// defaultInflationNamespace is the namespace `helm template` renders in when
// none is given.
const defaultInflationNamespace = "default"

// Inflation holds what a Kustomize helmCharts entry sets on the render of a
// chart: the release it is rendered as and the values it is given.
type Inflation struct {
	// ReleaseName is .Release.Name; the chart's name when empty.
	ReleaseName string
	// Namespace is .Release.Namespace; "default" when empty.
	Namespace string
	// Values are laid over the chart's own values.yaml, as `helm template -f`.
	Values map[string]interface{}
	// KubeVersion and APIVersions are .Capabilities, when set.
	KubeVersion string
	APIVersions []string
	// IncludeCRDs adds the chart's crds/ files, as `--include-crds`.
	IncludeCRDs bool
	// SkipHooks leaves the hooks out, as `--no-hooks`.
	SkipHooks bool
}

// keepsHooks reports whether the manifest holds the chart's hooks: always for a
// scan, unless the entry skips them.
func (in *Inflation) keepsHooks() bool { return in == nil || !in.SkipHooks }

// configure sets the release of client from the entry, and checks what
// `helm template` checks before it renders: that each dependency the chart
// declares is in charts/.
func (in *Inflation) configure(client *action.Install, ch *chart.Chart) error {
	if in.ReleaseName != "" {
		client.ReleaseName = in.ReleaseName
	}
	client.Namespace = defaultInflationNamespace
	if in.Namespace != "" {
		client.Namespace = in.Namespace
	}
	if len(in.APIVersions) > 0 {
		client.APIVersions = chartutil.VersionSet(in.APIVersions)
	}
	client.IncludeCRDs = in.IncludeCRDs
	// A values schema may $ref a document at a URL or outside the scan: it is
	// not validated, so the render stays offline and confined.
	client.SkipSchemaValidation = true
	return action.CheckDependencies(ch, ch.Metadata.Dependencies)
}

// Inflate renders the chart in chartDir as `helm template` does for a Kustomize
// helmCharts entry and returns its manifest. It runs in process: no helm binary
// is executed and nothing is pulled, so a chart that is not on disk, with its
// dependencies under charts/, fails. The manifest carries no scanner markers.
func (r *Resolver) Inflate(ctx context.Context, chartDir string, in *Inflation) (manifest []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			manifest, err = nil, fmt.Errorf("panic during inflation of %s: %v", chartDir, p)
		}
	}()
	//nolint:dogsled // the other results serve the scan's line mapping
	rel, _, _, _, _, err := runInstall(ctx, chartDir, r.filesystem(), nil, false,
		newClient(ctx), nil, &invocationMarks{none: true}, in)
	if err != nil {
		return nil, err
	}
	return []byte(rel.Manifest), nil
}
