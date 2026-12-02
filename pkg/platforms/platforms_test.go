package platforms

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDockerComposeIsSupported(t *testing.T) {
	require.Contains(t, Supported, "DockerCompose")
}

func TestNormalizeAndCanonical(t *testing.T) {
	require.Equal(t, "terraform", Normalize("  Terraform "))
	require.Equal(t, "k8s", Normalize("K8S"))
	require.Equal(t, Kubernetes, Canonical("k8s"))
	require.Equal(t, Kubernetes, Canonical(" K8S "))
	require.Equal(t, Terraform, Canonical("Terraform"))
}

func TestSelectSupported(t *testing.T) {
	require.Equal(t, []string{"Kubernetes", "Terraform"}, SelectSupported([]string{"terraform", "KUBERNETES", "unknown"}))
	require.Empty(t, SelectSupported(nil))
}
