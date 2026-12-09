package helm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestApplyDeterministicSubstitutions(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		contains string // substring that must appear in output
		absent   string // substring that must NOT appear in output (optional)
		match    string
	}{
		{
			name:   "randAlphaNum replaced with ddscan stub",
			input:  "name: {{ randAlphaNum 8 | lower }}\n",
			match:  `"[a-z0-9]{8}"`,
			absent: "randAlphaNum",
		},
		{
			name:   "randAlpha replaced with ddscan stub",
			input:  "name: {{ randAlpha 5 }}\n",
			match:  `"[a-z]{5}"`,
			absent: "randAlpha",
		},
		{
			name:   "randAscii replaced with ddscan stub",
			input:  "apiVersion: v1\nname: {{ randAscii 6 }}\n",
			match:  `"[a-z0-9]{6}"`,
			absent: "randAscii",
		},
		{
			name:   "randNumeric replaced with digit-only stub",
			input:  "port-seed: {{ randNumeric 4 }}\n",
			match:  `"[0-9]{4}"`,
			absent: "randNumeric",
		},
		{
			name:   "uuidv4 replaced with UUID-shaped stub",
			input:  "scan-id: {{ uuidv4 }}\n",
			match:  `"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"`,
			absent: "uuidv4",
		},
		{
			name:     "now replaced with static toDate call",
			input:    "created: {{ now | htmlDate }}\n",
			contains: `(toDate "2006-01-02" "2000-01-01")`,
			absent:   "now",
		},
		{
			name:     "$now variable should NOT be substituted",
			input:    "name: {{ $now }}\n",
			contains: "$now",
			absent:   "$(toDate",
		},
		{
			name:     ".Values.now field should NOT be substituted",
			input:    "value: {{ .Values.now }}\n",
			contains: ".Values.now",
			absent:   "toDate",
		},
		{
			name:     "no match leaves template unchanged",
			input:    "name: {{ .Values.myName }}\nport: 80\n",
			contains: "name: {{ .Values.myName }}\nport: 80\n",
		},
		{
			name:     "randAlphaNum outside action block",
			input:    "data:\n  script: randAlphaNum 8\n",
			contains: "randAlphaNum 8",
			absent:   "ddscan",
		},
		{
			name:     "large literal uses the bounded legacy stub",
			input:    "name: {{ randAlphaNum 1000000000 }}\n",
			contains: `"ddscan0001"`,
			absent:   "randAlphaNum",
		},
		{
			name:     "uuidv4 as template-include string arg",
			input:    `{{ include "uuidv4" . }}`,
			contains: `"uuidv4"`,
			absent:   "00000000",
		},
		{
			name:     "now inside quoted string in action — not substituted",
			input:    "name: {{ required \"set this now\" .Values.foo }}\n",
			contains: "set this now",
			absent:   "toDate",
		},
		{
			name:     "randAlphaNum inside quoted string in action — not substituted",
			input:    "x: {{ printf \"prefix randAlphaNum 8\" }}\n",
			contains: "prefix randAlphaNum 8",
			absent:   "ddscan",
		},
		// Variable-argument forms.
		{
			name:     "randAlphaNum with .Values arg replaced",
			input:    "name: {{ randAlphaNum .Values.suffixLen }}\n",
			contains: `"ddscan0001"`,
			absent:   "randAlphaNum",
		},
		{
			name:     "randAlphaNum with $var arg replaced",
			input:    "{{ $len := 8 }}name: {{ randAlphaNum $len }}\n",
			contains: `"ddscan0001"`,
			absent:   "randAlphaNum",
		},
		// randBytes.
		{
			name:   "randBytes with literal arg replaced",
			input:  "token: {{ randBytes 16 }}\n",
			match:  `"[a-zA-Z0-9+/]{22}=="`,
			absent: "randBytes",
		},
		{
			name:     "randBytes with .Values arg replaced",
			input:    "token: {{ randBytes .Values.len }}\n",
			contains: `"ddscan0001"`,
			absent:   "randBytes",
		},
		// A "}}" inside a string literal does not end the action, so what follows it is still code.
		{
			name:   "call after a quoted action delimiter is substituted",
			input:  "name: {{ printf \"}}\" (randAlphaNum 8) }}\n",
			match:  `"[a-z0-9]{8}"`,
			absent: "randAlphaNum",
		},
		{
			name:     "call inside a literal holding an action delimiter is kept",
			input:    "name: {{ printf \"}} randAlphaNum 8\" }}\n",
			contains: "randAlphaNum 8",
			absent:   "ddscan",
		},
		// Helm template comments — must not be modified.
		{
			name:     "Helm comment block not substituted",
			input:    "{{/* randAlphaNum 8 is documented here */}}\nname: {{ .Values.name }}\n",
			contains: "randAlphaNum 8 is documented here",
			absent:   "ddscan",
		},
		{
			name:     "Helm comment block with trim markers not substituted",
			input:    "{{- /* randBytes 16 */ -}}\nname: {{ .Values.name }}\n",
			contains: "randBytes 16",
			absent:   "ddscan",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := string(applyDeterministicSubstitutions([]byte(tt.input), "chart/templates/test.yaml"))
			require.Contains(t, out, tt.contains)
			if tt.match != "" {
				require.Regexp(t, tt.match, out)
			}
			if tt.absent != "" {
				require.NotContains(t, out, tt.absent)
			}
		})
	}
}

func TestApplyDeterministicSubstitutionsPreservesUnsupportedAndMultilineCalls(t *testing.T) {
	const source = `{{ $values := .Values }}
template: {{ tpl "{{ randAlphaNum 12 }}" . }}
piped: {{ 5 | randAlphaNum }}
nested: {{ randAlphaNum (add 1 2) }}
extra: {{ randAlphaNum 4 5 }}
hyphenated: {{- randAlphaNum
    5 -}}
variable-field: {{ $values.now }}
inline: {{ printf "prefix-%s-%s" (randAlphaNum 8) (randAlphaNum 8) }}
`
	out := string(applyDeterministicSubstitutions([]byte(source), "chart/templates/test.yaml"))
	for _, keep := range []string{`tpl "{{ randAlphaNum 12 }}" .`, "5 | randAlphaNum",
		"randAlphaNum (add 1 2)", "randAlphaNum 4 5", "$values.now"} {
		require.Contains(t, out, keep)
	}
	require.Equal(t, bytes.Count([]byte(source), []byte("\n")), bytes.Count([]byte(out), []byte("\n")))
	require.Regexp(t, `{{- "[a-z0-9]{5}"\s+-}}`, out)
	require.Regexp(t, `"prefix-%s-%s" \("[a-z0-9]{8}"\) \("[a-z0-9]{8}"\)`, out)
}

func TestHelm_DeterministicRendering(t *testing.T) {
	res := &Resolver{}
	ctx := context.Background()

	fixturePath := filepath.FromSlash("../../../test/fixtures/test_helm_nondeterministic")

	first, err := res.Resolve(ctx, fixturePath)
	require.NoError(t, err)
	require.NotEmpty(t, first.File, "first render must produce at least one file")

	for run := 2; run <= 3; run++ {
		got, err := res.Resolve(ctx, fixturePath)
		require.NoError(t, err)
		require.Equal(t, first.File, got.File, "helm rendering must be deterministic")
	}
}

func TestHelm_DeterministicSubchartChecksum(t *testing.T) {
	const configMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Chart.Name }}
data:
  setting: enabled
`
	files := map[string][]byte{
		"app/Chart.yaml":              []byte("apiVersion: v2\nname: app\nversion: 1.0.0\n"),
		"app/charts/group/Chart.yaml": []byte("apiVersion: v2\nname: group\nversion: 1.0.0\n"),
	}
	for _, name := range []string{"alpha", "beta", "gamma"} {
		dir := "app/charts/group/charts/" + name
		files[dir+"/Chart.yaml"] = []byte("apiVersion: v2\nname: " + name + "\nversion: 1.0.0\n")
		files[dir+"/templates/configmap.yaml"] = []byte(configMap)
	}
	files["app/charts/group/charts/alpha/templates/pod.yaml"] = []byte(`apiVersion: v1
kind: Pod
metadata:
  name: checksum
  annotations:
    checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
spec:
  containers:
    - name: app
      image: busybox
`)

	resolver := NewResolver(vfs.NewMemFS(files))
	ctx := context.Background()
	first, err := resolver.Resolve(ctx, "app")
	require.NoError(t, err)
	require.Len(t, first.File, 4)
	var pod []byte
	for _, file := range first.File {
		if filepath.Base(file.FileName) == "pod.yaml" {
			pod = file.Content
		}
	}
	require.Regexp(t, `checksum/config: [0-9a-f]{64}`, string(pod))

	for run := 2; run <= 20; run++ {
		got, err := resolver.Resolve(ctx, "app")
		require.NoError(t, err)
		require.Equal(t, first.File, got.File, "render %d", run)
	}
}

func TestHelmDeterministicCertificates(t *testing.T) {
	const template = `{{ $ca := genCA "issuer" 365 }}
{{ $key := genPrivateKey "ecdsa" }}
{{ $provided := genCAWithKey "provided" 365 $key }}
{{ $signed := genSignedCert "leaf" nil (list "leaf.example") 365 $ca }}
{{ $other := genSignedCert "leaf" nil nil 365 $provided }}
{{ $self := genSelfSignedCert "self" nil nil 365 }}
apiVersion: v1
kind: Secret
metadata:
  name: tls
  annotations:
    "helm.sh/hook": pre-install
stringData:
  root: {{ $ca.Cert | quote }}
  provided: {{ $provided.Cert | quote }}
  provided-key: {{ $provided.Key | quote }}
  leaf: {{ $signed.Cert | quote }}
  leaf-key: {{ $signed.Key | quote }}
  other: {{ $other.Cert | quote }}
  self: {{ $self.Cert | quote }}
  self-key: {{ $self.Key | quote }}
`
	resolver := deterministicTestChart(template)
	var rendered []byte
	for range 3 {
		result, err := resolver.Resolve(context.Background(), "app")
		require.NoError(t, err)
		require.Len(t, result.File, 1)
		if rendered != nil {
			require.Equal(t, rendered, result.File[0].Content)
		}
		rendered = result.File[0].Content
	}
	var secret struct {
		Data map[string]string `yaml:"stringData"`
	}
	require.NoError(t, yaml.Unmarshal(rendered, &secret))
	cert := func(name string) *x509.Certificate {
		block, _ := pem.Decode([]byte(secret.Data[name]))
		require.NotNil(t, block)
		parsed, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return parsed
	}
	root := cert("root")
	caKey, ok := root.PublicKey.(*rsa.PublicKey)
	require.True(t, ok)
	require.Equal(t, 2048, caKey.N.BitLen())
	provided := cert("provided")
	providedKey, ok := provided.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	require.Equal(t, 256, providedKey.Params().BitSize)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	roots.AddCert(provided)
	for _, name := range []string{"leaf", "other"} {
		_, err := cert(name).Verify(x509.VerifyOptions{Roots: roots})
		require.NoError(t, err)
	}
	self := cert("self")
	require.NoError(t, self.CheckSignature(self.SignatureAlgorithm, self.RawTBSCertificate, self.Signature))
	for _, name := range []string{"leaf", "provided", "self"} {
		_, err := tls.X509KeyPair([]byte(secret.Data[name]), []byte(secret.Data[name+"-key"]))
		require.NoError(t, err)
	}
}

func TestHelmRetriesOriginalTemplatesAfterSubstitutionFailure(t *testing.T) {
	// Only the scanner's substituted key hits this branch.
	placeholderHash := sha256.Sum256([]byte(placeholderMaterial["key-ed25519"]))
	template := fmt.Sprintf(`{{- if eq (sha256sum (genPrivateKey "ed25519")) "%x" -}}
{{- fail "scanner placeholder rejected" -}}
{{- end -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: recovered
`, placeholderHash)
	var logs bytes.Buffer
	ctx := zerolog.New(&logs).WithContext(context.Background())
	result, err := deterministicTestChart(template).Resolve(ctx, "app")
	require.NoError(t, err)
	require.Len(t, result.File, 1)
	require.Contains(t, string(result.File[0].Content), "name: recovered")
	require.Contains(t, logs.String(), "again with its original templates")
}

func deterministicTestChart(template string) *Resolver {
	return NewResolver(vfs.NewMemFS(map[string][]byte{
		"app/Chart.yaml":              []byte("apiVersion: v2\nname: app\nversion: 1.0.0\n"),
		"app/templates/resource.yaml": []byte(template),
	}))
}

func TestHelmDeterministicPasswordHash(t *testing.T) {
	const source = `{{ $password := "public test input" }}
apiVersion: v1
kind: Secret
metadata:
  name: hash-placeholder
stringData:
  hash: {{ bcrypt $password | quote }}
  login: {{ htpasswd "example" $password | quote }}
`
	resolver := deterministicTestChart(source)
	for range 3 {
		result, err := resolver.Resolve(context.Background(), "app")
		require.NoError(t, err)
		require.Len(t, result.File, 1)
		content := string(result.File[0].Content)
		require.Contains(t, content, "hash: "+fmt.Sprintf("%q", placeholderPasswordHash))
		require.Contains(t, content, "login: "+fmt.Sprintf("%q", "example:"+placeholderPasswordHash))
	}
}
