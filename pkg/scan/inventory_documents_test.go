/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine/source"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/inventory"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/platforms"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

const inventoryK8sYAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  replicas: 1
---
# the service
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  ports:
    - port: 80
`

const inventoryDockerfile = `FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN go build -o /out/api ./cmd/api

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/api /api
EXPOSE 8080
ENTRYPOINT ["/api"]
`

func documentParams(root string) *Parameters {
	return &Parameters{
		Path:             []string{root},
		RepoPath:         root,
		QueriesPath:      []string{"."},
		PreviewLines:     3,
		Platform:         []string{"Kubernetes", "Dockerfile"},
		ScanID:           "console",
		MaxFileSizeFlag:  100,
		MaxResolverDepth: 15,
		FlagEvaluator:    featureflags.NewLocalEvaluator(),
	}
}

func TestInventoryKubernetesAndDockerfileRows(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"k8s/web.yaml":                         inventoryK8sYAML,
		"charts/api/Chart.yaml":                "apiVersion: v2\nname: api\nversion: 0.1.0\n",
		"charts/api/values.yaml":               "replicas: 2\n",
		"charts/api/templates/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}-{{ .Chart.Name }}\nspec:\n  replicas: {{ .Values.replicas }}\n",
		"services/api/Dockerfile":              inventoryDockerfile,
		// A template rendered by another tool: its name stays as written.
		"dev/manifest.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .ServiceName }}\nspec:\n  replicas: 1\n",
		// A comment after it is not part of the name.
		"dev/worker.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .WorkerName }} # deployment-time name\nspec:\n  replicas: 1\n",
		// A templated name written in a flow mapping, and one over two lines.
		"dev/flow.yaml":      "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: {{ .FlowName }}, namespace: prod}\nspec:\n  replicas: 1\n",
		"dev/multiline.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{\n    .LongName }}\nspec:\n  replicas: 1\n",
		// A resource created with a generated name.
		"k8s/migrate.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n  namespace: shop\nspec:\n  template:\n    spec:\n      restartPolicy: Never\n",
		// A list holds separate objects, each its own resource.
		"k8s/list.yaml": "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: settings\n" +
			"    data:\n      a: \"1\"\n  - apiVersion: v1\n    kind: Service\n    metadata:\n      name: api\n      namespace: shop\n",
		// A typed list gives its members the kind and version they omit.
		"k8s/pods.yaml": "apiVersion: v1\nkind: PodList\nitems:\n  - metadata:\n      name: web\n    spec:\n      containers: []\n",
		// A list in a list holds objects too.
		"k8s/nested.yaml": "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: List\n    items:\n" +
			"      - apiVersion: v1\n        kind: ConfigMap\n        metadata:\n          name: inner\n",
		// A member's templated name is taken as written, as an object's is.
		"k8s/templated-list.yaml": "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n" +
			"    metadata:\n      name: {{ .SettingsName }} # rendered later\n",
	})
	inv := scanInventory(t, documentParams(root))
	rows := rowsByPath(inv)

	require.Equal(t, inventory.Resource{
		ResourceRef:           "k8s/web.yaml|apps/v1/Deployment/shop/web",
		ResourceAddress:       "apps/v1/Deployment/shop/web",
		Platform:              "kubernetes",
		ResourceType:          "Deployment",
		ResourceName:          "web",
		Provider:              "kubernetes",
		CodeLocationFilename:  "k8s/web.yaml",
		CodeLocationLineStart: 1,
		CodeLocationLineEnd:   7,
		Completeness:          inventory.CompletenessComplete,
	}, rows["apps/v1/Deployment/shop/web"])

	service := rows["v1/Service/shop/web"]
	require.Equal(t, lineOf(t, inventoryK8sYAML, "apiVersion: v1"), service.CodeLocationLineStart)
	require.Equal(t, lineOf(t, inventoryK8sYAML, "- port: 80"), service.CodeLocationLineEnd)

	helm, ok := rows["apps/v1/Deployment//api-api"]
	require.True(t, ok, "rows: %v", rows)
	require.Equal(t, inventory.Resource{
		ResourceRef:           "charts/api/templates/deployment.yaml|apps/v1/Deployment//api-api",
		ResourceAddress:       "apps/v1/Deployment//api-api",
		Platform:              "kubernetes",
		ResourceType:          "Deployment",
		ResourceName:          "api-api",
		Provider:              "kubernetes",
		CodeLocationFilename:  "charts/api/templates/deployment.yaml",
		CodeLocationLineStart: 1,
		Completeness:          inventory.CompletenessComplete,
		HelmChartPath:         "charts/api",
		HelmChartName:         "api",
		HelmChartVersion:      "0.1.0",
	}, helm)

	require.Equal(t, inventory.Resource{
		ResourceRef:           "services/api/Dockerfile|Dockerfile",
		ResourceAddress:       "Dockerfile",
		Platform:              "dockerfile",
		ResourceType:          "dockerfile_container",
		ResourceName:          "dockerfile_container",
		CodeLocationFilename:  "services/api/Dockerfile",
		CodeLocationLineStart: 1,
		CodeLocationLineEnd:   lineOf(t, inventoryDockerfile, "ENTRYPOINT"),
		Completeness:          inventory.CompletenessComplete,
	}, rows["Dockerfile"])
	templated := rows["apps/v1/Deployment//{{ .ServiceName }}"]
	require.Equal(t, "{{ .ServiceName }}", templated.ResourceName)
	require.Equal(t, "dev/manifest.yaml", templated.CodeLocationFilename)
	commented, ok := rows["apps/v1/Deployment//{{ .WorkerName }}"]
	require.True(t, ok, "a trailing comment stays out of the name: %v", rows)
	require.Equal(t, "{{ .WorkerName }}", commented.ResourceName)
	flow, ok := rows["apps/v1/Deployment/prod/{{ .FlowName }}"]
	require.True(t, ok, "a flow-style templated name stops at its closing brace: %v", rows)
	require.Equal(t, "{{ .FlowName }}", flow.ResourceName)
	multiline, ok := rows["apps/v1/Deployment//{{\n    .LongName }}"]
	require.True(t, ok, "a multiline templated name is kept whole, as written: %v", rows)
	require.Equal(t, "dev/multiline.yaml", multiline.CodeLocationFilename)
	generated, ok := rows["batch/v1/Job/shop/migrate-"]
	require.True(t, ok, "a generated name gives its prefix: %v", rows)
	require.Equal(t, "migrate-", generated.ResourceName)
	require.Equal(t, 1, generated.CodeLocationLineStart)
	settings, api := rows["v1/ConfigMap//settings"], rows["v1/Service/shop/api"]
	require.Equal(t, "k8s/list.yaml", settings.CodeLocationFilename)
	require.Equal(t, [2]int{4, 9}, [2]int{settings.CodeLocationLineStart, settings.CodeLocationLineEnd})
	require.Equal(t, [2]int{10, 14}, [2]int{api.CodeLocationLineStart, api.CodeLocationLineEnd})
	pod, ok := rows["v1/Pod//web"]
	require.True(t, ok, "a typed list member: %v", rows)
	require.Equal(t, [2]int{4, 7}, [2]int{pod.CodeLocationLineStart, pod.CodeLocationLineEnd})
	inner, ok := rows["v1/ConfigMap//inner"]
	require.True(t, ok, "a member of a nested list: %v", rows)
	require.Equal(t, [2]int{7, 10}, [2]int{inner.CodeLocationLineStart, inner.CodeLocationLineEnd})
	templatedMember, ok := rows["v1/ConfigMap//{{ .SettingsName }}"]
	require.True(t, ok, "a list member with a templated name: %v", rows)
	require.Equal(t, "k8s/templated-list.yaml", templatedMember.CodeLocationFilename)
	require.Len(t, inv.Resources, 14)
	for _, row := range inv.Resources {
		if row.Platform == platforms.Kubernetes {
			require.Equal(t, "kubernetes", row.Provider, row.ResourceRef)
		}
	}
}

func TestInventoryKeepsAFailedChartRender(t *testing.T) {
	// The parent's values make its dependency fail; the dependency's own
	// defaults do not, so the dependency renders on its own.
	root := writeRepo(t, map[string]string{
		"charts/parent/Chart.yaml":             "apiVersion: v2\nname: parent\nversion: 0.1.0\n",
		"charts/parent/values.yaml":            "dep:\n  shared:\n    fail: true\n",
		"charts/parent/charts/dep/Chart.yaml":  "apiVersion: v2\nname: dep\nversion: 0.1.0\n",
		"charts/parent/charts/dep/values.yaml": "shared:\n  fail: false\n",
		"charts/parent/charts/dep/templates/cm.yaml": "{{- if .Values.shared.fail }}{{ fail \"not in this configuration\" }}{{- end }}\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dep-config\ndata:\n  a: b\n",
	})
	params := documentParams(root)
	params.Platform = []string{"Kubernetes"}
	inv := scanInventory(t, params)

	names := make([]string, 0, len(inv.Resources))
	for _, r := range inv.Resources {
		names = append(names, r.ResourceName)
	}
	require.Contains(t, names, "dep-config", "the dependency rendered on its own")
	require.Equal(t, inventory.StatusPartial, inv.Status, "the parent's render failed")
	require.Contains(t, inv.UnresolvedSources, inventory.UnresolvedSource{
		Platform: platforms.Kubernetes, Source: "charts/parent", Reason: inventory.ReasonHelmRenderFailed,
	})
	for _, u := range inv.UnresolvedSources {
		require.NotEqual(t, "charts/parent/charts/dep", u.Source, "the dependency rendered on its own")
	}
}

func TestInventoryDoesNotChangeDocumentFindings(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"k8s/web.yaml":            inventoryK8sYAML,
		"services/api/Dockerfile": inventoryDockerfile,
	})
	without := scanSARIF(t, *documentParams(root))
	with := *documentParams(root)
	with.InventoryPath = filepath.Join(t.TempDir(), "inventory.json")
	require.Equal(t, without, scanSARIF(t, with))
}

const inventoryPlaybook = `- hosts: all
  tasks:
    - name: Install nginx
      ansible.builtin.apt:
        name: nginx
    - block:
        - name: Start nginx
          ansible.builtin.service:
            name: nginx
  handlers:
    - name: restart nginx
      ansible.builtin.service:
        name: nginx
        state: restarted
- hosts: db
  tasks:
    - ansible.builtin.ping:
`

func TestInventoryKeyedRows(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"cfn/stack.yaml": "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  LogsBucket:\n    Type: AWS::S3::Bucket\n" +
			"    Properties:\n      BucketName: acme-logs\n\n  Queue:\n    Type: AWS::SQS::Queue\n" +
			// A section after the collection is not part of its last entry.
			"Parameters:\n  Env:\n    Type: String\n    Default: prod\n",
		"docker-compose.yml": "services:\n  web:\n    image: nginx:1.27\n  db:\n    image: postgres:16\n",
		// Services merged in from an anchor, one named like parser metadata.
		"merged/docker-compose.yml": "x-services: &services\n  _parsed_expressions_web:\n    image: nginx:1.27\n  regular:\n    image: alpine:3\n" +
			"services:\n  <<: *services\n",
		".github/workflows/ci.yml": "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n" +
			"  _lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.sha }}\n" +
			"  _dd_build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n" +
			"  _parsed_expressions_release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make release\n",
		"site.yml": inventoryPlaybook,
		"roles/web/tasks/main.yml": "- name: Copy config\n  ansible.builtin.copy:\n    src: a\n    dest: b\n" +
			"- name: Copy by action\n  action: ansible.builtin.copy src=a dest=b\n" +
			"- name: Echo locally\n  local_action: ansible.builtin.command echo hello\n" +
			"- name: Copy by mapping\n  action:\n    module: ansible.builtin.copy\n    src: a\n" +
			// become_exe is a keyword, sorted before the module.
			"- name: Escalate\n  become_exe: /usr/bin/sudo\n  shell: echo example\n" +
			"- name: Escalate fully\n  become_exe: /usr/bin/sudo\n  ansible.builtin.shell: echo example\n",
		// A list the scanner reads as Ansible tasks, outside any tasks
		// directory: not a task file.
		"data/cities.yml": "- name: Paris\n  country: FR\n- name: Madrid\n  country: ES\n",
	})
	params := documentParams(root)
	params.Platform = []string{"CloudFormation", "DockerCompose", "CICD", "Ansible"}
	inv := scanInventory(t, params)

	type want struct {
		ref, typ, name string
		start, end     int
	}
	got := make(map[string]want, len(inv.Resources))
	for _, r := range inv.Resources {
		got[r.ResourceRef] = want{r.ResourceRef, r.ResourceType, r.ResourceName, r.CodeLocationLineStart, r.CodeLocationLineEnd}
	}
	for _, w := range []want{
		{"cfn/stack.yaml|LogsBucket", "AWS::S3::Bucket", "acme-logs", 3, 6},
		{"cfn/stack.yaml|Queue", "AWS::SQS::Queue", "Queue", 8, 9},
		{"docker-compose.yml|services.web", "docker_compose_service", "web", 2, 3},
		{"docker-compose.yml|services.db", "docker_compose_service", "db", 4, 5},
		// The file spells the merge, not the services: they are at the collection.
		{"merged/docker-compose.yml|services._parsed_expressions_web", "docker_compose_service", "_parsed_expressions_web", 6, 0},
		{"merged/docker-compose.yml|services.regular", "docker_compose_service", "regular", 6, 0},
		{".github/workflows/ci.yml|jobs.build", "github_job", "build", 3, 6},
		{".github/workflows/ci.yml|jobs.test", "github_job", "test", 7, 10},
		// A job ID can start with an underscore, even like a scanner key.
		{".github/workflows/ci.yml|jobs._lint", "github_job", "_lint", 11, 14},
		{".github/workflows/ci.yml|jobs._dd_build", "github_job", "_dd_build", 15, 18},
		{".github/workflows/ci.yml|jobs._parsed_expressions_release", "github_job", "_parsed_expressions_release", 19, 22},
		{"site.yml|plays[0].tasks[0]", "apt", "Install nginx", 3, 5},
		{"site.yml|plays[0].tasks[1].block[0]", "service", "Start nginx", 7, 9},
		{"site.yml|plays[0].handlers[0]", "service", "restart nginx", 11, 14},
		{"site.yml|plays[1].tasks[0]", "ping", "ansible.builtin.ping", 17, 17},
		{"roles/web/tasks/main.yml|tasks[0]", "copy", "Copy config", 1, 4},
		// The module an action or local_action names, not the keyword.
		{"roles/web/tasks/main.yml|tasks[1]", "copy", "Copy by action", 5, 6},
		{"roles/web/tasks/main.yml|tasks[2]", "command", "Echo locally", 7, 8},
		{"roles/web/tasks/main.yml|tasks[3]", "copy", "Copy by mapping", 9, 12},
		{"roles/web/tasks/main.yml|tasks[4]", "shell", "Escalate", 13, 15},
		{"roles/web/tasks/main.yml|tasks[5]", "shell", "Escalate fully", 16, 18},
	} {
		require.Equal(t, w, got[w.ref], w.ref)
	}
	require.Len(t, inv.Resources, 21)
	require.Contains(t, inv.Files, inventory.File{Path: "data/cities.yml", Platform: "ansible", Status: inventory.FileScanned},
		"the list is scanned as Ansible, yet gives no row")
	for _, r := range inv.Resources {
		switch r.Platform {
		case platforms.CloudFormation:
			require.Equal(t, "aws", r.Provider)
		case platforms.CICD:
			require.Equal(t, "github", r.Provider)
		default:
			require.Empty(t, r.Provider)
		}
	}
}

func TestInventoryAnsibleModuleVocabulary(t *testing.T) {
	const library = `package generic.ansible

modules := {
  "s3_bucket": {"variants": {"s3_bucket", "amazon.aws.s3_bucket"}},
  "autoscaling_group": {"variants": {"autoscaling_group", "ec2_asg", "community.aws.ec2_asg"}},
  "aks": {"variants": {"aks", "azure.azcollection.aks"}},
  "gcp_compute_network": {"variants": {"gcp_compute_network", "google.cloud.gcp_compute_network"}},
  "copy": {"variants": {"copy", "ansible.builtin.copy"}},
  "z_shared": {"variants": {"shared", "google.cloud.shared"}},
  "a_shared": {"variants": {"shared", "google.cloud.shared", "azure.azcollection.shared"}},
}
`
	type vocabulary struct{ resourceType, provider string }
	tests := []struct {
		module           string
		loaded, fallback vocabulary
	}{
		{"amazon.aws.s3_bucket", vocabulary{"s3_bucket", "aws"}, vocabulary{"s3_bucket", "aws"}},
		{"s3_bucket", vocabulary{"s3_bucket", "aws"}, vocabulary{"s3_bucket", ""}},
		{"community.aws.ec2_asg", vocabulary{"autoscaling_group", "aws"}, vocabulary{"ec2_asg", "aws"}},
		{"ec2_asg", vocabulary{"autoscaling_group", "aws"}, vocabulary{"ec2_asg", ""}},
		{"aks", vocabulary{"aks", "azure"}, vocabulary{"aks", ""}},
		{"gcp_compute_network", vocabulary{"gcp_compute_network", "gcp"}, vocabulary{"gcp_compute_network", ""}},
		{"ansible.builtin.copy", vocabulary{"copy", ""}, vocabulary{"copy", ""}},
		{"google.cloud.unlisted", vocabulary{"unlisted", "gcp"}, vocabulary{"unlisted", "gcp"}},
		{"other.collection.s3_bucket", vocabulary{"s3_bucket", ""}, vocabulary{"s3_bucket", ""}},
		{"shared", vocabulary{"a_shared", "azure"}, vocabulary{"shared", ""}},
		{"google.cloud.shared", vocabulary{"a_shared", "azure"}, vocabulary{"shared", "gcp"}},
	}
	for _, loadLibrary := range []bool{true, false} {
		t.Run(fmt.Sprint(loadLibrary), func(t *testing.T) {
			tasks := ""
			for _, test := range tests {
				tasks += fmt.Sprintf("- name: %s\n  %s: {}\n", test.module, test.module)
			}
			root := writeRepo(t, map[string]string{"roles/web/tasks/main.yml": tasks})
			params := documentParams(root)
			params.Platform = []string{"Ansible"}
			queries := &stubQuerySource{libraries: map[string]source.RegoLibraries{
				"ansible": {LibraryCode: library, LibraryInputData: "{}"},
			}}
			if loadLibrary {
				queries.queries = []model.QueryMetadata{syntheticQuery("test-ansible-library", "ansible", "Ansible", `
	i := 0
	input.document[i].never_present
	typ := "test"
	name := "test"
	key := "test"`)}
			} else {
				queries.libraryErrors = map[string]error{"ansible": errors.New("Ansible library unavailable")}
			}
			inv := scanInventoryWithSource(t, params, queries)
			rows := rowsByPath(inv)
			require.Len(t, rows, len(tests))
			for i, test := range tests {
				want := test.fallback
				if loadLibrary {
					want = test.loaded
				}
				row := rows[fmt.Sprintf("tasks[%d]", i)]
				require.Equal(t, test.module, row.ResourceName)
				require.Equal(t, want, vocabulary{row.ResourceType, row.Provider}, test.module)
			}
		})
	}
}

func TestInventoryAnsibleCatalogueContract(t *testing.T) {
	// Snapshot of the publicly served Ansible library from rules commit 3d798538.
	library, err := os.ReadFile(filepath.Join("testdata", "ansible.rego"))
	require.NoError(t, err)

	const tasks = `- name: Auto Scaling group
  ec2_asg: {}
- name: S3 bucket
  amazon.aws.s3_bucket: {}
- name: Storage account
  azure_rm_storageaccount: {}
- name: Compute disk
  gcp_compute_disk: {}
`
	root := writeRepo(t, map[string]string{
		"roles/example/tasks/main.yml": tasks,
		"main.tf":                      "resource \"aws_s3_bucket\" \"example\" {}\n",
	})
	ansibleRule := syntheticQuery("test-ansible-catalogue", "ansible", "Ansible", `
	i := 0
	input.document[i].never_present
	typ := "test"
	name := "test"
	key := "test"`)
	want := map[string][2]string{
		"tasks[0]": {"autoscaling_group", "aws"},
		"tasks[1]": {"s3_bucket", "aws"},
		"tasks[2]": {"azure_rm_storageaccount", "azure"},
		"tasks[3]": {"gcp_compute_disk", "gcp"},
	}
	for _, selection := range []struct {
		name  string
		rules []model.QueryMetadata
	}{
		{"ansible_and_terraform", []model.QueryMetadata{ansibleRule, inventoryTestQuery}},
		{"terraform_only", []model.QueryMetadata{inventoryTestQuery}},
	} {
		t.Run(selection.name, func(t *testing.T) {
			params := documentParams(root)
			params.Platform = []string{"Ansible", "Terraform"}
			queries := &stubQuerySource{
				queries: selection.rules,
				libraries: map[string]source.RegoLibraries{
					"ansible": {LibraryCode: string(library), LibraryInputData: "{}"},
				},
			}
			inv := scanInventoryWithSource(t, params, queries)
			got := make(map[string][2]string)
			for _, row := range inv.Resources {
				if row.Platform == platforms.Ansible {
					got[row.ResourceAddress] = [2]string{row.ResourceType, row.Provider}
				}
			}
			require.Equal(t, want, got)
		})
	}
}

func TestInventoryGitLabDeclaredJobs(t *testing.T) {
	for _, malformed := range []string{"build:\n\tscript: echo invalid\n", "valid: {script: echo ok}\n---\nbroken: [\n"} {
		t.Run(malformed, func(t *testing.T) {
			root := writeRepo(t, map[string]string{
				"tmpl/.gitlab-ci.yml":     malformed,
				".gitlab-ci.yml":          "{}\n---\ninclude: missing.yml\n.base: {script: echo base}\nbuild: {extends: .base}\nid: {script: echo id}\nfile: {script: echo file}\n_dd_lines: {}\n",
				"ci/.gitlab-ci.yaml":      "deploy: {trigger: other/project}\n",
				".gitlab/ci/fragment.yml": "fragment: {script: echo fragment}\n",
				"pipeline.yml":            "custom: {script: echo custom}\n",
			})
			for _, explicit := range []bool{false, true} {
				t.Run(fmt.Sprint(explicit), func(t *testing.T) {
					params := documentParams(root)
					params.Platform = []string{"CICD"}
					if explicit {
						params.Path = []string{filepath.Join(root, ".gitlab-ci.yml"), filepath.Join(root, "ci/.gitlab-ci.yaml")}
					}
					inv := scanInventory(t, params)
					require.Len(t, inv.Resources, 5)
					if explicit {
						require.Equal(t, inventory.StatusComplete, inv.Status)
					} else {
						require.Equal(t, inventory.StatusPartial, inv.Status)
						require.Equal(t, 1, inv.Stats.FilesFailed)
						require.Contains(t, inv.Files, inventory.File{
							Platform: platforms.CICD, Path: "tmpl/.gitlab-ci.yml", Status: inventory.FileFailed, Reason: inventory.ReasonParseError,
						})
					}
					for _, row := range inv.Resources {
						require.Equal(t, "gitlab_ci_job", row.ResourceType)
						require.Equal(t, "gitlab", row.Provider)
						require.Equal(t, "cicd", row.Platform)
						require.Greater(t, row.CodeLocationLineStart, 0)
						require.Equal(t, row.CodeLocationLineStart, row.CodeLocationLineEnd)
					}
				})
			}
		})
	}
}

func TestInventoryGitLabDeclaredJobsInHelmChart(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"chart/Chart.yaml":                  "apiVersion: v2\nname: pipeline\nversion: 0.1.0\n",
		"chart/templates/ci/.gitlab-ci.yml": "build:\n  script: echo build\n",
		"chart/templates/pod.yaml":          "apiVersion: v1\nkind: Pod\nmetadata:\n  name: worker\n",
	})
	for _, enabled := range [][]string{{"CICD"}, {"CICD", "Kubernetes"}, {"Kubernetes", "CICD"}, {""}} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			params := documentParams(root)
			params.Platform = enabled
			inv := scanInventory(t, params)

			require.Equal(t, inventory.StatusComplete, inv.Status)
			require.Len(t, inv.Resources, 2)
			var jobs, pods int
			for _, row := range inv.Resources {
				switch row.ResourceType {
				case "gitlab_ci_job":
					jobs++
					require.Equal(t, "build", row.ResourceName)
					require.Equal(t, "build", row.ResourceAddress)
					require.Equal(t, "cicd", row.Platform)
					require.Equal(t, "chart/templates/ci/.gitlab-ci.yml", row.CodeLocationFilename)
				case "Pod":
					pods++
					require.Equal(t, "worker", row.ResourceName)
					require.Equal(t, "kubernetes", row.Platform)
					require.Equal(t, "chart/templates/pod.yaml", row.CodeLocationFilename)
				default:
					t.Fatalf("unexpected resource: %+v", row)
				}
			}
			require.Equal(t, 1, jobs)
			require.Equal(t, 1, pods)
		})
	}
}

func TestInventoryActionNamesPreservePlatforms(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"k8s/action.yaml":                  "apiVersion: v1\nkind: Pod\nmetadata: {name: action}\nspec: {containers: []}\n",
		"k8s/pod.yaml":                     "apiVersion: v1\nkind: Pod\nmetadata: {name: pod}\nspec: {containers: []}\n",
		"roles/web/tasks/action.yml":       "- name: deploy\n  debug: {msg: hello}\n",
		"charts/app/Chart.yaml":            "apiVersion: v2\nname: app\nversion: 0.1.0\n",
		"charts/app/values.yaml":           "replicas: 2\n",
		"charts/app/templates/action.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: chart-app}\nspec: {replicas: {{ .Values.replicas }}}\n",
	})
	for _, enabled := range [][]string{{"Kubernetes", "Ansible"}, {"Kubernetes", "Ansible", "CICD"}, {""}} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			params := documentParams(root)
			params.Platform = enabled
			inv := scanInventory(t, params)
			require.Equal(t, inventory.StatusComplete, inv.Status)
			var files []string
			for _, row := range inv.Resources {
				files = append(files, row.CodeLocationFilename)
				if row.CodeLocationFilename == "roles/web/tasks/action.yml" {
					require.Equal(t, "ansible", row.Platform)
				} else {
					require.Equal(t, "kubernetes", row.Platform)
				}
			}
			require.ElementsMatch(t, []string{"k8s/action.yaml", "k8s/pod.yaml", "roles/web/tasks/action.yml", "charts/app/templates/action.yaml"}, files)
		})
	}
}

func TestInventoryAzureDeclarations(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"azure-pipelines.yml":                   "stages: [{stage: Build, jobs: [{job: same}, {deployment: same}]}]\n---\njobs: [{job: same}]\n---\njobs: [{job: same}]\n",
		"ci/azure-pipelines.yaml":               "jobs: [{job: same}, {job: same}, {job: '${{ parameters.name }}'}]\n",
		".github/azure-pipelines.yml":           "jobs: [{job: excluded}]\n",
		".github/workflows/azure-pipelines.yml": "on: push\njobs: {github: {runs-on: ubuntu-latest}}\n",
		".gitlab-ci.yml":                        "gitlab: {script: echo ok}\n",
	})
	params := documentParams(root)
	params.Platform = []string{"CICD"}
	inv := scanInventory(t, params)
	require.Equal(t, inventory.StatusComplete, inv.Status)
	require.Len(t, inv.Resources, 10)
	data, err := json.Marshal(inv)
	require.NoError(t, err)
	validation, err := gojsonschema.Validate(gojsonschema.NewBytesLoader(inventory.Schema), gojsonschema.NewBytesLoader(data))
	require.NoError(t, err)
	require.Truef(t, validation.Valid(), "schema errors: %v", validation.Errors())
	refs := map[string]bool{}
	for _, row := range inv.Resources {
		require.False(t, refs[row.ResourceRef])
		refs[row.ResourceRef] = true
		require.Equal(t, inventory.CompletenessComplete, row.Completeness)
	}
	for _, ref := range []string{
		"azure-pipelines.yml|stages[0]", "azure-pipelines.yml|stages[0].jobs[0]", "azure-pipelines.yml|stages[0].jobs[1]", "azure-pipelines.yml|jobs[0]", "azure-pipelines.yml|jobs[0]#2",
		"ci/azure-pipelines.yaml|jobs[0]", "ci/azure-pipelines.yaml|jobs[1]", "ci/azure-pipelines.yaml|jobs[2]",
		".github/workflows/azure-pipelines.yml|jobs.github", ".gitlab-ci.yml|gitlab",
	} {
		require.True(t, refs[ref], ref)
	}
	againParams := documentParams(root)
	againParams.Platform = []string{"CICD"}
	again := scanInventory(t, againParams)
	require.Equal(t, inv.Resources, again.Resources)
}
