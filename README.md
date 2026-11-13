# Datadog IaC Scanner

This repository contains the source code of the Datadog IaC Scanner.

The scanner finds security vulnerabilities, compliance issues, and infrastructure misconfigurations early in the development cycle of your infrastructure-as-code. It produces standard [SARIF](https://sarifweb.azurewebsites.net/) output that can be integrated with Datadog or any other tool that consumes SARIF.

This project was forked from [Checkmarx KICS](https://github.com/Checkmarx/kics).

## Getting started

1. [Download](#installation) or [build](#building-from-source) the binary.
2. Add a [configuration](#configuring-the-scan) file to your repository (optional).
3. [Run](#usage) the scanner.

### Installation

Visit the [releases](https://github.com/DataDog/datadog-iac-scanner/releases) page and download the binary archive for your operating system and architecture.

* For Linux, choose the latest `datadog-iac-scanner_linux_amd64.tar.gz` (x86_64) or `datadog-iac-scanner_linux_arm64.tar.gz` (ARM64) file.
* For macOS, choose the latest `datadog-iac-scanner_darwin_amd64.tar.gz` (Intel) or `datadog-iac-scanner_darwin_arm64.tar.gz` (Apple Silicon) file.
* For Windows, choose the latest `datadog-iac-scanner_windows_amd64.zip` file.

### Building from source

Clone the repository or download a source code archive from the [releases](https://github.com/DataDog/datadog-iac-scanner/releases) page, then run:

```bash
make build
```

The binary will be available at `bin/datadog-iac-scanner`.

### Usage

Scan the directory `REPODIR` and write SARIF output to `OUTPUTDIR`:

```bash
datadog-iac-scanner scan -p REPODIR -o OUTPUTDIR
```

`REPODIR` must be within a Git repository. You can also specify file names, or multiple directories and files, as long as they all reside in the same Git repository:

```
datadog-iac-scanner scan -p REPODIR/file1.yaml -p REPODIR/otherdir/file2.yaml -p REPODIR/anotherdir -o OUTPUTDIR
```

You can also use commas instead of repeating the `-p` flag:

```bash
datadog-iac-scanner scan -p REPODIR/file1.yaml,REPODIR/otherdir/file2.yaml,REPODIR/anotherdir -o OUTPUTDIR
```

By default, the output file is named `datadog-iac-scanner-result.sarif`. Use `--output-name` to specify a different name:

```bash
datadog-iac-scanner scan -p REPODIR -o OUTPUTDIR --output-name OUTPUTFILE.sarif
```

You can run the scanner using your own local rules, written in the QUERYDIR directory, with the -q flag:

```bash
datadog-iac-scanner scan -p REPODIR -o OUTPUTDIR -q QUERYDIR
```

The rule directories in the QUERYDIR directory must contain a 'query.rego' and a 'metadata.json' file. You can also specify multiple paths:

```bash
datadog-iac-scanner scan -p REPODIR -o OUTPUTDIR -q QUERYDIR1 -q QUERYDIR2
```

Run `datadog-iac-scanner scan --help` to see all available flags.

### CI/CD source parsing

Canonical GitHub workflow files under `.github/workflows/` and GitLab entrypoints
are routed to CI/CD, honoring platform exclusions. Action manifests are detected
by their content: naming a Kubernetes, Ansible or Helm file `action.yml` or
`action.yaml` does not change its platform. Content-based workflow discovery also
accepts quoted keys and whitespace before colons. CI scalar values remain literal;
naming a sibling YAML file does not inline its contents.

GitHub job and step conditions support implicit expressions, multiline values
and quoted delimiters. Shell settings follow step, job and workflow defaults,
then container or recognized runner labels. PowerShell remains unsupported by the
shell parser, whether selected explicitly or by a Windows runner; existing rules
may use their text fallbacks. Unresolved runners retain a Bash analysis candidate,
which does not establish their actual OS or shell. Composite run steps require an
explicit shell. Expressions are never executed. Pipelines writing GitHub
environment/path files are analyzed conservatively and may be reported even
when their arguments appear literal.


### GitLab CI declaration inventory

The CI/CD platform discovers canonical `.gitlab-ci.yml` and
`.gitlab-ci.yaml` files and inventories their directly declared, non-hidden
mapping entries as `gitlab_ci_job` resources with source ranges. Reserved
pipeline sections and hidden templates are excluded. Inventory describes
declarations in each file, not the jobs GitLab will execute or their validity.
Canonical filenames are discovered in nested directories too, including templates
and fixtures. If YAML parsing fails for a discovered file, inventory records a
failed file and a partial status even when the root entrypoint parses successfully.
Exclude fixture/template paths with the existing scan path exclusions when they
should not be analyzed.

This support uses the existing YAML parser. It does not compile includes,
`extends`, `!reference`, inputs or defaults, evaluate job conditions, add shell
analysis, or introduce GitLab security rules. Custom entrypoints and fragments
are not discovered as GitLab CI. GitHub workflow paths retain their existing
behavior.

### Configuring the scan

Create a file named `code-security.datadog.yaml` at the root of your repository to customize scanner behavior. Use this file to choose which rules run, restrict scanning to specific paths, or filter findings by severity and category.

```yaml
schema-version: v1.2
iac:
  # Do not run these rules.
  ignore-rules:
    - A
    - B
  # Run only these rules. If set, all other rules are ignored.
  use-rules:
    - A
  global-config:
    # Only analyze the following paths/files.
    only-paths:
      - "infra/"
    # Do not analyze the following paths/files.
    ignore-paths:
      - "**/*.tfvars"
    # Do not report findings with these severities.
    ignore-severities:
      - info
      - low
    # Do not report findings in these categories.
    ignore-categories:
      - "Best Practices"
```

Replace placeholders such as `A` and `B` with Code Security rule IDs. For the full schema, see the [IaC Security configuration documentation](https://docs.datadoghq.com/security/code_security/iac_security/configuration/).

> The legacy `dd-iac-scan.config` file is still supported for backwards compatibility, but its schema is deprecated and does not receive new updates. See [`legacy_config.md`](legacy_config.md) for its reference.

You can also use inline comments to exclude files, blocks, and individual lines from scan results. Add a comment containing `dd-iac-scan` followed by a command (prefixed with the comment syntax for the file format).

| Comment | Description |
|---------|-------------|
| `# dd-iac-scan ignore-line` | Ignores findings on the next line. |
| `# dd-iac-scan ignore-block` | Ignores findings in the following block. |
| `# dd-iac-scan ignore` | Ignores findings in the entire file. Must appear at the beginning of the file. |
| `# dd-iac-scan disable=<rule_id>` | Ignores findings for the specified rule. Must appear at the beginning of the file; applies to the whole file. |
| `# dd-iac-scan enable=<rule_id>` | Ignores findings for all rules _except_ the specified rule. Must appear at the beginning of the file; applies to the whole file. |

### Helm charts

The scanner renders each Helm chart as it is installed, so findings name the resources that are deployed. It finds the installations of a chart in the deployment descriptors of the repository:

| Descriptor | Release name | Values |
|---|---|---|
| helmfile | `releases[].name` | `values`, `set`, per environment |
| Argo CD `Application`, `ApplicationSet` | `helm.releaseName`, or the application name | `valueFiles`, `values`, `valuesObject`, `parameters` |
| Flux `HelmRelease` | `releaseName`, or `[<targetNamespace>-]<name>` | `valuesFiles`, `valuesFrom` the ConfigMaps and Secrets of the repository, `values` |
| Kustomize `helmCharts` | `releaseName` | `valuesFile`, `valuesInline`, `additionalValuesFiles` |
| Terraform `helm_release` | `name` | `values`, `set` |
| Rancher Fleet `fleet.yaml` | `helm.releaseName` | `helm.values`, `helm.valuesFiles`, target customizations |
| Umbrella chart | the parent's release | the parent's values for the dependency, and its global values |
| Datadog `deploy.yaml` | `k8s.name`, `apps[].name` | the `values/environments` files of each cluster, `valuesFilesJs`, `valuesMapJs` |
| Bazel BUILD files | the installation rule's release name, or its `<release>.<namespace>.<cluster>.<datacenter>` name | `value_files` |

A chart no descriptor installs is installed under its own name, once for each environment values file beside it (`values-<env>.yaml` and the files under `values/`). Test and lint values (`ci/*.yaml`, `lint-values.yaml`) only fill what nothing else sets, and the defaults of the values that `values.schema.json` requires are used.

Hooks are scanned with the resources they are deployed with, except test hooks, which only `helm test` creates. A value that only the deployment supplies is rendered as a placeholder naming it, such as `web-<.Values.env>`, and nondeterministic functions are rendered as labels, such as `job-<randAlphaNum>`. A chart that still cannot be rendered is scanned as written, and its resource names are resolved from its release name where possible, never reported as template code.

Bazel files and `deploy.yaml` values functions are evaluated in a sandbox, without access to the network, the environment, or files outside the repository.

## License

Datadog IaC Scanner is licensed under the [Apache License, Version 2.0](LICENSE).

## Acknowledgment

This project is based on [KICS](https://github.com/Checkmarx/kics), developed by Checkmarx and released under the Apache License 2.0. It extends the original project with Datadog platform integration and additional rule coverage. For more details, see the [Datadog IaC Security documentation](https://docs.datadoghq.com/security/code_security/iac_security/).
