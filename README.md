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

### Azure Pipelines declaration inventory

Canonical `azure-pipelines.yml` and `azure-pipelines.yaml` entrypoints inventory
explicit stages, jobs and deployment jobs as `azure_pipelines_stage`,
`azure_pipelines_job` and `azure_pipelines_deployment_job`. Indexed source paths
such as `stages[0].jobs[2]` identify rows; names are retained literally, including
expressions. Duplicate names remain distinct. Rows include original source spans.
These are written declarations, not evaluated pipeline instances.

Only direct sequence entries with a first-key `stage`, `job` or `deployment`
discriminator and a nonempty string name are enumerated. Root `steps` do not
create an implicit job row. Templates, conditional/iteration wrappers, aliases,
anchored/tagged declarations and merge-derived fields are not expanded; direct
supported siblings remain available. Ambiguous root forms, duplicate collection
keys and conflicting discriminators are omitted at that boundary. Includes,
`extends`, matrices, conditions, variables and scripts are not evaluated.
Inventory completeness retains its existing source-processing meaning; it does
not promise exhaustive Azure execution coverage. No new Azure security rules or
rule-input fields are introduced.

Entrypoints inside `.github` trees retain content-based discovery, while direct
`.github/workflows/` entrypoints keep GitHub precedence. GitLab routing is
unchanged. Custom Azure entrypoint paths and template discovery remain outside
this support.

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

## License

Datadog IaC Scanner is licensed under the [Apache License, Version 2.0](LICENSE).

## Acknowledgment

This project is based on [KICS](https://github.com/Checkmarx/kics), developed by Checkmarx and released under the Apache License 2.0. It extends the original project with Datadog platform integration and additional rule coverage. For more details, see the [Datadog IaC Security documentation](https://docs.datadoghq.com/security/code_security/iac_security/).
