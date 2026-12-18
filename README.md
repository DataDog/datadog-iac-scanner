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

### Finding resource names

When a rule omits `resourceName` or returns an empty string, the scanner
reports the rule's `resourceType` as the name, or `n/a` if the type is also
missing or empty. Dockerfile findings use `dockerfile_container` as their
fallback. The scanner keeps each finding's original fingerprint and preserves
names consisting only of whitespace.

Datadog previously dropped findings with an empty resource name during
ingestion. They now appear as new findings.

### Dockerfile inventory names

Dockerfile inventory rows use `dockerfile_container` as the resource name,
matching default Dockerfile findings. Each row's file path identifies its
Dockerfile, including when the repository contains several Dockerfiles.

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
    # Only report findings in the following paths/files.
    only-paths:
      - "infra/"
    # Do not report findings in the following paths/files.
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

`only-paths` and `ignore-paths` filter findings, not files: every file is still parsed, so the files they exclude still provide values and modules to the files in scope. Helm charts and Kustomize overlays they exclude are not rendered: an ignored folder, or one that neither holds nor sits inside an only path. They are not counted in the scan statistics or listed in the inventory, and their parse failures are not reported. A finding in a Terraform plan mapped to its HCL source is filtered by that source.

A Terraform module's findings and inventory resources are kept when both the module's file and the root that calls it are in scope; a Terragrunt unit is such a caller. A folder whose Terraform files are all excluded is not evaluated, unless an in-scope folder calls it: a module that only excluded folders call is evaluated on its own, as if they were not there.

A rendered Helm chart that fails marks the inventory partial unless `ignore-paths` excludes the chart's folder: the files it would have rendered are unknown, so `only-paths` does not hide the failure.

#### Ignoring Terraform resources

`ignore-resources` (added in `schema-version: v1.9`) drops the findings of specific Terraform resources, for every rule (`global-config`) or for one rule (`rule-configs`):

```yaml
schema-version: v1.9
iac:
  global-config:
    ignore-resources:
      terraform:
        - aws_s3_bucket.logs["prod"]     # one instance
        - module.network                 # every resource of a module call
        - resource-id: aws_s3_bucket.*   # only under these paths
          paths: ["infra/prod/**"]
  rule-configs:
    A:
      ignore-resources:
        - aws_s3_bucket.public_assets
```

- Entries use Terraform address syntax relative to the root module: `[module.<name>[<key>].]*[data.]<type>.<name>[<key>]`, or a module call alone, which covers every resource under it.
- Without an instance key, or with `[*]`, an entry covers every instance. Instance keys are written as Terraform writes them: `["prod"]`, `[0]`.
- `*` matches any characters within one step (`aws_*.public`, `module.*.aws_security_group.*`) and never crosses a `.`. Inside a quoted key, `*` is literal. `*.*` covers every managed resource of the root module; `data.*.*` covers its data sources.
- A whole `**` step stands for any number of module calls, as `**` does for directories in `ignore-paths`: `**.aws_s3_bucket.*` covers the S3 buckets of the root module and of every module, `module.network.**.aws_subnet.*` the subnets of `module.network` and of every module under it, and `**` alone every resource. Within a longer name, `**` is the same as `*`.
- `paths` restricts an entry to the findings whose file, module caller or Terraform root directory matches one of the globs, with the same syntax as `ignore-paths`.
- A finding on a declaration with several instances is dropped only when every instance is covered. When `count` or `for_each` cannot be evaluated, only an entry without instance keys covers it. A plan finding is matched on the full instance address of its resource.
- Entries never drop findings on non-resource blocks, such as a module call, a provider or a variable.
- A finding a generic rule raises on a resource of a local module file, of a type no rule names, has no address: `ignore-resources` keeps it and `only-resources` drops it.
- An entry that is not a valid address pattern, or whose `paths` are all empty, is ignored with a warning, as an unusable path in `ignore-paths` is: it matches nothing.
- Quote an entry that starts with `*`: YAML reads it as an alias otherwise.
- Run with `--log-level debug` to see which entry dropped each finding.

`only-resources` is the counterpart of `ignore-resources`, as `only-paths` is of `ignore-paths`: only the findings of the listed resources are reported. It takes the same entries, globally (keyed by platform) and per rule.

```yaml
schema-version: v1.9
iac:
  global-config:
    only-resources:
      terraform:
        - module.payments
  rule-configs:
    A:
      only-resources:
        - aws_s3_bucket.public_assets
```

- `ignore-resources` wins: a finding it drops stays dropped even when `only-resources` lists its resource.
- A finding is kept when an entry covers any of its instances. A plan finding is kept when an entry covers its full instance address. When `count` or `for_each` cannot be evaluated, an entry naming the declaration keeps the finding, whatever its instance key.
- Terraform findings on non-resource blocks (variables, outputs, providers, locals, `terraform` blocks, module call blocks), and findings whose resource could not be resolved, are dropped.
- When both are set, global and rule entries both apply: a rule's finding is kept only when each list covers it. Findings of other platforms are not affected.
- A list whose entries are all ignored as invalid restricts nothing.

Terraform plans under the directory given to `--plan-dir` are always analyzed, even when `.gitignore` excludes them, and their findings not mapped to HCL are always reported.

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
