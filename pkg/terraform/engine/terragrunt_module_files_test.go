/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfengine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/engine"
	"github.com/DataDog/datadog-iac-scanner/pkg/featureflags"
	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/tfeval"
	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
	"github.com/stretchr/testify/require"
)

const (
	// The module's own bucket is private whatever the default is.
	privateBucketModule = "variable \"acl\" {\n  default = \"public-read\"\n}\n\nresource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n"
	// extra.tf: the acl argument is on line 3.
	extraTF = "# the unit's own bucket\nresource \"aws_s3_bucket\" \"extra\" {\n  acl = var.acl\n}\n"
	unitDir = "live/prod/"
)

func (r *terragruntRepo) scanUnit(unitFiles ...string) []model.Vulnerability {
	r.t.Helper()
	files := append(r.files(), r.unitFiles(true, unitFiles...)...)
	files = append(files, r.parseUnit(filepath.Join(r.root, "live", "prod", "terragrunt.hcl")))
	return r.inspect(files)
}

func vulnsIn(vulns []model.Vulnerability, file string) []model.Vulnerability {
	var out []model.Vulnerability
	for _, v := range vulns {
		if v.FileName == file {
			out = append(out, v)
		}
	}
	return out
}

func TestTerragruntUnitFileSeesModuleDefault(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", extraTF)
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1, "one finding, no duplicate of the directly scanned file")
	require.Equal(t, extra, vulns[0].FileName)
	require.Equal(t, 3, vulns[0].Line)
	require.NotNil(t, vulns[0].ModuleAttribution)
	require.Equal(t, "live/prod/terragrunt.hcl", vulns[0].ModuleAttribution.CallSite.Filename)
	require.Equal(t, "live/prod/extra.tf", vulns[0].ModuleAttribution.ModuleCodeLocation.Filename)
	require.Equal(t, 3, vulns[0].ModuleAttribution.ModuleCodeLocation.LineStart)
}

func TestTerragruntUnitFileSeesModuleTfvars(t *testing.T) {
	r := newTerragruntRepo(t, "variable \"acl\" {\n  default = \"private\"\n}\n")
	r.write("modules/bucket/terraform.tfvars", "acl = \"public-read\"\n")
	extra := r.write(unitDir+"extra.tf", extraTF)
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1)
	require.Equal(t, extra, vulns[0].FileName)
}

func TestTerragruntUnitFileSeesInputs(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", extraTF)
	r.write(unitDir+"terragrunt.hcl", publicUnit)

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1)
	require.Equal(t, extra, vulns[0].FileName)
}

func TestTerragruntUnitFileResolvesUnknownInputToNothing(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	r.write(unitDir+"extra.tf", extraTF)
	r.write(unitDir+"terragrunt.hcl", "terraform {\n  source = \"../../modules/bucket\"\n}\ninputs = {\n  acl = get_env(\"DD_TEST_UNSET_ACL\")\n}\n")
	require.Empty(t, r.scanUnit(unitDir+"extra.tf"), "an unknown input never falls back to the default")
}

func TestTerragruntUnitFileIgnoreComment(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	r.write(unitDir+"extra.tf", "resource \"aws_s3_bucket\" \"extra\" {\n  # dd-iac-scan ignore-line\n  acl = var.acl\n}\n")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1)
	require.True(t, vulns[0].IsSuppressed)
	require.Equal(t, model.SuppressionJustificationIgnoreComment, vulns[0].SuppressionJustification)
}

func TestTerragruntUnitOverrideFilePatchesModuleBlock(t *testing.T) {
	r := newTerragruntRepo(t, "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n")
	override := r.write(unitDir+"main_override.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit(unitDir + "main_override.tf")
	require.Len(t, vulns, 1, "the merged bucket is reported once")
	require.Equal(t, override, vulns[0].FileName, "on the override file that sets the value")
	require.Equal(t, 2, vulns[0].Line)
	require.Equal(t, "live/prod/main_override.tf", vulns[0].ModuleAttribution.ModuleCodeLocation.Filename)
	require.Equal(t, 2, vulns[0].ModuleAttribution.ModuleCodeLocation.LineStart)
}

func TestTerragruntUnitFileShadowsModuleFile(t *testing.T) {
	r := newTerragruntRepo(t, publicModule)
	r.write(unitDir+"main.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	files := append(r.files(), r.unitFiles(true, unitDir+"main.tf")...)
	files = append(files, r.parseUnit(filepath.Join(r.root, "live", "prod", "terragrunt.hcl")))
	for _, v := range r.inspect(files) {
		// Only the module as written remains: the unit's call never instantiates its file.
		require.Equal(t, filepath.Join(r.root, "modules", "bucket", "main.tf"), v.FileName)
		require.Nil(t, v.ModuleAttribution, "no finding comes from the unit's call")
	}
}

func TestTerragruntUnitFilesFlagOffUnchanged(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", "resource \"aws_s3_bucket\" \"extra\" {\n  acl = \"public-read\"\n}\n")
	vulns := r.inspect(r.unitFiles(false, unitDir+"extra.tf"))
	require.Len(t, vulns, 1)
	require.Equal(t, extra, vulns[0].FileName)
}

func TestTerragruntUnitWithoutTerraformFilesUnchanged(t *testing.T) {
	r := newTerragruntRepo(t, publicModule)
	r.write(unitDir+"terragrunt.hcl", publicUnit)
	vulns := r.scanUnit()
	require.Len(t, vulns, 1)
	require.Equal(t, filepath.Join(r.root, "modules", "bucket", "main.tf"), vulns[0].FileName)
}

func TestTerragruntUnitFileExcludedFromCopyIsScannedOnItsOwn(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	// Scanned as its own root, the file must declare what it uses.
	extra := r.write(unitDir+"extra.tf", "variable \"acl\" {\n  default = \"private\"\n}\n\n"+extraTF)
	r.write(unitDir+"terragrunt.hcl",
		"terraform {\n  source = \"../../modules/bucket\"\n  exclude_from_copy = [\"extra.tf\"]\n}\ninputs = { acl = \"public-read\" }\n")
	vulns := r.scanUnit(unitDir + "extra.tf")
	// Not copied: no part of the module, so no call chain; its own scan takes the inputs.
	require.Len(t, vulns, 1)
	require.Equal(t, extra, vulns[0].FileName)
	require.Nil(t, vulns[0].ModuleAttribution)
}

// The module cannot be resolved (here a remote source with nothing fetched):
// the unit's files are scanned on their own, with the unit's inputs.
func TestTerragruntUnresolvedModuleFallsBackToInputs(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", extraTF)
	r.write(unitDir+"terragrunt.hcl", "terraform {\n  source = \"tfr:///acme/bucket/aws?version=1.0.0\"\n}\ninputs = { acl = \"public-read\" }\n")

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1, "the inputs, not the file's own defaults, decide")
	require.Equal(t, extra, vulns[0].FileName)
	require.Equal(t, 3, vulns[0].Line)
}

func TestTerragruntFetchedModuleUnitFile(t *testing.T) {
	fx := newRemoteBucketFixture(t)
	r := &terragruntRepo{root: fx.root, t: t}
	extra := r.write("stack/extra.tf", extraTF)
	unit := r.write("stack/terragrunt.hcl", "terraform {\n  source = \"tfr://"+remoteBucketSource+"?version="+remoteBucketVersion+
		"\"\n}\n\ninputs = {\n  acl = \"public-read\"\n}\n")
	files := append(parseTerraform(t, fx.modPath), r.unitFiles(true, "stack/extra.tf")...)
	files = append(files, r.parseUnit(unit))

	ins, hook := newTestInspectorWithHook(t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query: "acl_rule", Content: aclRule, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": "acl-rule"}, Aggregation: 1,
		}},
		repoPath: fx.root, vb: engine.DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	registerTerragruntRemote(hook, fx)
	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(t, err)

	require.Len(t, vulnsIn(vulns, extra), 1)
	require.Equal(t, 3, vulnsIn(vulns, extra)[0].Line)
	require.Equal(t, "stack/extra.tf", vulnsIn(vulns, extra)[0].ModuleAttribution.ModuleCodeLocation.Filename)
	require.Len(t, vulnsIn(vulns, fx.modPath), 1, "the module's own bucket")
	require.Len(t, vulns, 2)
}

func TestTerragruntUnitFilesDoNotAffectAnotherUnitOfTheModule(t *testing.T) {
	r := newTerragruntRepo(t, "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n")
	override := r.write("live/a/main_override.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n")
	r.write("live/a/terragrunt.hcl", defaultUnit)
	r.write("live/b/terragrunt.hcl", defaultUnit)

	files := append(r.files("live/a/terragrunt.hcl", "live/b/terragrunt.hcl"), r.unitFiles(true, "live/a/main_override.tf")...)
	vulns := r.inspect(files)
	require.Len(t, vulns, 1)
	require.Equal(t, override, vulns[0].FileName)
	require.Contains(t, vulns[0].ModuleCallChain, "live/a/terragrunt.hcl")
}

func TestTerragruntOverrideOfOneUnitDoesNotMoveAnotherUnitsFinding(t *testing.T) {
	r := newTerragruntRepo(t, "variable \"acl\" {\n  default = \"private\"\n}\n\nresource \"aws_s3_bucket\" \"this\" {\n  acl = var.acl\n}\n")
	override := r.write("live/a/main_override.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n")
	r.write("live/a/terragrunt.hcl", defaultUnit)
	r.write("live/b/terragrunt.hcl", "terraform {\n  source = \"../../modules/bucket\"\n}\ninputs = { acl = \"public-read\" }\n")

	files := append(r.files("live/a/terragrunt.hcl", "live/b/terragrunt.hcl"), r.unitFiles(true, "live/a/main_override.tf")...)
	vulns := r.inspect(files)
	require.Len(t, vulns, 2)
	module := filepath.Join(r.root, "modules", "bucket", "main.tf")
	for _, v := range vulns {
		if v.ModuleAttribution != nil && v.ModuleAttribution.CallSite.Filename == "live/b/terragrunt.hcl" {
			require.Equal(t, module, v.FileName)
			require.Equal(t, "modules/bucket/main.tf", v.ModuleAttribution.ModuleCodeLocation.Filename)
			require.Equal(t, 6, v.Line)
		} else {
			require.Equal(t, override, v.FileName)
			require.Equal(t, "live/a/main_override.tf", v.ModuleAttribution.ModuleCodeLocation.Filename)
		}
	}
}

func TestTerragruntUnitsOverridingTheSameWayReportOnTheirOwnFile(t *testing.T) {
	r := newTerragruntRepo(t, "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"private\"\n}\n")
	const override = "resource \"aws_s3_bucket\" \"this\" {\n  acl = \"public-read\"\n}\n"
	a := r.write("live/a/main_override.tf", override)
	b := r.write("live/b/main_override.tf", override)
	r.write("live/a/terragrunt.hcl", defaultUnit)
	r.write("live/b/terragrunt.hcl", defaultUnit)

	files := append(r.files("live/a/terragrunt.hcl", "live/b/terragrunt.hcl"),
		r.unitFiles(true, "live/a/main_override.tf", "live/b/main_override.tf")...)
	var got, located []string
	for _, v := range r.inspect(files) {
		got = append(got, v.FileName)
		located = append(located, v.ModuleAttribution.ModuleCodeLocation.Filename)
	}
	require.ElementsMatch(t, []string{a, b}, got)
	require.ElementsMatch(t, []string{"live/a/main_override.tf", "live/b/main_override.tf"}, located)
}

func TestIndexKeepsUnitModuleFilesOutOfTheirDirectory(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", extraTF)
	other := r.write(unitDir+"other.tf", extraTF)
	unit := r.write(unitDir+"terragrunt.hcl", "terraform {\n  source = \"../../modules/bucket\"\n  exclude_from_copy = [\"other.tf\"]\n}\n")
	files := append(r.unitFiles(true, unitDir+"extra.tf", unitDir+"other.tf"), r.parseUnit(unit))

	byPath, byDir, dirs := indexTerraformFiles(context.Background(), files, r.root, unitModuleFiles(files, r.root))
	require.Contains(t, byPath, extra, "still attributed by path")
	var names []string
	for _, f := range byDir[filepath.Dir(unit)] {
		names = append(names, filepath.Base(f.FilePath))
	}
	require.ElementsMatch(t, []string{"terragrunt.hcl", filepath.Base(other)}, names)
	require.True(t, dirs[filepath.Dir(unit)])
}

const (
	sgRule = `package datadog

DatadogPolicy contains result if {
	some name, i
	sg := input.document[i].resource.aws_security_group[name]
	sg.ingress.cidr_blocks[_] == "0.0.0.0/0"

	result := {
		"documentId": input.document[i].id,
		"resourceType": "aws_security_group",
		"resourceName": name,
		"searchKey": sprintf("aws_security_group[%s].ingress", [name]),
	}
}
`
	sgModule = "resource \"aws_security_group\" \"this\" {\n  name = \"sg\"\n\n  ingress {\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n}\n"
	sgBlock  = "  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"
)

func (r *terragruntRepo) inspectSG(files model.FileMetadatas) []model.Vulnerability {
	r.t.Helper()
	ins := newTestInspector(r.t, inspectorOpts{
		queries: []model.QueryMetadata{{
			Query: "sg_rule", Content: sgRule, InputData: "{}", Platform: "terraform",
			Metadata: map[string]interface{}{"id": "sg-rule"}, Aggregation: 1,
		}},
		repoPath: r.root, vb: engine.DefaultVulnerabilityBuilder, flagEvaluator: featureflags.NewLocalEvaluator(),
	})
	vulns, err := ins.Inspect(context.Background(), "test", files, []string{"terraform"})
	require.NoError(r.t, err)
	require.Empty(r.t, ins.GetFailedQueries())
	return vulns
}

func TestTerragruntUnitNestedBlockOverrideCodeLocation(t *testing.T) {
	r := newTerragruntRepo(t, sgModule)
	override := r.write(unitDir+"main_override.tf", "resource \"aws_security_group\" \"this\" {\n"+sgBlock)
	unit := r.write(unitDir+"terragrunt.hcl", defaultUnit)
	files := append(r.files(), r.unitFiles(true, unitDir+"main_override.tf")...)
	vulns := r.inspectSG(append(files, r.parseUnit(unit)))
	require.Len(t, vulns, 1)
	require.Equal(t, override, vulns[0].FileName)
	require.Equal(t, "live/prod/main_override.tf", vulns[0].ModuleAttribution.ModuleCodeLocation.Filename)
}

func TestTerragruntUnitsWithTheSameNestedOverrideKeepTheirOwnFile(t *testing.T) {
	r := newTerragruntRepo(t, sgModule)
	a := r.write("live/a/main_override.tf", "resource \"aws_security_group\" \"this\" {\n  # dd-iac-scan ignore-line\n"+sgBlock)
	b := r.write("live/b/main_override.tf", "resource \"aws_security_group\" \"this\" {\n"+sgBlock)
	r.write("live/a/terragrunt.hcl", defaultUnit)
	r.write("live/b/terragrunt.hcl", defaultUnit)
	files := append(r.files("live/a/terragrunt.hcl", "live/b/terragrunt.hcl"),
		r.unitFiles(true, "live/a/main_override.tf", "live/b/main_override.tf")...)

	byFile := map[string]model.Vulnerability{}
	for _, v := range r.inspectSG(files) {
		byFile[v.FileName] = v
	}
	require.Len(t, byFile, 2)
	require.True(t, byFile[a].IsSuppressed, "the comment of a's override file")
	require.False(t, byFile[b].IsSuppressed, "b's own override file has no comment")
	require.Equal(t, "live/b/main_override.tf", byFile[b].ModuleAttribution.ModuleCodeLocation.Filename)
}

func TestTerragruntUnitFileReadsUnitAsset(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	extra := r.write(unitDir+"extra.tf", "resource \"aws_s3_bucket\" \"extra\" {\n  acl = file(\"acl.txt\")\n}\n")
	r.write(unitDir+"acl.txt", "public-read")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit(unitDir + "extra.tf")
	require.Len(t, vulns, 1, "the asset beside the unit is copied next to the module")
	require.Equal(t, extra, vulns[0].FileName)
	require.Equal(t, "live/prod/extra.tf", vulns[0].ModuleAttribution.ModuleCodeLocation.Filename)
}

func TestTerragruntAssetOnlyUnitOverridesModuleAsset(t *testing.T) {
	r := newTerragruntRepo(t, "resource \"aws_s3_bucket\" \"this\" {\n  acl = file(\"${path.module}/acl.txt\")\n}\n")
	r.write("modules/bucket/acl.txt", "private")
	r.write(unitDir+"acl.txt", "public-read")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)

	vulns := r.scanUnit()
	require.Len(t, vulns, 1, "the unit's asset replaces the module's next to it")
	require.Equal(t, filepath.Join(r.root, "modules", "bucket", "main.tf"), vulns[0].FileName)
	require.Equal(t, "live/prod/terragrunt.hcl", vulns[0].ModuleAttribution.CallSite.Filename)

	r.write(unitDir+"acl.txt", "private")
	require.Empty(t, r.scanUnit())
}

func TestTerragruntUnitWithNothingCopiedKeepsThePlainView(t *testing.T) {
	r := newTerragruntRepo(t, "resource \"aws_s3_bucket\" \"this\" {\n  acl = file(\"${path.module}/acl.txt\")\n}\n")
	r.write("modules/bucket/acl.txt", "public-read")
	unit := r.write(unitDir+"terragrunt.hcl", defaultUnit)
	files := r.files()
	files = append(files, r.parseUnit(unit))
	require.Empty(t, unitModuleFiles(files, r.root), "only terragrunt.hcl: nothing to overlay")
	require.Len(t, r.inspect(files), 1)
}

func TestUnitModuleViewIsOnlyForTheUnitsModule(t *testing.T) {
	root := t.TempDir()
	mod, unit, other := filepath.Join(root, "mod"), filepath.Join(root, "unit"), filepath.Join(root, "other")
	for dir, files := range map[string]map[string]string{
		mod:   {"main.tf": "x"},
		unit:  {"extra.tf": "x", ".hidden.tf": "x", "terragrunt.generated.tf": "x"},
		other: {"main.tf": "x"},
	} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for name, content := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
		}
	}
	tr := &model.TerragruntTranslation{Source: "../mod", ModuleFiles: []string{filepath.Join(unit, "extra.tf")}}
	copies := []unitCopy{{dir: unit, unit: filepath.Join(unit, "terragrunt.hcl"), t: tr, virtual: filepath.Join(unit, "terragrunt.generated.tf")}}
	views := unitModuleViews(t.Context(), tfeval.New(), vfs.Default(), copies)

	view := views(unit, "module.terragrunt", mod)
	require.NotNil(t, view)
	names := func(fsys vfs.FS) (out []string) {
		entries, err := fsys.ReadDir(mod)
		require.NoError(t, err)
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}
	require.Equal(t, []string{"extra.tf", "main.tf"}, names(view), "no hidden file, no translation")
	require.Equal(t, filepath.Join(unit, "extra.tf"), vfs.Source(view, filepath.Join(mod, "extra.tf")))
	require.Contains(t, vfs.ViewID(view), unit, "the view is named by its unit")

	child := views(unit, "module.terragrunt.module.child", filepath.Join(mod, "child"))
	require.NotNil(t, child, "a local child module is in the copied tree")
	require.Equal(t, vfs.ViewID(view), vfs.ViewID(child))
	require.Nil(t, views(unit, "module.m", other), "another module of the unit directory")
	require.Nil(t, views(other, "module.terragrunt", mod), "another root")
}

func TestInventoryEvaluatesUnitFilesWithTheirModule(t *testing.T) {
	r := newTerragruntRepo(t, privateBucketModule)
	r.write(unitDir+"extra.tf", "resource \"aws_s3_bucket\" \"extra\" {\n  acl = var.acl\n}\n")
	unit := r.write(unitDir+"terragrunt.hcl", defaultUnit)
	files := append(r.files(), r.unitFiles(true, unitDir+"extra.tf")...)
	files = append(files, r.parseUnit(unit))
	// No rule targets what the repository declares: only the inventory evaluates.
	targets := engine.RuleTargetedResourceTypes([]model.QueryMetadata{{Content: `input.document[i].resource.random_id[name]`}})

	sink := &collectingSink{}
	inv := &terraformInventory{sink: sink, repoPath: r.root}
	resolveModuleDocuments(context.Background(), files, r.root, nil, targets, nil, nil, vfs.DiskFS{}, nil, inv, nil)
	var paths []string
	for _, row := range sink.rows {
		paths = append(paths, row.ResourcePath)
	}
	require.Contains(t, paths, "module.terragrunt.aws_s3_bucket.extra", "the unit file is part of the module")
	require.Empty(t, sink.failure)
}

func TestTerragruntUnitTfvarsLeftOutOfTheCopyDoNotOverrideInputs(t *testing.T) {
	module := "variable \"acl\" {\n  default = \"private\"\n}\n\nresource \"aws_s3_bucket\" \"this\" {\n  acl = var.acl\n}\n"
	unit := func(extra string) string {
		return "terraform {\n  source = \"../../modules/bucket\"\n" + extra + "}\ninputs = { acl = \"public-read\" }\n"
	}
	r := newTerragruntRepo(t, module)
	r.write(unitDir+"terraform.tfvars", "acl = \"private\"\n")

	r.write(unitDir+"terragrunt.hcl", unit("  exclude_from_copy = [\"*.tfvars\"]\n"))
	vulns := r.scanUnit()
	require.Len(t, vulns, 1, "Terraform never loads the tfvars Terragrunt does not copy")
	require.Equal(t, filepath.Join(r.root, "modules", "bucket", "main.tf"), vulns[0].FileName)
	require.Equal(t, "live/prod/terragrunt.hcl", vulns[0].ModuleAttribution.CallSite.Filename)

	r.write(unitDir+"terragrunt.hcl", unit(""))
	require.Empty(t, r.scanUnit(), "control: copied, the unit's tfvars override the inputs")
}

func TestTerragruntUnitAssetReachesLocalChildModule(t *testing.T) {
	r := newTerragruntRepo(t, "module \"child\" {\n  source = \"./child\"\n}\n")
	child := r.write("modules/bucket/child/main.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = file(\"${path.module}/acl.txt\")\n}\n")
	r.write("modules/bucket/child/acl.txt", "private")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)
	scan := func() []model.Vulnerability {
		files := append(r.files(), parseTerraform(t, child)...)
		return r.inspect(append(files, r.parseUnit(filepath.Join(r.root, "live", "prod", "terragrunt.hcl"))))
	}
	require.Empty(t, scan(), "control: the unit has no file of its own")

	r.write(unitDir+"child/acl.txt", "public-read")
	vulns := scan()
	require.Len(t, vulns, 1, "the unit's child/acl.txt replaces the module's")
	require.Equal(t, child, vulns[0].FileName)
	require.Equal(t, 2, vulns[0].Line)
	require.Equal(t, "live/prod/terragrunt.hcl", vulns[0].ModuleAttribution.CallSite.Filename)
}

func TestTerragruntUnitAssetDoesNotReachSiblingModule(t *testing.T) {
	r := newTerragruntRepo(t, "module \"other\" {\n  source = \"../other\"\n}\n")
	r.write("modules/other/main.tf", "resource \"aws_s3_bucket\" \"this\" {\n  acl = file(\"${path.module}/acl.txt\")\n}\n")
	r.write("modules/other/acl.txt", "private")
	r.write(unitDir+"acl.txt", "public-read")
	r.write(unitDir+"terragrunt.hcl", defaultUnit)
	require.Empty(t, r.scanUnit(), "a module outside the copied tree does not see the unit's files")
}

const (
	childCallModule = "module \"child\" {\n  source = \"./child\"\n}\n"
	childModule     = "resource \"aws_s3_bucket\" \"own\" {\n  acl = \"private\"\n}\n"
	publicTF        = "resource \"aws_s3_bucket\" \"pub\" {\n  acl = \"public-read\"\n}\n"
)

// scanSub scans the unit with the given files, all parsed with Terragrunt on.
func (r *terragruntRepo) scanSub(tfs ...string) []model.Vulnerability {
	r.t.Helper()
	files := append(r.files(), r.unitFiles(true, tfs...)...)
	files = append(files, r.parseUnit(filepath.Join(r.root, "live", "prod", "terragrunt.hcl")))
	return r.inspect(files)
}

func newSubdirRepo(t *testing.T) *terragruntRepo {
	t.Helper()
	r := newTerragruntRepo(t, childCallModule)
	r.write("modules/bucket/child/main.tf", childModule)
	r.write(unitDir+"terragrunt.hcl", defaultUnit)
	return r
}

// A unit subdirectory joins the module's child: reported once, through the unit.
func TestTerragruntUnitSubdirFileIsReportedOnceThroughTheUnit(t *testing.T) {
	r := newSubdirRepo(t)
	x := r.write(unitDir+"child/x.tf", publicTF)
	y := r.write("live/dev/nomatch/y.tf", publicTF)

	files := append(r.files(), r.unitFiles(true, unitDir+"child/x.tf", "live/dev/nomatch/y.tf")...)
	files = append(files, r.parseUnit(filepath.Join(r.root, "live", "prod", "terragrunt.hcl")))
	vulns := r.inspect(files)

	xs := vulnsIn(vulns, x)
	require.Len(t, xs, 1, "no standalone duplicate")
	require.NotNil(t, xs[0].ModuleAttribution)
	require.Equal(t, "live/prod/terragrunt.hcl", xs[0].ModuleAttribution.CallSite.Filename)
	require.Equal(t, "live/prod/child/x.tf", xs[0].ModuleAttribution.ModuleCodeLocation.Filename)
	ys := vulnsIn(vulns, y)
	require.Len(t, ys, 1, "no module takes it: still a root")
	require.Nil(t, ys[0].ModuleAttribution)
}

func TestTerragruntUnitSubdirFileIgnoreComment(t *testing.T) {
	r := newSubdirRepo(t)
	x := r.write(unitDir+"child/x.tf", "resource \"aws_s3_bucket\" \"pub\" {\n  # dd-iac-scan ignore-line\n  acl = \"public-read\"\n}\n")

	vulns := vulnsIn(r.scanSub(unitDir+"child/x.tf"), x)
	require.Len(t, vulns, 1)
	require.True(t, vulns[0].IsSuppressed)
}

// The unit's module cannot be resolved: the file is its own root.
func TestTerragruntUnitSubdirFileStaysARootWhenTheModuleIsUnresolved(t *testing.T) {
	r := newSubdirRepo(t)
	x := r.write(unitDir+"child/x.tf", publicTF)
	r.write(unitDir+"terragrunt.hcl", "terraform {\n  source = \"tfr:///acme/bucket/aws?version=1.0.0\"\n}\n")

	vulns := vulnsIn(r.scanSub(unitDir+"child/x.tf"), x)
	require.Len(t, vulns, 1)
	require.Nil(t, vulns[0].ModuleAttribution)
}
