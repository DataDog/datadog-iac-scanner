/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package planmap

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// twoRootsRegistry registers two Terraform roots sharing addresses, each calling a local module,
// plus a downloaded remote module and a nested local module.
func twoRootsRegistry() *testRegistry {
	r := newTestRegistry()
	for _, root := range []string{"/repo/env/staging", "/repo/env/prod"} {
		r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: root + "/main.tf", Line: 1})
		r.Register(context.Background(), "module.network", registry.Location{FilePath: root + "/main.tf", Line: 10})
		r.Register(context.Background(), "var.region", registry.Location{FilePath: root + "/variables.tf", Line: 1})
	}
	// Only prod declares the replica bucket and the iam module.
	r.Register(context.Background(), "aws_s3_bucket.replica", registry.Location{FilePath: "/repo/env/prod/main.tf", Line: 5})
	r.Register(context.Background(), "module.iam", registry.Location{FilePath: "/repo/env/prod/main.tf", Line: 20})

	r.Register(context.Background(), "aws_vpc.this", registry.Location{FilePath: "/repo/modules/network/main.tf", Line: 1})
	r.Register(context.Background(), "var.cidr", registry.Location{FilePath: "/repo/modules/network/variables.tf", Line: 3})
	r.Register(context.Background(), "module.subnets", registry.Location{FilePath: "/repo/modules/network/main.tf", Line: 8})
	r.Register(context.Background(), "aws_subnet.this", registry.Location{FilePath: "/repo/modules/subnets/main.tf", Line: 2})

	r.Register(context.Background(), "aws_iam_role.this", registry.Location{FilePath: "/cache/iam/role/main.tf", Line: 4})
	r.Register(context.Background(), "var.role_name", registry.Location{FilePath: "/cache/iam/role/variables.tf", Line: 1})
	return r
}

func prodConfig() *ConfigModule {
	return &ConfigModule{
		Resources: []string{"aws_s3_bucket.logs", "aws_s3_bucket.replica"},
		Variables: []string{"region"},
		ModuleCalls: map[string]ConfigModuleCall{
			"network": {Source: "../../modules/network", Module: &ConfigModule{
				Resources: []string{"aws_vpc.this"},
				Variables: []string{"cidr"},
				ModuleCalls: map[string]ConfigModuleCall{
					"subnets": {Source: "../subnets", Module: &ConfigModule{Resources: []string{"aws_subnet.this"}}},
				},
			}},
			"iam": {Source: "terraform-aws-modules/iam/aws//modules/role", Module: &ConfigModule{
				Resources: []string{"aws_iam_role.this"},
				Variables: []string{"role_name"},
			}},
		},
	}
}

func TestScopeForPlan_SharedPlansDirectory(t *testing.T) {
	r := twoRootsRegistry()
	r.remoteModules(func(callerDir, source, version, name string) (string, bool) {
		if callerDir == "/repo/env/prod" && source == "terraform-aws-modules/iam/aws//modules/role" && name == "iam" {
			return "/cache/iam/role", true
		}
		return "", false
	}, []string{"/cache/iam"})
	// The plan is kept apart from its root: path proximity says nothing, content says prod.
	scope := r.ScopeForPlan("/repo/plans/prod.tfplan.json", func() *ConfigModule { return prodConfig() })
	require.Equal(t, ScopeStrategyContent, scope.Strategy)
	require.Equal(t, "/repo/env/prod", scope.RootDir())

	tests := []struct {
		address string
		want    registry.Location
	}{
		{"aws_s3_bucket.logs", registry.Location{FilePath: "/repo/env/prod/main.tf", Line: 1}},
		{"module.network", registry.Location{FilePath: "/repo/env/prod/main.tf", Line: 10}},
		{"module.network.aws_vpc.this", registry.Location{FilePath: "/repo/modules/network/main.tf", Line: 1}},
		{"module.network.var.cidr", registry.Location{FilePath: "/repo/modules/network/variables.tf", Line: 3}},
		{"module.network.module.subnets", registry.Location{FilePath: "/repo/modules/network/main.tf", Line: 8}},
		{`module.network.module.subnets.aws_subnet.this["a"]`, registry.Location{FilePath: "/repo/modules/subnets/main.tf", Line: 2}},
		{"module.iam.aws_iam_role.this", registry.Location{FilePath: "/cache/iam/role/main.tf", Line: 4}},
	}
	for _, tt := range tests {
		got, ok := scope.Lookup(tt.address)
		require.True(t, ok, tt.address)
		require.Equal(t, tt.want, got, tt.address)
	}

	// An address the root does not declare is not looked up in another root.
	_, ok := scope.Lookup("aws_s3_bucket.unknown")
	require.False(t, ok)
}

func TestScopeForPlan_TieBrokenByProximity(t *testing.T) {
	r := twoRootsRegistry()
	staging := &ConfigModule{
		Resources:   []string{"aws_s3_bucket.logs"},
		Variables:   []string{"region"},
		ModuleCalls: map[string]ConfigModuleCall{"network": {Source: "../../modules/network"}},
	}

	// Staging's content matches staging exactly and prod with one foreign block less well.
	scope := r.ScopeForPlan("/repo/plans/staging.json", func() *ConfigModule { return staging })
	require.Equal(t, ScopeStrategyContent, scope.Strategy)
	require.Equal(t, "/repo/env/staging", scope.RootDir())

	// With identical roots, proximity to the plan decides, then the path order.
	r = newTestRegistry()
	for _, root := range []string{"/repo/env/b", "/repo/env/a"} {
		r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: root + "/main.tf", Line: 1})
	}
	single := &ConfigModule{Resources: []string{"aws_s3_bucket.logs"}}
	near := r.ScopeForPlan("/repo/env/b/plan.json", func() *ConfigModule { return single })
	require.Equal(t, ScopeStrategyContentProximity, near.Strategy)
	require.Equal(t, "/repo/env/b", near.RootDir())
	// Identical roots as close to the plan: no root is guessed, nor any duplicate address.
	apart := r.ScopeForPlan("/repo/plans/plan.json", func() *ConfigModule { return single })
	require.Equal(t, ScopeStrategyAmbiguous, apart.Strategy)
	require.Empty(t, apart.RootDir())
	_, ok := apart.Lookup("aws_s3_bucket.logs")
	require.False(t, ok)
}

func TestScopeForPlan_NoContentMatchFallsBackToProximity(t *testing.T) {
	r := twoRootsRegistry()
	scope := r.ScopeForPlan("/repo/env/staging/plan.json", func() *ConfigModule { return &ConfigModule{Resources: []string{"aws_instance.other"}} })
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	require.Empty(t, scope.RootDir())
	got, ok := scope.Lookup("aws_s3_bucket.logs")
	require.True(t, ok)
	require.Equal(t, "/repo/env/staging/main.tf", got.FilePath)

	nilScope := r.ScopeForPlan("/repo/env/prod/plan.json", func() *ConfigModule { return nil })
	require.Equal(t, ScopeStrategyProximity, nilScope.Strategy)
}

func TestScopeForPlan_MemoizedAndInvalidated(t *testing.T) {
	r := twoRootsRegistry()
	first := r.ScopeForPlan("/repo/plans/prod.json", func() *ConfigModule { return prodConfig() })
	require.Same(t, first, r.ScopeForPlan("/repo/plans/prod.json", func() *ConfigModule { return nil }), "a plan file is resolved once")

	r.Register(context.Background(), "aws_s3_bucket.extra", registry.Location{FilePath: "/repo/env/prod/extra.tf", Line: 1})
	require.NotSame(t, first, r.ScopeForPlan("/repo/plans/prod.json", func() *ConfigModule { return prodConfig() }), "new registrations drop the memo")
}

func TestSplitModulePath(t *testing.T) {
	tests := []struct{ address, modulePath, local string }{
		{"aws_s3_bucket.logs", "", "aws_s3_bucket.logs"},
		{"data.aws_iam_policy_document.p", "", "data.aws_iam_policy_document.p"},
		{"module.vpc", "", "module.vpc"},
		{"module.vpc.aws_subnet.s", "module.vpc", "aws_subnet.s"},
		{"module.a.module.b", "module.a", "module.b"},
		{"module.a.module.b.var.x", "module.a.module.b", "var.x"},
	}
	for _, tt := range tests {
		modulePath, local := SplitModulePath(tt.address)
		require.Equal(t, tt.modulePath, modulePath, tt.address)
		require.Equal(t, tt.local, local, tt.address)
	}
}

func TestScopeForPlan_RemoteModules(t *testing.T) {
	call := func() *ConfigModule {
		return &ConfigModule{
			Resources: []string{"aws_s3_bucket.logs", "aws_s3_bucket.replica"},
			ModuleCalls: map[string]ConfigModuleCall{"iam": {
				Source: "terraform-aws-modules/iam/aws//modules/role", Version: "5.0.0",
				Module: &ConfigModule{Resources: []string{"aws_iam_role.this"}, Variables: []string{"role_name"}},
			}},
		}
	}
	unrelated := func(r *testRegistry) {
		// A local directory declaring the same block as the remote module.
		r.Register(context.Background(), "aws_iam_role.this", registry.Location{FilePath: "/repo/unrelated/main.tf", Line: 1})
		r.Register(context.Background(), "var.role_name", registry.Location{FilePath: "/repo/unrelated/main.tf", Line: 5})
	}

	// Without the downloaded module, a non-local call never resolves to a local directory: its
	// findings fall back to the call site.
	r := twoRootsRegistry()
	unrelated(r)
	_, ok := r.ScopeForPlan("/repo/plans/prod.json", call).Lookup("module.iam.aws_iam_role.this")
	require.False(t, ok)

	// The scan's download location resolves the call, version included.
	r = twoRootsRegistry()
	unrelated(r)
	r.remoteModules(func(callerDir, source, version, name string) (string, bool) {
		return "/cache/iam/role", callerDir == "/repo/env/prod" && version == "5.0.0" && name == "iam"
	}, []string{"/cache/iam"})
	got, ok := r.ScopeForPlan("/repo/plans/prod.json", call).Lookup("module.iam.aws_iam_role.this")
	require.True(t, ok)
	require.Equal(t, "/cache/iam/role/main.tf", got.FilePath)

	// A copy downloaded for another version of the call is not used: the call maps to the copy the
	// scan downloaded for its own version.
	r = twoRootsRegistry()
	r.Register(context.Background(), "aws_iam_role.this", registry.Location{FilePath: "/cache/iam-4/role/main.tf", Line: 4})
	r.remoteModules(func(_, _, version, _ string) (string, bool) {
		dir, ok := map[string]string{"5.0.0": "/cache/iam/role", "4.0.0": "/cache/iam-4/role"}[version]
		return dir, ok
	}, []string{"/cache"})
	for version, want := range map[string]string{"5.0.0": "/cache/iam/role/main.tf", "4.0.0": "/cache/iam-4/role/main.tf"} {
		got, ok = r.ScopeForPlan("/repo/plans/prod-"+version+".json", func() *ConfigModule {
			module := call()
			iam := module.ModuleCalls["iam"]
			iam.Version = version
			module.ModuleCalls["iam"] = iam
			return module
		}).Lookup("module.iam.aws_iam_role.this")
		require.True(t, ok, version)
		require.Equal(t, want, got.FilePath, version)
	}

	// A call the resolver does not know is matched by content among downloaded modules only.
	r = twoRootsRegistry()
	unrelated(r)
	r.remoteModules(func(string, string, string, string) (string, bool) { return "", false }, []string{"/cache"})
	got, ok = r.ScopeForPlan("/repo/plans/prod.json", call).Lookup("module.iam.aws_iam_role.this")
	require.True(t, ok)
	require.Equal(t, "/cache/iam/role/main.tf", got.FilePath)
}

// A downloaded module is outside the scanned code: it is never taken as a plan's root, even when
// no scanned directory declares the plan's addresses.
func TestScopeForPlan_DownloadedModuleIsNeverRoot(t *testing.T) {
	r := newTestRegistry()
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/cache/downloaded/main.tf", Line: 1})
	r.remoteModules(func(string, string, string, string) (string, bool) { return "", false }, []string{"/cache"})
	scope := r.ScopeForPlan("/repo/plans/plan.json", func() *ConfigModule { return &ConfigModule{Resources: []string{"aws_s3_bucket.logs"}} })
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	require.Empty(t, scope.RootDir())
}

func TestScopeForPlan_VariablesAloneDoNotPinADirectory(t *testing.T) {
	r := newTestRegistry()
	r.Register(context.Background(), "var.region", registry.Location{FilePath: "/repo/a/variables.tf", Line: 1})
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/b/main.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/plan.json", func() *ConfigModule {
		return &ConfigModule{Resources: []string{"aws_s3_bucket.other"}, Variables: []string{"region"}}
	})
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	require.Empty(t, scope.RootDir())
}

// Copies of one root declare the same addresses: the plan maps to the copy whose literals agree
// with its constant arguments, and stays unmapped when they agree with both.
func TestScopeForPlan_CopiedRootsByLiterals(t *testing.T) {
	r := newTestRegistry()
	for _, env := range []string{"prod", "staging"} {
		r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{
			FilePath: "/repo/env/" + env + "/main.tf", Line: 1,
			Literals: map[string]string{"bucket": "s:" + env + "-logs", "acl": "s:private"},
		})
	}
	plan := func(path string, literals map[string]string) *PlanScope {
		return r.ScopeForPlan(path, func() *ConfigModule {
			return &ConfigModule{
				Resources: []string{"aws_s3_bucket.logs"}, ModuleCalls: map[string]ConfigModuleCall{},
				Literals: map[string]map[string]string{"aws_s3_bucket.logs": literals},
			}
		})
	}
	staging := plan("/repo/plans/staging.json", map[string]string{"bucket": "s:staging-logs", "acl": "s:private"})
	require.Equal(t, "/repo/env/staging", staging.RootDir())
	both := plan("/repo/plans/both.json", map[string]string{"acl": "s:private"})
	require.Empty(t, both.RootDir(), "literals agreeing with both copies leave the plan unmapped")
	require.Equal(t, ScopeStrategyAmbiguous, both.Strategy)
}

// only break a tie: the root whose constants agree with the plan wins over a directory declaring
// the same addresses with fewer extras.
func TestScopeForPlan_ExtraBlocksOnlyBreakTies(t *testing.T) {
	r := newTestRegistry()
	for _, root := range []string{"/repo/own", "/repo/other"} {
		name := strings.TrimPrefix(root, "/repo/")
		r.Register(context.Background(), "aws_s3_bucket.b", registry.Location{
			FilePath: root + "/aws.tf", Line: 1, Literals: map[string]string{"bucket": "s:" + name + "-bucket"},
		})
		r.Register(context.Background(), "aws_s3_bucket_versioning.b", registry.Location{FilePath: root + "/aws.tf", Line: 5})
	}
	r.Register(context.Background(), "google_storage_bucket.g1", registry.Location{FilePath: "/repo/own/gcp.tf", Line: 1})
	r.Register(context.Background(), "google_storage_bucket.g2", registry.Location{FilePath: "/repo/own/gcp.tf", Line: 6})
	r.Register(context.Background(), "aws_s3_bucket.c", registry.Location{FilePath: "/repo/other/extra.tf", Line: 1})
	plan := func(path, bucket string) *PlanScope {
		return r.ScopeForPlan(path, func() *ConfigModule {
			return &ConfigModule{
				Resources: []string{"aws_s3_bucket.b", "aws_s3_bucket_versioning.b"},
				Literals:  map[string]map[string]string{"aws_s3_bucket.b": {"bucket": "s:" + bucket}},
			}
		})
	}

	own := plan("/repo/own/plan.tfplan.json", "own-bucket")
	require.Equal(t, ScopeStrategyContent, own.Strategy)
	require.Equal(t, "/repo/own", own.RootDir())
	// The constants decide even away from both roots.
	apart := plan("/repo/plans/own.tfplan.json", "own-bucket")
	require.Equal(t, "/repo/own", apart.RootDir())
	// Constants agreeing with neither: proximity, then the fewest extras.
	near := plan("/repo/own/unknown.tfplan.json", "unknown")
	require.Equal(t, "/repo/own", near.RootDir())
	far := plan("/repo/plans/unknown.tfplan.json", "unknown")
	require.Equal(t, "/repo/other", far.RootDir())
}

// Roots calling the same modules are told apart by the source and version of the calls, before
// the blocks the plan leaves out.
func TestScopeForPlan_ModuleCallVersions(t *testing.T) {
	r := newTestRegistry()
	for root, version := range map[string]string{"/repo/mosaic/prod": "2.0.0", "/repo/cnm/staging": "1.4.0"} {
		r.Register(context.Background(), "module.app", registry.Location{
			FilePath: root + "/main.tf", Line: 1,
			Literals: map[string]string{"source": "s:registry.example/app/aws", "version": "s:" + version},
		})
	}
	r.Register(context.Background(), "aws_s3_bucket.extra", registry.Location{FilePath: "/repo/mosaic/prod/extra.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/plans/mosaic.json", func() *ConfigModule {
		return &ConfigModule{ModuleCalls: map[string]ConfigModuleCall{
			"app": {Source: "registry.example/app/aws", Version: "2.0.0"},
		}}
	})
	require.Equal(t, ScopeStrategyContent, scope.Strategy)
	require.Equal(t, "/repo/mosaic/prod", scope.RootDir())
}

// A root can declare one module call name in several files, such as one per cloud. Its best
// agreeing block counts, whatever order the files were read in.
func TestScopeForPlan_DuplicateModuleCallsScoreTheirBestBlock(t *testing.T) {
	a := []registry.Location{
		{FilePath: "/repo/A/aws.tf", Line: 1, Literals: map[string]string{"source": "s:../mods/x", "name": "s:a-bucket"}},
		{FilePath: "/repo/A/azure.tf", Line: 1, Literals: map[string]string{"source": "s:../mods/y", "name": "s:b-bucket"}},
	}
	for _, order := range [][]registry.Location{{a[0], a[1]}, {a[1], a[0]}} {
		r := newTestRegistry()
		for _, location := range order {
			r.Register(context.Background(), "module.m", location)
		}
		r.Register(context.Background(), "module.m", registry.Location{
			FilePath: "/repo/B/main.tf", Line: 1, Literals: map[string]string{"source": "s:../mods/x", "name": "s:other-bucket"},
		})
		scope := r.ScopeForPlan("/repo/plans/A.tfplan.json", func() *ConfigModule {
			return &ConfigModule{ModuleCalls: map[string]ConfigModuleCall{
				"m": {Source: "../mods/x", Literals: map[string]string{"name": "s:a-bucket"}},
			}}
		})
		require.Equal(t, ScopeStrategyContent, scope.Strategy, "registered %s first", order[0].FilePath)
		require.Equal(t, "/repo/A", scope.RootDir(), "registered %s first", order[0].FilePath)
	}
}

// Roots made only of module calls to the same source are told apart by the calls' constant
// arguments and by variable defaults; with neither, they stay tied.
func TestScopeForPlan_ModuleOnlyRoots(t *testing.T) {
	r := newTestRegistry()
	for _, env := range []string{"a", "ingest"} {
		root := "/repo/otel-" + env
		r.Register(context.Background(), "module.collector", registry.Location{
			FilePath: root + "/main.tf", Line: 1,
			Literals: map[string]string{"source": "s:../mods/collector", "name": "s:otel-" + env},
		})
		r.Register(context.Background(), "var.env", registry.Location{FilePath: root + "/variables.tf", Line: 1, Literals: map[string]string{"default": "s:" + env}})
	}
	plan := func(path string, args, defaults map[string]string) *PlanScope {
		return r.ScopeForPlan(path, func() *ConfigModule {
			return &ConfigModule{
				Variables:        []string{"env"},
				VariableDefaults: defaults,
				ModuleCalls: map[string]ConfigModuleCall{
					"collector": {Source: "../mods/collector", Literals: args},
				},
			}
		})
	}
	require.Equal(t, "/repo/otel-ingest", plan("/repo/plans/1.json", map[string]string{"name": "s:otel-ingest"}, nil).RootDir())
	require.Equal(t, "/repo/otel-a", plan("/repo/plans/2.json", nil, map[string]string{"env": "s:a"}).RootDir())
	tied := plan("/repo/plans/3.json", nil, nil)
	require.Equal(t, ScopeStrategyAmbiguous, tied.Strategy)
	require.Empty(t, tied.RootDir())
}

// Roots tied by content may each declare addresses the other lacks: an ambiguous plan maps none of
// them, rather than spreading its findings over both roots.
func TestScopeForPlan_AmbiguousMapsNoAddress(t *testing.T) {
	r := newTestRegistry()
	r.Register(context.Background(), "aws_s3_bucket.a", registry.Location{FilePath: "/repo/env/x/main.tf", Line: 1})
	r.Register(context.Background(), "aws_s3_bucket.b", registry.Location{FilePath: "/repo/env/y/main.tf", Line: 1})
	r.Register(context.Background(), "aws_s3_bucket.m", registry.Location{FilePath: "/repo/modules/m/main.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/plans/plan.json", func() *ConfigModule {
		return &ConfigModule{
			Resources: []string{"aws_s3_bucket.a", "aws_s3_bucket.b"},
			ModuleCalls: map[string]ConfigModuleCall{"m": {
				Source: "../../modules/m", Module: &ConfigModule{Resources: []string{"aws_s3_bucket.m"}},
			}},
		}
	})
	require.Equal(t, ScopeStrategyAmbiguous, scope.Strategy)
	// Nor the addresses of its modules, whose calls no root resolves.
	for _, address := range []string{"aws_s3_bucket.a", "aws_s3_bucket.b", "module.m.aws_s3_bucket.m"} {
		_, ok := scope.Lookup(address)
		require.False(t, ok, address)
	}
}

// An absolute module source is a local path, as the HCL scan reads it: the directory itself, or,
// for a path from another checkout (a build container's mount), the scanned directory with its
// longest tail.
func TestScopeForPlan_AbsoluteLocalModuleSources(t *testing.T) {
	r := newTestRegistry()
	r.Register(context.Background(), "module.app", registry.Location{FilePath: "/repo/env/prod/main.tf", Line: 1})
	r.Register(context.Background(), "aws_s3_bucket.this", registry.Location{FilePath: "/repo/modules/app/main.tf", Line: 1})
	for i, source := range []string{"/repo/modules/app", "file:///repo/modules/app", "/cnab/app/terraform/modules/app"} {
		scope := r.ScopeForPlan(fmt.Sprintf("/repo/env/prod/plan%d.json", i), func() *ConfigModule {
			return &ConfigModule{ModuleCalls: map[string]ConfigModuleCall{"app": {
				Source: source, Module: &ConfigModule{Resources: []string{"aws_s3_bucket.this"}},
			}}}
		})
		got, found := scope.Lookup("module.app.aws_s3_bucket.this")
		require.True(t, found, source)
		require.Equal(t, "/repo/modules/app/main.tf", got.FilePath, source)
	}
}

// A .tf file an OpenTofu file of the same name shadows is not read: its blocks neither score its
// directory nor locate a finding.
func TestScopeForPlan_TofuShadowedFiles(t *testing.T) {
	r := newTestRegistry()
	r.configFiles(readFiles("/repo/app/main.tofu", "/repo/other/main.tf"))
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/app/main.tf", Line: 1, Literals: map[string]string{"acl": "s:private"}})
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/app/main.tofu", Line: 2, Literals: map[string]string{"acl": "s:public-read"}})
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/other/main.tf", Line: 1, Literals: map[string]string{"acl": "s:private"}})
	scope := r.ScopeForPlan("/repo/plans/plan.json", func() *ConfigModule {
		return &ConfigModule{
			Resources: []string{"aws_s3_bucket.logs"},
			Literals:  map[string]map[string]string{"aws_s3_bucket.logs": {"acl": "s:private"}},
		}
	})
	require.Equal(t, ScopeStrategyContent, scope.Strategy, "the shadowed main.tf does not tie app with other")
	require.Equal(t, "/repo/other", scope.RootDir())

	app := r.ScopeForPlan("/repo/app/plan.json", func() *ConfigModule {
		return &ConfigModule{
			Resources: []string{"aws_s3_bucket.logs"},
			Literals:  map[string]map[string]string{"aws_s3_bucket.logs": {"acl": "s:public-read"}},
		}
	})
	require.Equal(t, "/repo/app", app.RootDir())
	location, ok := app.Lookup("aws_s3_bucket.logs")
	require.True(t, ok)
	require.Equal(t, "/repo/app/main.tofu", location.FilePath)
}

// Roots are scored on the values Terraform merges: an override file's argument replaces the
// primary block's, whether it is a literal or not.
func TestScopeForPlan_EffectiveOverrideLiterals(t *testing.T) {
	for _, override := range []string{"b:true", registry.NonLiteral} {
		r := newTestRegistry()
		for _, root := range []string{"/repo/a", "/repo/b"} {
			r.Register(context.Background(), "aws_instance.web", registry.Location{FilePath: root + "/main.tf", Line: 1, Literals: map[string]string{"monitoring": "b:false"}})
		}
		r.Register(context.Background(), "aws_instance.web", registry.Location{FilePath: "/repo/a/override.tf", Line: 1, Literals: map[string]string{"monitoring": override}})
		scope := r.ScopeForPlan("/repo/a/plan.json", func() *ConfigModule {
			return &ConfigModule{
				Resources: []string{"aws_instance.web"},
				Literals:  map[string]map[string]string{"aws_instance.web": {"monitoring": "b:false"}},
			}
		})
		require.Equal(t, ScopeStrategyContent, scope.Strategy, override)
		require.Equal(t, "/repo/b", scope.RootDir(), override)
	}
}

// The registry-wide fallback leaves out .tf files OpenTofu files of the same name shadow, too.
func TestScopeForPlan_FallbackSkipsTofuShadowedFiles(t *testing.T) {
	r := newTestRegistry()
	r.configFiles(readFiles("/repo/app/main.tofu"))
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/app/main.tf", Line: 1})
	r.Register(context.Background(), "aws_s3_bucket.other", registry.Location{FilePath: "/repo/app/main.tofu", Line: 1})
	scope := r.ScopeForPlan("/repo/app/plan.json", func() *ConfigModule { return &ConfigModule{Resources: []string{"aws_instance.none"}} })
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	_, ok := scope.Lookup("aws_s3_bucket.logs")
	require.False(t, ok)
	_, ok = scope.Lookup("aws_s3_bucket.other")
	require.True(t, ok)
}

// A main.tofu declaring no registered block (only locals, say) still shadows main.tf: what the
// evaluation reads decides, not which files registered blocks.
func TestScopeForPlan_TofuWithoutRegisteredBlocksShadows(t *testing.T) {
	r := newTestRegistry()
	r.configFiles(readFiles("/repo/app/main.tofu"))
	r.Register(context.Background(), "aws_s3_bucket.logs", registry.Location{FilePath: "/repo/app/main.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/app/plan.json", func() *ConfigModule { return &ConfigModule{Resources: []string{"aws_s3_bucket.logs"}} })
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	_, ok := scope.Lookup("aws_s3_bucket.logs")
	require.False(t, ok)
}

// readFiles is a ConfigSelector reading files, and nothing else, in their directories.
func readFiles(files ...string) ConfigSelector {
	return func(dir string) ([]string, bool) {
		var selected []string
		for _, file := range files {
			if path.Dir(file) == filepath.ToSlash(dir) {
				selected = append(selected, file)
			}
		}
		return selected, true
	}
}

// A scan registers the blocks of the files it parses in parallel, then, once every file is parsed,
// resolves plan scopes and looks plan addresses up in parallel. Run with -race.
func TestConcurrentAccess(t *testing.T) {
	const roots = 32
	reg := newTestRegistry()
	mainTF := func(i int) string { return fmt.Sprintf("/repo/env/%d/main.tf", i) }
	var wg sync.WaitGroup
	for i := range roots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reg.Register(context.Background(), "aws_instance.web", registry.Location{FilePath: mainTF(i), Line: 1})
			reg.Register(context.Background(), fmt.Sprintf("aws_s3_bucket.b%d", i), registry.Location{FilePath: mainTF(i), Line: 5})
		}()
	}
	wg.Wait()
	mapper := New(reg.AddressRegistry, Options{})

	// Each root's plan is resolved by two goroutines at once, so a scope is built and memoized
	// while others are read.
	for i := range 2 * roots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			root := i % roots
			scope := mapper.ScopeForPlan(context.Background(), fmt.Sprintf("/repo/plans/%d.json", root), func() *ConfigModule {
				return &ConfigModule{Resources: []string{"aws_instance.web", fmt.Sprintf("aws_s3_bucket.b%d", root)}}
			})
			got, ok := scope.Lookup("aws_instance.web[0]")
			assert.True(t, ok, root)
			assert.Equal(t, mainTF(root), got.FilePath, root)
		}()
	}
	wg.Wait()
}

// A plan in a shared directory is as close to two roots declaring the same address: the location
// picked does not depend on the order the candidates come in, which concurrent parsing does not fix.
func TestChooseBestLocation_TieIsDeterministic(t *testing.T) {
	a := registry.Location{FilePath: "/project/env/a/main.tf", Line: 3, Column: 1}
	b := registry.Location{FilePath: "/project/env/b/main.tf", Line: 3, Column: 1}
	scope := "/project/plans/plan.tfplan.json"
	require.Equal(t, commonPathLength(a.FilePath, scope), commonPathLength(b.FilePath, scope), "a tie")
	require.Equal(t, a, chooseBestLocation([]registry.Location{a, b}, scope))
	require.Equal(t, a, chooseBestLocation([]registry.Location{b, a}, scope))
}

// TestCommonPathLength verifies the path similarity calculation
func TestCommonPathLength(t *testing.T) {
	tests := []struct {
		name     string
		path1    string
		path2    string
		expected int
	}{
		{
			// Same directory ("/a/b/c"): exact match, scored higher than any prefix match.
			name:     "identical paths",
			path1:    "/a/b/c/file.tf",
			path2:    "/a/b/c/file.tf",
			expected: 5, // len(["", "a", "b", "c"]) + 1
		},
		{
			// Different filenames don't matter: both directories are "/a/b/c".
			name:     "same directory different files",
			path1:    "/a/b/c/file1.tf",
			path2:    "/a/b/c/file2.tf",
			expected: 5,
		},
		{
			// Directories "/a/b/c" vs "/a/b/d": share "", "a", "b" (3), diverge at "c"/"d".
			name:     "different directories same parent",
			path1:    "/a/b/c/file1.tf",
			path2:    "/a/b/d/file2.tf",
			expected: 3,
		},
		{
			// Directories "/x/y/z" vs "/a/b/c": share only the leading "".
			name:     "completely different paths",
			path1:    "/x/y/z/file.tf",
			path2:    "/a/b/c/file.tf",
			expected: 1,
		},
		{
			// Same directory once backslashes are normalized: "C:/Users/test".
			name:     "windows paths normalized",
			path1:    "C:\\Users\\test\\file.tf",
			path2:    "C:/Users/test/file.tf",
			expected: 4, // len(["C:", "Users", "test"]) + 1
		},
		{
			// A parent/child directory relationship must score below an exact match,
			// even though "/project/plan" shares every component of "/project".
			name:     "parent directory is not an exact match",
			path1:    "/project/main.tf",
			path2:    "/project/plan/resource.tf",
			expected: 2, // len(["", "project"]), no exact-match bonus
		},
		{
			// The scope file's own directory outscores the sibling directory named like the scope
			// file (next row): whole segments are compared, not characters.
			name:     "same directory as the scope file",
			path1:    "/project/main.tf",
			path2:    "/project/plan.tfplan.json",
			expected: 3,
		},
		{
			name:     "sibling directory named like the scope file",
			path1:    "/project/plan/resource.tf",
			path2:    "/project/plan.tfplan.json",
			expected: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := commonPathLength(tt.path1, tt.path2)
			if result != tt.expected {
				t.Errorf("commonPathLength(%q, %q) = %d, want %d", tt.path1, tt.path2, result, tt.expected)
			}
		})
	}
}

// testRegistry is a scan's registry and what the scan tells its Mapper, as a test sets them up.
type testRegistry struct {
	*registry.AddressRegistry
	opts   Options
	mapper *Mapper
}

func newTestRegistry() *testRegistry {
	return &testRegistry{AddressRegistry: registry.New()}
}

// remoteModules locates the modules the scan downloaded with resolve, under packageRoots.
func (r *testRegistry) remoteModules(resolve RemoteModuleResolver, packageRoots []string) {
	r.opts.RemoteModule = resolve
	r.opts.IsExternal = func(filePath string) bool {
		for _, root := range packageRoots {
			if strings.HasPrefix(filePath, root+"/") {
				return true
			}
		}
		return false
	}
	r.mapper = nil
}

// configFiles selects the files the evaluation reads with selected.
func (r *testRegistry) configFiles(selected ConfigSelector) {
	r.opts.ConfigFiles = selected
	r.mapper = nil
}

// ScopeForPlan resolves the plan with the scan's Mapper.
func (r *testRegistry) ScopeForPlan(planPath string, root func() *ConfigModule) *PlanScope {
	if r.mapper == nil {
		r.mapper = New(r.AddressRegistry, r.opts)
	}
	return r.mapper.ScopeForPlan(context.Background(), planPath, root)
}

// tfeval names files with the OS separator, which a registered location may not use.
func TestSamePath(t *testing.T) {
	require.True(t, samePath(`C:\repo\override.tf`, "C:/repo/override.tf"))
	require.True(t, samePath("/repo/./override.tf", "/repo/override.tf"))
	require.False(t, samePath(`C:\repo\main.tf`, "C:/repo/override.tf"))
	require.False(t, samePath("", ""))
}
