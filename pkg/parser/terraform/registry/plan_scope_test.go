/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package registry

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/stretchr/testify/require"
)

// twoRootsRegistry registers two Terraform roots sharing addresses, each calling a local module,
// plus a downloaded remote module and a nested local module.
func twoRootsRegistry() *AddressRegistry {
	r := New()
	for _, root := range []string{"/repo/env/staging", "/repo/env/prod"} {
		r.Register("aws_s3_bucket.logs", Location{FilePath: root + "/main.tf", Line: 1})
		r.Register("module.network", Location{FilePath: root + "/main.tf", Line: 10})
		r.Register("var.region", Location{FilePath: root + "/variables.tf", Line: 1})
	}
	// Only prod declares the replica bucket and the iam module.
	r.Register("aws_s3_bucket.replica", Location{FilePath: "/repo/env/prod/main.tf", Line: 5})
	r.Register("module.iam", Location{FilePath: "/repo/env/prod/main.tf", Line: 20})

	r.Register("aws_vpc.this", Location{FilePath: "/repo/modules/network/main.tf", Line: 1})
	r.Register("var.cidr", Location{FilePath: "/repo/modules/network/variables.tf", Line: 3})
	r.Register("module.subnets", Location{FilePath: "/repo/modules/network/main.tf", Line: 8})
	r.Register("aws_subnet.this", Location{FilePath: "/repo/modules/subnets/main.tf", Line: 2})

	r.Register("aws_iam_role.this", Location{FilePath: "/cache/iam/role/main.tf", Line: 4})
	r.Register("var.role_name", Location{FilePath: "/cache/iam/role/variables.tf", Line: 1})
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
	r.SetRemoteModules(func(callerDir, source, version, name string) (string, bool) {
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
		want    Location
	}{
		{"aws_s3_bucket.logs", Location{FilePath: "/repo/env/prod/main.tf", Line: 1}},
		{"module.network", Location{FilePath: "/repo/env/prod/main.tf", Line: 10}},
		{"module.network.aws_vpc.this", Location{FilePath: "/repo/modules/network/main.tf", Line: 1}},
		{"module.network.var.cidr", Location{FilePath: "/repo/modules/network/variables.tf", Line: 3}},
		{"module.network.module.subnets", Location{FilePath: "/repo/modules/network/main.tf", Line: 8}},
		{`module.network.module.subnets.aws_subnet.this["a"]`, Location{FilePath: "/repo/modules/subnets/main.tf", Line: 2}},
		{"module.iam.aws_iam_role.this", Location{FilePath: "/cache/iam/role/main.tf", Line: 4}},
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
	r = New()
	for _, root := range []string{"/repo/env/b", "/repo/env/a"} {
		r.Register("aws_s3_bucket.logs", Location{FilePath: root + "/main.tf", Line: 1})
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

	r.Register("aws_s3_bucket.extra", Location{FilePath: "/repo/env/prod/extra.tf", Line: 1})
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
	unrelated := func(r *AddressRegistry) {
		// A local directory declaring the same block as the remote module.
		r.Register("aws_iam_role.this", Location{FilePath: "/repo/unrelated/main.tf", Line: 1})
		r.Register("var.role_name", Location{FilePath: "/repo/unrelated/main.tf", Line: 5})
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
	r.SetRemoteModules(func(callerDir, source, version, name string) (string, bool) {
		return "/cache/iam/role", callerDir == "/repo/env/prod" && version == "5.0.0" && name == "iam"
	}, []string{"/cache/iam"})
	got, ok := r.ScopeForPlan("/repo/plans/prod.json", call).Lookup("module.iam.aws_iam_role.this")
	require.True(t, ok)
	require.Equal(t, "/cache/iam/role/main.tf", got.FilePath)

	// A call the resolver does not know is matched by content among downloaded modules only.
	r = twoRootsRegistry()
	unrelated(r)
	r.SetRemoteModules(func(string, string, string, string) (string, bool) { return "", false }, []string{"/cache"})
	got, ok = r.ScopeForPlan("/repo/plans/prod.json", call).Lookup("module.iam.aws_iam_role.this")
	require.True(t, ok)
	require.Equal(t, "/cache/iam/role/main.tf", got.FilePath)
}

func TestScopeForPlan_VariablesAloneDoNotPinADirectory(t *testing.T) {
	r := New()
	r.Register("var.region", Location{FilePath: "/repo/a/variables.tf", Line: 1})
	r.Register("aws_s3_bucket.logs", Location{FilePath: "/repo/b/main.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/plan.json", func() *ConfigModule {
		return &ConfigModule{Resources: []string{"aws_s3_bucket.other"}, Variables: []string{"region"}}
	})
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	require.Empty(t, scope.RootDir())
}

// Copies of one root declare the same addresses: the plan maps to the copy whose literals agree
// with its constant arguments, and stays unmapped when they agree with both.
func TestScopeForPlan_CopiedRootsByLiterals(t *testing.T) {
	r := New()
	for _, env := range []string{"prod", "staging"} {
		r.Register("aws_s3_bucket.logs", Location{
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

func TestLiterals(t *testing.T) {
	for _, tc := range []struct {
		hcl  cty.Value
		json interface{}
	}{
		{cty.StringVal("logs"), "logs"},
		{cty.NumberIntVal(8080), float64(8080)},
		{cty.NumberFloatVal(0.5), 0.5},
		{cty.True, true},
	} {
		h, ok := Literal(tc.hcl)
		require.True(t, ok)
		j, ok := JSONLiteral(tc.json)
		require.True(t, ok)
		require.Equal(t, h, j)
	}
	_, ok := Literal(cty.UnknownVal(cty.String))
	require.False(t, ok)
	_, ok = JSONLiteral(map[string]interface{}{})
	require.False(t, ok)
}

// A root can hold blocks its plan leaves out, such as another cloud's files. Those extra blocks
// only break a tie: the root whose constants agree with the plan wins over a directory declaring
// the same addresses with fewer extras.
func TestScopeForPlan_ExtraBlocksOnlyBreakTies(t *testing.T) {
	r := New()
	for _, root := range []string{"/repo/own", "/repo/other"} {
		name := strings.TrimPrefix(root, "/repo/")
		r.Register("aws_s3_bucket.b", Location{
			FilePath: root + "/aws.tf", Line: 1, Literals: map[string]string{"bucket": "s:" + name + "-bucket"},
		})
		r.Register("aws_s3_bucket_versioning.b", Location{FilePath: root + "/aws.tf", Line: 5})
	}
	r.Register("google_storage_bucket.g1", Location{FilePath: "/repo/own/gcp.tf", Line: 1})
	r.Register("google_storage_bucket.g2", Location{FilePath: "/repo/own/gcp.tf", Line: 6})
	r.Register("aws_s3_bucket.c", Location{FilePath: "/repo/other/extra.tf", Line: 1})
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
	r := New()
	for root, version := range map[string]string{"/repo/mosaic/prod": "2.0.0", "/repo/cnm/staging": "1.4.0"} {
		r.Register("module.app", Location{
			FilePath: root + "/main.tf", Line: 1,
			Literals: map[string]string{"source": "s:registry.example/app/aws", "version": "s:" + version},
		})
	}
	r.Register("aws_s3_bucket.extra", Location{FilePath: "/repo/mosaic/prod/extra.tf", Line: 1})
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
	a := []Location{
		{FilePath: "/repo/A/aws.tf", Line: 1, Literals: map[string]string{"source": "s:../mods/x", "name": "s:a-bucket"}},
		{FilePath: "/repo/A/azure.tf", Line: 1, Literals: map[string]string{"source": "s:../mods/y", "name": "s:b-bucket"}},
	}
	for _, order := range [][]Location{{a[0], a[1]}, {a[1], a[0]}} {
		r := New()
		for _, location := range order {
			r.Register("module.m", location)
		}
		r.Register("module.m", Location{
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
	r := New()
	for _, env := range []string{"a", "ingest"} {
		root := "/repo/otel-" + env
		r.Register("module.collector", Location{
			FilePath: root + "/main.tf", Line: 1,
			Literals: map[string]string{"source": "s:../mods/collector", "name": "s:otel-" + env},
		})
		r.Register("var.env", Location{FilePath: root + "/variables.tf", Line: 1, Literals: map[string]string{"default": "s:" + env}})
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
	r := New()
	r.Register("aws_s3_bucket.a", Location{FilePath: "/repo/env/x/main.tf", Line: 1})
	r.Register("aws_s3_bucket.b", Location{FilePath: "/repo/env/y/main.tf", Line: 1})
	scope := r.ScopeForPlan("/repo/plans/plan.json", func() *ConfigModule {
		return &ConfigModule{Resources: []string{"aws_s3_bucket.a", "aws_s3_bucket.b"}}
	})
	require.Equal(t, ScopeStrategyAmbiguous, scope.Strategy)
	for _, address := range []string{"aws_s3_bucket.a", "aws_s3_bucket.b"} {
		_, ok := scope.Lookup(address)
		require.False(t, ok, address)
	}
}

// An absolute module source is a local path, as the HCL scan reads it: the directory itself, or,
// for a path from another checkout (a build container's mount), the scanned directory with its
// longest tail.
func TestScopeForPlan_AbsoluteLocalModuleSources(t *testing.T) {
	r := New()
	r.Register("module.app", Location{FilePath: "/repo/env/prod/main.tf", Line: 1})
	r.Register("aws_s3_bucket.this", Location{FilePath: "/repo/modules/app/main.tf", Line: 1})
	for i, source := range []string{"/repo/modules/app", "file:///repo/modules/app", "/cnab/app/terraform/modules/app"} {
		scope := r.ScopeForPlan(fmt.Sprintf("/repo/env/prod/plan%d.json", i), func() *ConfigModule {
			return &ConfigModule{ModuleCalls: map[string]ConfigModuleCall{"app": {
				Source: source, Module: &ConfigModule{Resources: []string{"aws_s3_bucket.this"}},
			}}}
		})
		dir, ok := scope.ModuleDir("module.app")
		require.True(t, ok, source)
		require.Equal(t, "/repo/modules/app", dir, source)
		_, found := scope.Lookup("module.app.aws_s3_bucket.this")
		require.True(t, found, source)
	}
}

// A .tf file an OpenTofu file of the same name shadows is not read: its blocks neither score its
// directory nor locate a finding.
func TestScopeForPlan_TofuShadowedFiles(t *testing.T) {
	r := New()
	r.Register("aws_s3_bucket.logs", Location{FilePath: "/repo/app/main.tf", Line: 1, Literals: map[string]string{"acl": "s:private"}})
	r.Register("aws_s3_bucket.logs", Location{FilePath: "/repo/app/main.tofu", Line: 2, Literals: map[string]string{"acl": "s:public-read"}})
	r.Register("aws_s3_bucket.logs", Location{FilePath: "/repo/other/main.tf", Line: 1, Literals: map[string]string{"acl": "s:private"}})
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
	for _, override := range []string{"b:true", NonLiteral} {
		r := New()
		for _, root := range []string{"/repo/a", "/repo/b"} {
			r.Register("aws_instance.web", Location{FilePath: root + "/main.tf", Line: 1, Literals: map[string]string{"monitoring": "b:false"}})
		}
		r.Register("aws_instance.web", Location{FilePath: "/repo/a/override.tf", Line: 1, Literals: map[string]string{"monitoring": override}})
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
	r := New()
	r.Register("aws_s3_bucket.logs", Location{FilePath: "/repo/app/main.tf", Line: 1})
	r.Register("aws_s3_bucket.other", Location{FilePath: "/repo/app/main.tofu", Line: 1})
	scope := r.ScopeForPlan("/repo/app/plan.json", func() *ConfigModule { return &ConfigModule{Resources: []string{"aws_instance.none"}} })
	require.Equal(t, ScopeStrategyProximity, scope.Strategy)
	_, ok := scope.Lookup("aws_s3_bucket.logs")
	require.False(t, ok)
	_, ok = scope.Lookup("aws_s3_bucket.other")
	require.True(t, ok)
}
