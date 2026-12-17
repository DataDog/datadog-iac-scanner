/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package addrpattern

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRejects(t *testing.T) {
	for pattern, msg := range map[string]string{
		"":                                 "empty",
		"aws_s3_bucket":                    "`<type>.<name>`",
		"data.aws_vpc":                     "`<type>.<name>`",
		"aws_s3_bucket.logs.extra":         "`<type>.<name>`",
		"module":                           "module name is expected",
		"module[0].x":                      "takes no instance key",
		"aws_s3_bucket[0].logs":            "takes no instance key",
		"aws_s3_bucket.logs[":              "unterminated instance key",
		`aws_s3_bucket.logs["prod`:         "unterminated quoted",
		`aws_s3_bucket.logs["prod"`:        "`]` is expected",
		"aws_s3_bucket.logs[prod]":         "must be a number",
		"aws_s3_bucket.logs[-1]":           "must be a number",
		`aws_s3_bucket.logs["a\q"]`:        "invalid escape",
		"aws_s3_bucket..logs":              "a name is expected",
		"aws_s3_bucket.logs.":              "a name is expected",
		"aws s3.logs":                      "not a valid Terraform name",
		"aws_s3_bucket.lo?s":               "not a valid Terraform name",
		"*":                                "`<type>.<name>`",
		"**.*":                             "`<type>.<name>`",
		"module.x.**.aws_s3_bucket":        "`<type>.<name>`",
		`**["a"].aws_s3_bucket.logs`:       "`**` takes no instance key",
		`aws_s3_bucket.logs["a"]x`:         "unexpected",
		`aws_s3_bucket.logs["\u12"]`:       "invalid escape",
		`aws_s3_bucket.logs["\uD800"]`:     "invalid escape",
		`aws_s3_bucket.logs["\U00110000"]`: "invalid escape",
		`aws_s3_bucket.logs["\UFFFFFFFF"]`: "invalid escape",
		`aws_s3_bucket.logs["\U80000041"]`: "invalid escape",
	} {
		t.Run(pattern, func(t *testing.T) {
			_, err := Parse(pattern)
			require.Error(t, err)
			require.Contains(t, err.Error(), msg)
		})
	}
}

func TestParseAccepts(t *testing.T) {
	for _, pattern := range []string{
		"aws_s3_bucket.logs",
		`aws_s3_bucket.logs["prod"]`,
		"aws_s3_bucket.logs[0]",
		"aws_s3_bucket.logs[*]",
		"aws_s3_bucket.*",
		"*.public",
		"aws_*.public",
		"data.aws_vpc.main",
		"data.*.*",
		"module.network",
		"module.*",
		"module.*.aws_security_group.*",
		`module.vpc["a"].module.subnet[0].aws_subnet.private["x"]`,
		`aws_s3_bucket.logs["*"]`,
		"*.*[0]",
		"*.*",
		"*.*[*]",
		"**",
		"**.aws_s3_bucket.*",
		"module.network.**",
		"module.network.**.aws_subnet.*",
		"**.data.aws_iam_policy_document.*",
		"**.module.inner.**",
		"aws_**.public",
	} {
		t.Run(pattern, func(t *testing.T) {
			p, err := Parse(pattern)
			require.NoError(t, err)
			require.Equal(t, pattern, p.String())
		})
	}
}

func TestParseAddressRejectsPatternsAndPrefixes(t *testing.T) {
	for _, address := range []string{"aws_s3_bucket.*", "aws_s3_bucket.logs[*]", "module.vpc", ""} {
		_, err := ParseAddress(address)
		require.Error(t, err, address)
	}
}

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern, address string
		want             bool
	}{
		// A plain resource and its instances.
		{"aws_s3_bucket.logs", "aws_s3_bucket.logs", true},
		{"aws_s3_bucket.logs", `aws_s3_bucket.logs["prod"]`, true},
		{"aws_s3_bucket.logs", "aws_s3_bucket.logs[3]", true},
		{"aws_s3_bucket.logs[*]", `aws_s3_bucket.logs["prod"]`, true},
		{"aws_s3_bucket.logs", "aws_s3_bucket.logs_old", false},
		{"aws_s3_bucket.logs", "aws_s3_bucket.log", false},
		// Instance keys compare by value and type.
		{`aws_s3_bucket.logs["prod"]`, `aws_s3_bucket.logs["prod"]`, true},
		{`aws_s3_bucket.logs["prod"]`, `aws_s3_bucket.logs["dev"]`, false},
		{`aws_s3_bucket.logs["prod"]`, "aws_s3_bucket.logs", false},
		{"aws_s3_bucket.logs[0]", "aws_s3_bucket.logs[0]", true},
		{"aws_s3_bucket.logs[00]", "aws_s3_bucket.logs[0]", true},
		{"aws_s3_bucket.logs[0]", "aws_s3_bucket.logs[1]", false},
		{`aws_s3_bucket.logs["0"]`, "aws_s3_bucket.logs[0]", false},
		{`aws_s3_bucket.logs["a\"b"]`, `aws_s3_bucket.logs["a\"b"]`, true},
		{`aws_s3_bucket.logs["a\u0041"]`, `aws_s3_bucket.logs["aA"]`, true},
		{`aws_s3_bucket.logs["\U0001F600"]`, `aws_s3_bucket.logs["\U0001F600"]`, true},
		{`aws_s3_bucket.logs["$${x}"]`, `aws_s3_bucket.logs["$${x}"]`, true},
		{`aws_s3_bucket.logs["${x}"]`, `aws_s3_bucket.logs["$${x}"]`, true},
		{`aws_s3_bucket.logs["a.b"]`, `aws_s3_bucket.logs["a.b"]`, true},
		{`aws_s3_bucket.logs["a]b"]`, `aws_s3_bucket.logs["a]b"]`, true},
		// A quoted `*` is a literal key.
		{`aws_s3_bucket.logs["*"]`, `aws_s3_bucket.logs["*"]`, true},
		{`aws_s3_bucket.logs["*"]`, `aws_s3_bucket.logs["prod"]`, false},
		// Wildcards stay within one step.
		{"aws_s3_bucket.*", "aws_s3_bucket.logs", true},
		{"aws_s3_bucket.*", `aws_s3_bucket.logs["x"]`, true},
		{"aws_s3_bucket.*", "aws_iam_role.logs", false},
		{"aws_*.public", "aws_s3_bucket.public", true},
		{"aws_*.public", "google_storage_bucket.public", false},
		{"*_bucket.*", "aws_s3_bucket.public", true},
		{"aws_s3_bucket.l*s", "aws_s3_bucket.logs", true},
		{"aws_s3_bucket.l*s", "aws_s3_bucket.logz", false},
		{"*.public", "aws_s3_bucket.public", true},
		// A resource pattern is relative to the root module: it never matches
		// a resource of a module call, even through a wildcard.
		{"aws_s3_bucket.logs", "module.m.aws_s3_bucket.logs", false},
		{"*.public", "module.public.aws_s3_bucket.x", false},
		{"*.public", "module.x.aws_s3_bucket.public", false},
		// Data sources only match data patterns.
		{"data.aws_vpc.main", "data.aws_vpc.main", true},
		{"aws_vpc.main", "data.aws_vpc.main", false},
		{"data.aws_vpc.main", "aws_vpc.main", false},
		{"*.main", "data.aws_vpc.main", false},
		{"data.*.*", "data.aws_vpc.main", true},
		// `*.*` covers every resource of the root module, and only those.
		{"*.*", "aws_s3_bucket.logs", true},
		{"*.*", `aws_s3_bucket.logs["x"]`, true},
		{"*.*", "data.aws_vpc.main", false},
		{"*.*", "module.m.aws_s3_bucket.logs", false},
		{"module.m.data.aws_vpc.main", "module.m.data.aws_vpc.main", true},
		// A module prefix covers every resource under the call.
		{"module.network", "module.network.aws_vpc.main", true},
		{"module.network", `module.network["a"].aws_vpc.main`, true},
		{"module.network[*]", `module.network["a"].aws_vpc.main`, true},
		{"module.network", "module.network.module.subnet[0].aws_subnet.x", true},
		{"module.network", "module.network.data.aws_vpc.main", true},
		{"module.network", "module.network2.aws_vpc.main", false},
		{"module.network", "module.other.module.network.aws_vpc.main", false},
		{"module.network", "aws_vpc.main", false},
		{`module.network["a"]`, `module.network["a"].aws_vpc.main`, true},
		{`module.network["a"]`, `module.network["b"].aws_vpc.main`, false},
		{`module.network["a"]`, "module.network.aws_vpc.main", false},
		{"module.*", "module.anything.aws_vpc.main", true},
		{"module.net*", "module.network.aws_vpc.main", true},
		{"module.*.aws_security_group.*", "module.a.aws_security_group.web", true},
		{"module.*.aws_security_group.*", `module.a[0].aws_security_group.web["x"]`, true},
		{"module.*.aws_security_group.*", "module.a.module.b.aws_security_group.web", false},
		{"module.*.aws_security_group.*", "aws_security_group.web", false},
		// Nested module keys.
		{
			`module.vpc["a"].module.subnet[0].aws_subnet.private["x"]`,
			`module.vpc["a"].module.subnet[0].aws_subnet.private["x"]`, true,
		},
		{
			`module.vpc["a"].module.subnet[1]`,
			`module.vpc["a"].module.subnet[0].aws_subnet.private["x"]`, false,
		},
		{"module.vpc.module.subnet", `module.vpc["a"].module.subnet[0].aws_subnet.private["x"]`, true},
	} {
		t.Run(tc.pattern+" ~ "+tc.address, func(t *testing.T) {
			p, err := Parse(tc.pattern)
			require.NoError(t, err)
			a, err := ParseAddress(tc.address)
			require.NoError(t, err)
			require.Equal(t, tc.want, p.Match(&a, true))
		})
	}
}

// A pattern naming an instance key only matches an address whose keys are all
// known: the instance a placeholder stands for is not known.
func TestMatchIncompleteAddress(t *testing.T) {
	for pattern, want := range map[string]bool{
		"module.m.aws_s3_bucket.logs":              true,
		"module.m":                                 true,
		"module.m.aws_s3_bucket.logs[*]":           true,
		`module.m.aws_s3_bucket.logs["prod"]`:      false,
		`module.m["a"].aws_s3_bucket.logs`:         false,
		`module.m["a"].aws_s3_bucket.logs["prod"]`: false,
	} {
		p, err := Parse(pattern)
		require.NoError(t, err)
		require.Equal(t, p.Keyed(), !want, pattern)
		a, err := ParseAddress(`module.m.aws_s3_bucket.logs["prod"]`)
		require.NoError(t, err)
		require.Equal(t, want, p.Match(&a, false), pattern)
	}
}

func TestGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "", true},
		{"*", "abc", true},
		{"a*", "abc", true},
		{"*c", "abc", true},
		{"a*c", "abc", true},
		{"a*c", "ac", true},
		{"a*b*c", "aXbYbZc", true},
		{"a*c", "abd", false},
		{"abc", "abc", true},
		{"abc", "abcd", false},
		{"**", "x", true},
	} {
		require.Equal(t, tc.want, glob(tc.pattern, tc.name), "%s ~ %s", tc.pattern, tc.name)
	}
}

// MatchDeclaration leaves instance keys out: the declarations still have to
// match, step by step.
func TestMatchDeclaration(t *testing.T) {
	for _, tc := range []struct {
		pattern, address string
		want             bool
	}{
		{`aws_s3_bucket.logs["prod"]`, "aws_s3_bucket.logs", true},
		{`aws_s3_bucket.logs["prod"]`, `aws_s3_bucket.logs["dev"]`, true},
		{`module.m["a"].aws_s3_bucket.logs`, "module.m.aws_s3_bucket.logs", true},
		{`module.m["a"]`, "module.m.module.n.aws_s3_bucket.logs", true},
		{`aws_s3_bucket.logs["prod"]`, "aws_s3_bucket.other", false},
		{`aws_s3_bucket.logs["prod"]`, "data.aws_s3_bucket.logs", false},
		{`module.m["a"].aws_s3_bucket.logs`, "aws_s3_bucket.logs", false},
		{"aws_s3_bucket.*", "aws_s3_bucket.logs", true},
	} {
		p, err := Parse(tc.pattern)
		require.NoError(t, err)
		a, err := ParseAddress(tc.address)
		require.NoError(t, err)
		require.Equal(t, tc.want, p.MatchDeclaration(&a), "%s ~ %s", tc.pattern, tc.address)
	}
}

// A whole `**` step matches zero or more module calls, with any keys.
func TestMatchAnyDepth(t *testing.T) {
	for _, tc := range []struct {
		pattern, address string
		want             bool
	}{
		{"**.aws_s3_bucket.*", "aws_s3_bucket.logs", true},
		{"**.aws_s3_bucket.*", "module.a.aws_s3_bucket.logs", true},
		{"**.aws_s3_bucket.*", `module.a["x"].module.b[0].module.c.aws_s3_bucket.logs["k"]`, true},
		{"**.aws_s3_bucket.*", "module.a.aws_iam_role.logs", false},
		{"**.aws_s3_bucket.*", "data.aws_s3_bucket.logs", false},
		{"**.data.aws_iam_policy_document.*", "data.aws_iam_policy_document.p", true},
		{"**.data.aws_iam_policy_document.*", "module.a.module.b.data.aws_iam_policy_document.p", true},
		{"**.data.aws_iam_policy_document.*", "module.a.aws_iam_policy_document.p", false},
		{"module.network.**.aws_subnet.*", "module.network.aws_subnet.a", true},
		{"module.network.**.aws_subnet.*", `module.network["x"].module.az[1].aws_subnet.a`, true},
		{"module.network.**.aws_subnet.*", "aws_subnet.a", false},
		{"module.network.**.aws_subnet.*", "module.other.module.network.aws_subnet.a", false},
		{`module.network["x"].**.aws_subnet.*`, `module.network["y"].aws_subnet.a`, false},
		// A trailing `**` covers everything under that point, as a module prefix does.
		{"module.network.**", "module.network.aws_subnet.a", true},
		{"module.network.**", "module.network.module.az.data.aws_vpc.v", true},
		{"module.network.**", "aws_subnet.a", false},
		{"**", "aws_subnet.a", true},
		{"**", `module.a["x"].module.b.data.aws_vpc.v`, true},
		{"**.module.inner.**", "module.a.module.inner.aws_s3_bucket.b", true},
		{"**.module.inner.**", "module.inner.aws_s3_bucket.b", true},
		{"**.module.inner.**", "module.a.aws_s3_bucket.b", false},
		// `module.*` is exactly one module call; `**` is any number.
		{"module.*.aws_s3_bucket.*", "aws_s3_bucket.logs", false},
		{"module.*.aws_s3_bucket.*", "module.a.module.b.aws_s3_bucket.logs", false},
		{"**.aws_s3_bucket.*", "module.a.module.b.aws_s3_bucket.logs", true},
		// Within a longer name, `**` is `*`.
		{"aws_**.public", "aws_s3_bucket.public", true},
		{"aws_**.public", "module.a.aws_s3_bucket.public", false},
	} {
		t.Run(tc.pattern+" ~ "+tc.address, func(t *testing.T) {
			p, err := Parse(tc.pattern)
			require.NoError(t, err)
			a, err := ParseAddress(tc.address)
			require.NoError(t, err)
			require.Equal(t, tc.want, p.Match(&a, true))
		})
	}
}

// A `**` step has no key: it does not make a pattern keyed, and a keyed
// pattern under it still needs known keys.
func TestMatchAnyDepthKeys(t *testing.T) {
	unkeyed, err := Parse("**.aws_s3_bucket.logs")
	require.NoError(t, err)
	require.False(t, unkeyed.Keyed())
	keyed, err := Parse(`**.aws_s3_bucket.logs["a"]`)
	require.NoError(t, err)
	require.True(t, keyed.Keyed())
	a, err := ParseAddress(`module.m.aws_s3_bucket.logs["a"]`)
	require.NoError(t, err)
	require.True(t, unkeyed.Match(&a, false))
	require.False(t, keyed.Match(&a, false))
	require.True(t, keyed.Match(&a, true))
	require.True(t, keyed.MatchDeclaration(&a))
}

// Names follow HCL identifiers, which take Unicode letters, digits and marks.
func TestUnicodeNames(t *testing.T) {
	for _, tc := range []struct {
		pattern, address string
		want             bool
	}{
		{"aws_s3_bucket.café", "aws_s3_bucket.café", true},
		{"aws_s3_bucket.caf*", "aws_s3_bucket.café", true},
		{"aws_s3_bucket.*é", "aws_s3_bucket.café", true},
		{"aws_s3_bucket.cafe", "aws_s3_bucket.café", false},
		{"**", `module.réseau["é"].aws_s3_bucket.naïve`, true},
		{"module.réseau.**", `module.réseau["é"].module.子.aws_s3_bucket.桶`, true},
		{"module.r*u.aws_s3_bucket.*", "module.réseau.aws_s3_bucket.a", true},
	} {
		p, err := Parse(tc.pattern)
		require.NoError(t, err, tc.pattern)
		a, err := ParseAddress(tc.address)
		require.NoError(t, err, tc.address)
		require.Equal(t, tc.want, p.Match(&a, true), "%s ~ %s", tc.pattern, tc.address)
	}
	for _, invalid := range []string{"aws_s3_bucket.ca fé", "aws_s3_bucket.café😀", "aws_s3_bucket.é€"} {
		_, err := Parse(invalid)
		require.ErrorContains(t, err, "not a valid Terraform name", invalid)
	}
}

// Pattern names are HCL identifiers, as Terraform names are: an identifier
// start followed by identifier continuation characters or `-`, with `*` for
// any characters.
func TestHCLIdentifierNames(t *testing.T) {
	for _, tc := range []struct {
		pattern, address string
		want             bool
	}{
		{"aws_s3_bucket.a·b", "aws_s3_bucket.a·b", true},
		{"aws_s3_bucket.a‿b", "aws_s3_bucket.a‿b", true},
		{"aws_s3_bucket.a*", "aws_s3_bucket.a·b", true},
		{"aws_s3_bucket.*1", "aws_s3_bucket.x1", true},
		{"aws_s3_bucket.a-b", "aws_s3_bucket.a-b", true},
		{"module.m·n.**", "module.m·n.aws_s3_bucket.x", true},
	} {
		p, err := Parse(tc.pattern)
		require.NoError(t, err, tc.pattern)
		a, err := ParseAddress(tc.address)
		require.NoError(t, err, tc.address)
		require.Equal(t, tc.want, p.Match(&a, true), "%s ~ %s", tc.pattern, tc.address)
	}
	for _, invalid := range []string{"aws_s3_bucket.1x", "aws_s3_bucket.1*", "aws_s3_bucket.-x", "aws_s3_bucket.·b", "a+b.x"} {
		_, err := Parse(invalid)
		require.ErrorContains(t, err, "not a valid Terraform name", invalid)
	}
}

// Consecutive `**` steps are one `**`.
func TestConsecutiveAnyDepthSteps(t *testing.T) {
	collapsed, err := Parse("**.**.aws_s3_bucket.x")
	require.NoError(t, err)
	single, err := Parse("**.aws_s3_bucket.x")
	require.NoError(t, err)
	require.Equal(t, single.modules, collapsed.modules)
	for _, address := range []string{
		"aws_s3_bucket.x", "module.a.aws_s3_bucket.x", "module.a.module.b.aws_s3_bucket.x", "module.a.aws_s3_bucket.y",
	} {
		a, err := ParseAddress(address)
		require.NoError(t, err)
		require.Equal(t, single.Match(&a, true), collapsed.Match(&a, true), address)
	}
	trailing, err := Parse("module.m.**.**")
	require.NoError(t, err)
	require.Len(t, trailing.modules, 2)
}
