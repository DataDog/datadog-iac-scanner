/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package resolver

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"

	tfmodules "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/modules"
)

func repoURLKey(normalizedRepo string) string {
	h := sha256.Sum256([]byte(normalizedRepo))
	return fmt.Sprintf("%x", h[:12])
}

func canonicalHTTPSCloneURL(repoURL string) string {
	parsed, err := url.Parse(repoURL)
	if err != nil || parsed.Scheme != httpsScheme || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

// canonicalSSHCloneURL returns the ssh remote URL with the go-getter query stripped.
// A URL carrying a password is rejected; ssh authenticates through an agent or key.
func canonicalSSHCloneURL(repoURL string) string {
	parsed, err := url.Parse(repoURL)
	if err != nil || parsed.Scheme != sshScheme || parsed.Hostname() == "" {
		return ""
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword {
			return ""
		}
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func canonicalGitCloneURL(repoURL string) string {
	if gitModuleTransportKey(repoURL) == sshScheme {
		return canonicalSSHCloneURL(repoURL)
	}
	return canonicalHTTPSCloneURL(repoURL)
}

// checkGitTransportAllowed accepts only the transports whose destination the
// resolver can pin: HTTPS through the policy proxy, and ssh to a host whose key is
// already known. Credentials embedded in the URL are refused for both, and so is
// an ssh user or host that git or ssh could read as something other than a name.
func checkGitTransportAllowed(ctx context.Context, repo *url.URL) error {
	switch repo.Scheme {
	case httpsScheme:
		if repo.User != nil {
			return &tfmodules.UnresolvedError{
				Reason: "HTTPS git module transport does not accept credentials embedded in the source URL",
			}
		}
		return nil
	case sshScheme:
		if repo.User != nil {
			if _, hasPassword := repo.User.Password(); hasPassword {
				return &tfmodules.UnresolvedError{
					Reason: "ssh git module transport does not accept a password embedded in the source URL",
				}
			}
		}
		if !sshRemoteNameSafe(repo.User.Username(), false) || !sshRemoteHostSafe(repo.Hostname()) {
			return &tfmodules.UnresolvedError{
				Reason: "ssh git module source user or host must not start with \"-\" or contain " +
					"\"/\", \"%\", \"@\", whitespace or control characters, and \":\" is allowed only " +
					"in an IPv6 host",
			}
		}
		if err := checkSSHHostKeyPinned(ctx, sshHostKeyName(repo.Hostname(), repo.Port())); err != nil {
			return &tfmodules.UnresolvedError{Reason: err.Error(), NotApplicable: true}
		}
		return nil
	default:
		return &tfmodules.UnresolvedError{
			Reason: fmt.Sprintf(
				"git module transport %q is disabled because its destination cannot be pinned",
				repo.Scheme,
			),
			Code:          FailureTransportUnsupported,
			NotApplicable: true,
		}
	}
}

// normalizeSCPGitSource converts SCP-form git sources to git::ssh://git@... so
// BareGitResolver can clone them using the same SSH credentials that would be
// used by a native git client.  HTTPS is intentionally avoided here because SCP
// sources typically point at private repositories that require SSH auth.
// Terraform also documents the SCP form behind the git:: getter prefix, which
// normalizes the same way.
//
//	"git@github.com:org/repo//subdir?ref=tag"
//	→ "git::ssh://git@github.com/org/repo//subdir?ref=tag", true
//	"git::git@github.com:org/repo//subdir?ref=tag"
//	→ "git::ssh://git@github.com/org/repo//subdir?ref=tag", true
//
// Returns ("", false) if source is not SCP form.
func normalizeSCPGitSource(source string) (string, bool) {
	// Any other getter prefix, or a second one, is not SCP form.
	address := strings.TrimPrefix(source, "git::")
	if strings.Contains(address, "::") {
		return "", false
	}
	// SCP form: user@host:path — the first @ ends the user and the first colon
	// after it ends the host. URL forms such as ssh:// and https:// put their
	// scheme in the user and are rejected by scpAddressName.
	user, rest, ok := strings.Cut(address, "@")
	if !ok {
		return "", false
	}
	host, path, ok := strings.Cut(rest, ":") // path: org/repo//subdir?ref=tag
	if !ok || !scpAddressName(user) || !scpAddressName(host) {
		return "", false
	}
	// "host:/org/repo" and "host:org/repo" name the same repository, as in
	// Terraform. Joining the path to the host with another "/" would instead make
	// it the "//" subdirectory marker.
	path = strings.TrimPrefix(path, "/")
	return "git::ssh://" + user + "@" + host + "/" + path, true
}

// scpAddressName reports whether name can be the user or host of an SCP-form
// source. Only letters, digits, ".", "_" and a "-" that does not lead are
// accepted: the ssh:// URL built from them then names exactly the user and host
// that were written, with no escape to decode and no "/" or ":" to move the
// host, and neither can reach git or ssh as an option.
func scpAddressName(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') &&
			c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// normalizeImplicitGitHubSource converts Terraform's implicit GitHub module paths to git::https://.
//
//	"github.com/org/repo//subdir?ref=tag"
//	→ "git::https://github.com/org/repo//subdir?ref=tag", true
func normalizeImplicitGitHubSource(source string) (string, bool) {
	if strings.Contains(source, "::") {
		return "", false
	}
	if !strings.HasPrefix(source, "github.com/") {
		return "", false
	}
	// Require a subdir marker or ref= so registry short forms are not matched.
	if !strings.Contains(source, "//") && !strings.Contains(source, "ref=") {
		return "", false
	}
	return "git::https://" + source, true
}

// normalizeGitModuleSourceForGetter applies SCP and implicit GitHub normalization
// without rewriting git::https sources to SSH (go-getter should keep HTTPS).
func normalizeGitModuleSourceForGetter(source string) (string, bool) {
	if source == "" {
		return "", false
	}
	original := source
	if normalized, ok := normalizeSCPGitSource(source); ok {
		source = normalized
	} else if normalized, ok := normalizeImplicitGitHubSource(source); ok {
		source = normalized
	}
	return source, source != original
}

// normalizeGitModuleSource applies git source normalizations used by resolvers.
func normalizeGitModuleSource(source string) (string, bool) {
	if source == "" {
		return "", false
	}
	original := source
	if normalized, ok := normalizeGitModuleSourceForGetter(source); ok {
		source = normalized
	}
	return source, source != original
}

// parseGitGetterSource parses a go-getter git source into its canonical components.
// Sources are normalized via normalizeGitModuleSource before parsing.
//
//	"git::https://github.com/org/repo.git//path/to/mod?ref=abc123"
//	→ repoURL="https://github.com/org/repo.git", subdir="path/to/mod", ref="abc123"
func parseGitGetterSource(source string) (repoURL, subdir, ref string, ok bool) {
	if normalized, changed := normalizeGitModuleSource(source); changed {
		source = normalized
	}
	const prefix = "git::"
	if !strings.HasPrefix(source, prefix) {
		return "", "", "", false
	}
	s := strings.TrimPrefix(source, prefix)

	// Parse query string first (url.Parse handles ? correctly).
	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", false
	}
	ref = u.Query().Get("ref")
	u.RawQuery = ""

	// go-getter separates repo URL from subdir with //. Split on u.Path so we
	// don't accidentally match the // in the URL scheme (e.g. https://).
	// Extra slashes after the separator ("repo///sub") still name a path under
	// the package root, as they do for go-getter.
	if idx := strings.Index(u.Path, "//"); idx >= 0 {
		subdir = strings.TrimLeft(u.Path[idx+2:], "/")
		u.Path = u.Path[:idx]
	}

	repoURL = u.String()
	ok = repoURL != ""
	return
}

// normalizeGitRepoURL strips scheme prefixes, trailing .git, and trailing slashes
// so that URLs referring to the same repo compare equal regardless of transport.
//
//	"https://github.com/org/repo.git"  →  "github.com/org/repo"
//	"git@github.com:org/repo.git"      →  "github.com/org/repo"
//	"ssh://git@github.com/org/repo"    →  "github.com/org/repo"
func normalizeGitRepoURL(raw string) string {
	// Strip getter protocol prefix (git::, etc.)
	if idx := strings.Index(raw, "::"); idx != -1 {
		raw = raw[idx+2:]
	}
	// Strip query string.
	if idx := strings.Index(raw, "?"); idx != -1 {
		raw = raw[:idx]
	}
	// Strip the transport scheme BEFORE removing the go-getter subdir separator.
	// Otherwise the "//" in "https://" is mistaken for the subdir marker and the
	// URL collapses to "https:", so https sources never match SCP-form remotes.
	for _, scheme := range []string{"https://", "http://", "ssh://", "git://"} {
		raw = strings.TrimPrefix(raw, scheme)
	}
	// SCP-style git@host:org/repo → host/org/repo
	if at := strings.IndexByte(raw, '@'); at != -1 {
		after := raw[at+1:]
		raw = strings.Replace(after, ":", "/", 1)
	}
	// Strip the go-getter subdir separator, now unambiguous after scheme removal.
	if idx := strings.Index(raw, "//"); idx != -1 {
		raw = raw[:idx]
	}
	raw = strings.TrimSuffix(raw, ".git")
	raw = strings.TrimSuffix(raw, "/")
	return raw
}
