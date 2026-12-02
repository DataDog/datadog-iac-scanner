package giturl

import "testing"

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/org/repo.git":                  "github.com/org/repo",
		"git@github.com:org/repo.git":                      "github.com/org/repo",
		"ssh://git@github.com/org/repo":                    "github.com/org/repo",
		"git::https://github.com/org/repo.git//sub?ref=v1": "github.com/org/repo",
		"https://github.com/org/repo/":                     "github.com/org/repo",
		"github.com/org/repo":                              "github.com/org/repo",
		"https://user@forge.example:8443/team/repo":        "forge.example:8443/team/repo",
		"https://forge.example:8443/team/repo.git":         "forge.example:8443/team/repo",
		"ssh://git@forge.example:2222/team/repo":           "forge.example:2222/team/repo",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
