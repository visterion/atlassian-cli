// Package secretenv answers one question for every child process atl
// starts: which environment variables must not go with it.
//
// atl reads two kinds of secret from its own environment — ATL_TOKEN and
// the per-product ATL_{PRODUCT}_TOKEN (a bare credential), and
// ATL_STORE_PASSPHRASE (the key to the encrypted file store, spec §2.5).
// Spec §4.7 names environment inheritance as its own threat class: a value
// in the environment is inherited by every child and, on Linux, readable
// from /proc/<pid>/environ by anything running as the same user.
//
// credential_exec has always stripped them (internal/auth). The pager and
// the browser launcher did not (final review M-1), and $PAGER in particular
// goes through a shell, so a line planted in a shell profile could read
// them. The rule lives here rather than in one of those packages so all
// three call sites share one list instead of three copies that drift.
package secretenv

import (
	"os"
	"strings"
)

// secretEnvVars are the exact keys stripped from a child's environment.
var secretEnvVars = map[string]bool{
	"ATL_TOKEN":            true,
	"ATL_STORE_PASSPHRASE": true,
}

// Sanitized returns os.Environ() with every atl-secret variable removed:
// the exact names above, plus any ATL_*_TOKEN (ATL_JIRA_TOKEN,
// ATL_CONFLUENCE_TOKEN, ATL_BITBUCKET_TOKEN, and any future product added
// the same way).
//
// Nothing else is removed. A child that needs HOME, PATH or a proxy setting
// still gets them: this is about credentials, not about isolation.
func Sanitized() []string { return filter(os.Environ()) }

// filter is Sanitized's testable core: the same rule applied to a supplied
// environment rather than to the process's own.
func filter(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if secretEnvVars[key] {
			continue
		}
		if strings.HasPrefix(key, "ATL_") && strings.HasSuffix(key, "_TOKEN") {
			continue
		}
		out = append(out, kv)
	}
	return out
}
