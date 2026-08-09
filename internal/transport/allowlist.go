package transport

import (
	"strings"

	"golang.org/x/net/idna"
)

// fixedHosts are always reachable. id.atlassian.com is deliberately absent:
// a redirect there means "not signed in", which must surface as an auth error
// rather than be followed (spec §4.2, §4.5).
var fixedHosts = map[string]bool{
	"api.atlassian.com":  true,
	"auth.atlassian.com": true,
	"api.bitbucket.org":  true,
	"bitbucket.org":      true,
}

const siteSuffix = ".atlassian.net"

// Allowlist decides which hosts requests and redirects may reach.
// SiteHost is the context's configured site and is allowed by configuration,
// because Atlassian custom domains (e.g. go.jira.acme.com) are generally
// available and a pure suffix rule would lock those users out entirely.
type Allowlist struct {
	SiteHost string
}

func (a Allowlist) Allows(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if fixedHosts[h] {
		return true
	}
	if a.SiteHost != "" && h == normalizeHost(a.SiteHost) {
		return true
	}
	if rest, ok := strings.CutSuffix(h, siteSuffix); ok {
		// Exactly one additional label: "acme" yes, "a.b" no, "" no.
		return rest != "" && !strings.Contains(rest, ".")
	}
	return false
}

func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.LastIndex(h, ":"); i > -1 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	a, err := idna.Lookup.ToASCII(h)
	if err != nil {
		// A host that fails the IDNA Lookup profile (e.g. an invalid label
		// such as an underscore) is rejected outright rather than matched in
		// its raw form: this is a security decision, and falling back to an
		// unnormalised comparison would silently bypass it (spec §4.5, M-2).
		return ""
	}
	return a
}
