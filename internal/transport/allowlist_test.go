package transport

import "testing"

func TestAllowlist(t *testing.T) {
	al := Allowlist{SiteHost: "go.jira.acme.com"}
	cases := []struct {
		host string
		want bool
	}{
		{"api.atlassian.com", true},
		{"auth.atlassian.com", true},
		{"api.bitbucket.org", true},
		{"bitbucket.org", true},
		{"acme.atlassian.net", true},
		{"ACME.ATLASSIAN.NET", true},        // case-insensitive
		{"go.jira.acme.com", true},          // configured site host
		{"id.atlassian.com", false},         // deliberately not allowed
		{"a.b.atlassian.net", false},        // two extra labels
		{"evil.atlassian.net.attacker.com", false},
		{"xn--tda.atlassian.net", true},     // punycode, single label
		{"other.acme.com", false},
	}
	for _, c := range cases {
		if got := al.Allows(c.host); got != c.want {
			t.Errorf("Allows(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// TestAllowlistRejectsHostsThatFailIDNANormalization guards M-2: a host
// that cannot be normalised (e.g. an invalid label such as an underscore)
// must be rejected outright, not matched against its raw, un-normalised form.
func TestAllowlistRejectsHostsThatFailIDNANormalization(t *testing.T) {
	al := Allowlist{}
	if al.Allows("sub_domain.atlassian.net") {
		t.Fatal("a host that fails IDNA normalisation must not be allowed")
	}
}
