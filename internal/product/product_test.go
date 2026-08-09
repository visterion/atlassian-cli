package product

import "testing"

func TestBaseURLIsOriginPlusGatewayPrefixOnly(t *testing.T) {
	const site, cid = "acme.atlassian.net", "11223344"
	cases := []struct {
		p    Product
		kind CredentialKind
		want string
	}{
		{Jira, KindClassicToken, "https://acme.atlassian.net"},
		{Confluence, KindClassicToken, "https://acme.atlassian.net"},
		{Jira, KindScopedToken, "https://api.atlassian.com/ex/jira/11223344"},
		{Confluence, KindScopedToken, "https://api.atlassian.com/ex/confluence/11223344"},
		{Jira, KindAtlassianOAuth, "https://api.atlassian.com/ex/jira/11223344"},
		{Bitbucket, KindScopedToken, "https://api.bitbucket.org"},
		{Bitbucket, KindBitbucketOAuth, "https://api.bitbucket.org"},
	}
	for _, c := range cases {
		got, err := BaseURL(c.p, c.kind, site, cid)
		if err != nil {
			t.Fatalf("%s/%s: %v", c.p, c.kind, err)
		}
		if got != c.want {
			t.Errorf("BaseURL(%s,%s) = %q, want %q", c.p, c.kind, got, c.want)
		}
	}
}

func TestBitbucketRejectsAtlassianOAuth(t *testing.T) {
	// Bitbucket has its own OAuth system with its own consumers and endpoints;
	// a 3LO bearer token does not authenticate against api.bitbucket.org.
	if _, err := BaseURL(Bitbucket, KindAtlassianOAuth, "acme.atlassian.net", "x"); err == nil {
		t.Fatal("Atlassian 3LO against Bitbucket must be rejected, not silently attempted")
	}
}

func TestBaseURLRejectsSchemePrefixedSite(t *testing.T) {
	// A site of "https://acme.atlassian.net" would otherwise silently
	// produce "https://https://acme.atlassian.net" (M-1).
	if _, err := BaseURL(Jira, KindClassicToken, "https://acme.atlassian.net", ""); err == nil {
		t.Fatal("a scheme-prefixed site must be rejected, not doubled onto https://")
	}
}

func TestBaseURLRejectsSiteWithTrailingSlashOrPath(t *testing.T) {
	if _, err := BaseURL(Jira, KindClassicToken, "acme.atlassian.net/", ""); err == nil {
		t.Fatal("a site with a trailing slash must be rejected")
	}
	if _, err := BaseURL(Jira, KindClassicToken, "acme.atlassian.net/wiki", ""); err == nil {
		t.Fatal("a site with a path must be rejected")
	}
}

func TestBaseURLRejectsCloudIDWithSlash(t *testing.T) {
	// An unvalidated cloud id containing "/" would silently inject extra
	// path segments into the gateway URL (M-1).
	if _, err := BaseURL(Jira, KindScopedToken, "acme.atlassian.net", "abc/def"); err == nil {
		t.Fatal("a cloud id containing a path separator must be rejected")
	}
}

func TestFinalURLHasNoDuplicatedSegment(t *testing.T) {
	base, _ := BaseURL(Jira, KindClassicToken, "acme.atlassian.net", "")
	final := base + "/rest/api/3/myself"
	if final != "https://acme.atlassian.net/rest/api/3/myself" {
		t.Fatalf("final URL = %q", final)
	}
	base2, _ := BaseURL(Confluence, KindScopedToken, "acme.atlassian.net", "cid")
	final2 := base2 + "/wiki/api/v2/spaces"
	if final2 != "https://api.atlassian.com/ex/confluence/cid/wiki/api/v2/spaces" {
		t.Fatalf("final URL = %q", final2)
	}
}
