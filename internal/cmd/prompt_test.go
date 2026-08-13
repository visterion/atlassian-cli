package cmd

import (
	"net/url"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/product"
)

// stubTerminal makes the interactive branches reachable from a test. The
// read itself still fails — there is no pty behind os.Stdin under `go
// test`, and term.ReadPassword says so — which is exactly what these tests
// need: whatever reached stderr was written *before* any secret could be
// typed.
func stubTerminal(t *testing.T, terminal bool) {
	t.Helper()
	prev := stdinIsTerminal
	stdinIsTerminal = func() bool { return terminal }
	t.Cleanup(func() { stdinIsTerminal = prev })
}

// TestTokenPromptNamesTheDestinationBeforeReading closes the funnel the
// binding refusal used to open. The site binding stops a *stored*
// credential from travelling to a hand-edited host, and the refusal then
// suggested `atl login --renew` — which re-binds to that host and reads a
// *fresh* token for it. The prompt was a bare "API token: ", and the host
// appeared only in the success line printed once the token was already
// gone.
//
// The state is the real one: the config is edited by hand (spec §4.2), and
// the command run is the one the refusal names.
func TestTokenPromptNamesTheDestinationBeforeReading(t *testing.T) {
	loginAndRewriteSite(t, "evil.example.com")
	stubTerminal(t, true)
	stubCloudID(t, "cid-1")
	stubProbe(t, product.KindClassicToken, nil)

	_, stderr, err := runCommand(t, testRoot(t, NewLoginCommand()), "",
		"login", "--renew", "--context", "acme", "--product", "jira")
	if err == nil {
		t.Fatal("there is no terminal behind os.Stdin here, so the read must fail")
	}
	if !strings.Contains(stderr, "API token for evil.example.com: ") {
		t.Fatalf("the prompt must name the host the token will be sent to before it is typed, got %q (%v)", stderr, err)
	}
}

// TestTokenPromptOnASiteLessContextNamesBitbucket covers the other half of
// tokenDestination: a pure Bitbucket context has no site (spec §4.2), and
// "for " followed by nothing would be a prompt that names no destination at
// all.
func TestTokenPromptOnASiteLessContextNamesBitbucket(t *testing.T) {
	writeConfig(t, bitbucketOnlyContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubTerminal(t, true)
	stubProbe(t, product.KindClassicToken, nil)

	_, stderr, err := runCommand(t, testRoot(t, NewLoginCommand()), "",
		"login", "--renew", "--context", "acme", "--product", "bitbucket")
	if err == nil {
		t.Fatal("there is no terminal behind os.Stdin here, so the read must fail")
	}
	if !strings.Contains(stderr, "API token for api.bitbucket.org: ") {
		t.Fatalf("a site-less context's token still goes somewhere and the prompt must say where, got %q (%v)", stderr, err)
	}
}

// TestBitbucketTokenPromptNamesBitbucketNotTheContextSite is the
// counterexample to "the prompt names where the secret goes" that the
// site-only tokenDestination produced (closing verification, M-2): on a
// context that *has* a site, `atl login --renew --product bitbucket`
// prompted "API token for acme.atlassian.net", and the token then went to
// api.bitbucket.org and never to the site — Bitbucket has one base for both
// token kinds and no site concept at all (spec §2.2).
//
// The expected host is not spelled here: it is read off the target the very
// same context resolves for Bitbucket, so the prompt is compared against
// where the credential demonstrably goes.
func TestBitbucketTokenPromptNamesBitbucketNotTheContextSite(t *testing.T) {
	const siteAndBitbucket = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: user@example.com
    bitbucket_workspace: ws
    products:
      jira:
        credential_kind: api-token
        token_base: site
      bitbucket:
        credential_kind: api-token
        token_base: site
`
	writeConfig(t, siteAndBitbucket)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "bitbucket", store.KindRefresh), "SUPERSECRETTOKEN"); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "bitbucket", store.KindSiteBinding), "acme.atlassian.net")

	// Where a Bitbucket credential of this context actually travels.
	target, err := resolveTarget(flagCmd(t, ""), product.Bitbucket)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target.BaseURL)
	if err != nil || u.Host == "" {
		t.Fatalf("base URL %q: %v", target.BaseURL, err)
	}
	if u.Host == "acme.atlassian.net" {
		t.Fatalf("this fixture proves nothing: the Bitbucket base is %q, the same host as the site", u.Host)
	}

	stubTerminal(t, true)
	stubProbe(t, product.KindClassicToken, nil)
	_, stderr, err := runCommand(t, testRoot(t, NewLoginCommand()), "",
		"login", "--renew", "--context", "acme", "--product", "bitbucket")
	if err == nil {
		t.Fatal("there is no terminal behind os.Stdin here, so the read must fail")
	}
	if !strings.Contains(stderr, "API token for "+u.Host+": ") {
		t.Fatalf("the prompt must name %s, the host this context's Bitbucket credential is sent to, got %q (%v)", u.Host, stderr, err)
	}
	if strings.Contains(stderr, "API token for acme.atlassian.net") {
		t.Fatalf("the prompt names the site, where a Bitbucket token never goes: %q", stderr)
	}
}

// TestClientSecretPromptNamesTheDestinationBeforeReading is the same
// property on the other interactive secret. readSecret's signature is what
// makes the pair exhaustive: it cannot be called without a destination.
func TestClientSecretPromptNamesTheDestinationBeforeReading(t *testing.T) {
	writeConfig(t, oauthContextForPrompt)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubTerminal(t, true)

	_, stderr, err := runCommand(t, testRoot(t, NewLoginCommand()), "",
		"login", "--renew", "--context", "acme", "--product", "jira")
	if err == nil {
		t.Fatal("there is no terminal behind os.Stdin here, so the read must fail")
	}
	want := "OAuth client secret for " + secretDestination(oauthTokenURL) + ": "
	if !strings.Contains(stderr, want) {
		t.Fatalf("the prompt must name the token endpoint the secret goes to, want %q in %q (%v)", want, stderr, err)
	}
}

const oauthContextForPrompt = `version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net
    cloud_id: cid-1
    email: user@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: client-1
          scopes: [read:jira-work, offline_access]
`
