package cmd

import (
	"encoding/base64"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/product"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// masked reports whether Redact hides secret in a message that is not an
// Authorization header line — i.e. whether the value was actually
// registered, rather than caught by the last-resort header pattern.
func masked(secret string) bool {
	return !strings.Contains(transport.Redact("server said: "+secret+" (end)"), secret)
}

// TestStoredCredentialIsRegisteredForRedaction is final review I-1. Before
// it, exactly one caller in the whole binary registered a secret
// (auth/exec.go), so `atl api` on a server that echoed the credential back
// printed it in full:
//
//	atl: jira: HTTP 400: bad credential Basic dXNlckBl…
//
// The assertion is on Redact's behaviour, not on the call: a registration
// that happened somewhere unreachable would be no registration at all.
func TestStoredCredentialIsRegisteredForRedaction(t *testing.T) {
	const token = "STORED-TOKEN-1234567890"
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	fake := useFakeStore(t)
	if err := fake.Set(store.Key("acme", "jira", store.KindRefresh), token); err != nil {
		t.Fatal(err)
	}
	bindSite(t, fake, store.Key("acme", "jira", store.KindSiteBinding), "acme.atlassian.net")

	if masked(token) {
		t.Fatal("the fixture token is masked before anything read it; the test proves nothing")
	}
	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	if !masked(token) {
		t.Fatal("a credential read from the store must be registered for redaction")
	}

	// And the encoding half: Basic auth sends base64(email + ":" + token),
	// in which the token's own bytes never appear. Registering only the
	// token left that blob — the thing a server echoes back — unmasked.
	req, _ := http.NewRequest(http.MethodGet, target.BaseURL+"/x", nil)
	if err := target.Auth.Apply(req); err != nil {
		t.Fatal(err)
	}
	blob := strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
	if blob == "" || blob == req.Header.Get("Authorization") {
		t.Fatalf("Authorization = %q, want Basic auth", req.Header.Get("Authorization"))
	}
	if got := base64.StdEncoding.EncodeToString([]byte("user@example.com:" + token)); got != blob {
		t.Fatalf("wire blob = %q, want %q", blob, got)
	}
	if !masked(blob) {
		t.Fatal("the base64(email:token) blob that goes on the wire must be registered too")
	}
}

// TestEnvTokenIsRegisteredForRedaction covers the credential a CI runner
// supplies. It never touches the store, so nothing else could have
// registered it.
func TestEnvTokenIsRegisteredForRedaction(t *testing.T) {
	const token = "ENV-TOKEN-0987654321"
	writeConfig(t, boundContext)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_STORE", "")
	t.Setenv("ATL_TOKEN", token)
	useFakeStore(t)

	if masked(token) {
		t.Fatal("the fixture token is masked before anything read it; the test proves nothing")
	}
	if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
		t.Fatal(err)
	}
	if !masked(token) {
		t.Fatal("ATL_TOKEN must be registered for redaction")
	}
}

// TestLoginRegistersTheTokenItWasGiven closes the same hole one step
// earlier: the login itself talks to the site (cloud id, probe) and can
// surface a server message on the way.
func TestLoginRegistersTheTokenItWasGiven(t *testing.T) {
	const token = "TYPED-TOKEN-5555555555"
	writeConfig(t, "")
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	useFakeStore(t)
	stubCloudID(t, "cid-42")
	stubProbe(t, product.KindClassicToken, nil)

	if masked(token) {
		t.Fatal("the fixture token is masked before anything read it; the test proves nothing")
	}
	if _, _, err := runCommand(t, testRoot(t, NewLoginCommand()), token+"\n",
		"login", "--site", "acme.atlassian.net", "--email", "user@example.com",
		"--product", "jira", "--token-stdin"); err != nil {
		t.Fatal(err)
	}
	if !masked(token) {
		t.Fatal("the token given to atl login must be registered for redaction")
	}
}

// TestOAuthCredentialsFromTheStoreAreRegisteredForRedaction covers the
// three secrets the 3LO path reads out of the store rather than off the
// wire: the refresh token, the client secret and the cached access token.
// None of them passes through NewAPIToken, so nothing else registers them.
func TestOAuthCredentialsFromTheStoreAreRegisteredForRedaction(t *testing.T) {
	const refresh = "REFRESH-FROM-STORE-111111"
	const secret = "CLIENT-SECRET-FROM-STORE-222222"
	writeConfig(t, oauthConfig)
	t.Setenv("ATL_CONTEXT", "")
	t.Setenv("ATL_TOKEN", "")
	t.Setenv("ATL_STORE", "")
	var calls atomic.Int64
	fakeTokenEndpoint(t, &calls)

	st := openInsecureStore(t)
	fp := store.Fingerprint("client-1")
	if err := st.Set(store.OAuthKey("acme", fp, store.KindRefresh), refresh); err != nil {
		t.Fatal(err)
	}
	if err := st.Set(store.OAuthKey("acme", fp, store.KindClientSecret), secret); err != nil {
		t.Fatal(err)
	}
	bindSite(t, st, store.OAuthKey("acme", fp, store.KindSiteBinding), "acme.atlassian.net")

	for _, s := range []string{refresh, secret} {
		if masked(s) {
			t.Fatalf("%q is masked before anything read it; the test proves nothing", s)
		}
	}
	target, err := resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, target.BaseURL+"/x", nil)
	if err := target.Auth.Apply(req); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{refresh, secret} {
		if !masked(s) {
			t.Fatalf("%q came out of the store and must be registered for redaction", s)
		}
	}

	// The cached access token on the next run: it is read straight from the
	// store without any exchange, so the registration at the token endpoint
	// cannot cover it.
	const cached = "CACHED-ACCESS-TOKEN-333333"
	if err := st.Set(store.OAuthKey("acme", fp, store.KindAccess), cached); err != nil {
		t.Fatal(err)
	}
	if masked(cached) {
		t.Fatal("the cached token is masked before anything read it; the test proves nothing")
	}
	target, err = resolveTarget(flagCmd(t, ""), product.Jira)
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, target.BaseURL+"/x", nil)
	if err := target.Auth.Apply(req); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+cached {
		t.Fatalf("Authorization = %q, want the cached access token", got)
	}
	if !masked(cached) {
		t.Fatal("a cached access token read from the store must be registered for redaction")
	}
}

// TestUnmaskableCredentialsAreRefusedAtEveryEntryPoint is final review I-3
// for the sources a person or a CI runner supplies. A credential shorter
// than transport.MinSecretLen can never be masked in atl's own output, so
// it is refused where it arrives rather than stored and leaked later.
func TestUnmaskableCredentialsAreRefusedAtEveryEntryPoint(t *testing.T) {
	t.Run("ATL_TOKEN", func(t *testing.T) {
		writeConfig(t, boundContext)
		t.Setenv("ATL_CONTEXT", "")
		t.Setenv("ATL_STORE", "")
		t.Setenv("ATL_TOKEN", "sh0rtie")
		useFakeStore(t)

		_, err := resolveTarget(flagCmd(t, ""), product.Jira)
		if err == nil {
			t.Fatal("a 7-character ATL_TOKEN must be refused")
		}
		if !strings.Contains(err.Error(), "ATL_TOKEN") {
			t.Fatalf("the refusal must name the variable it is about, got %q", err)
		}
		// One character more is accepted: the rule is the length.
		t.Setenv("ATL_TOKEN", "sh0rtie8")
		if _, err := resolveTarget(flagCmd(t, ""), product.Jira); err != nil {
			t.Fatalf("a credential at the floor must be accepted: %v", err)
		}
	})

	t.Run("atl login", func(t *testing.T) {
		writeConfig(t, "")
		t.Setenv("ATL_CONTEXT", "")
		t.Setenv("ATL_TOKEN", "")
		t.Setenv("ATL_STORE", "")
		fake := useFakeStore(t)
		stubCloudID(t, "cid-42")
		stubProbe(t, product.KindClassicToken, nil)

		if _, _, err := runCommand(t, testRoot(t, NewLoginCommand()), "sh0rtie\n",
			"login", "--site", "acme.atlassian.net", "--email", "user@example.com",
			"--product", "jira", "--token-stdin"); err == nil {
			t.Fatal("a 7-character token must not be stored")
		}
		if _, err := fake.Get(store.Key("acme", "jira", store.KindRefresh)); err == nil {
			t.Fatal("the refused token reached the store anyway")
		}
	})
}
