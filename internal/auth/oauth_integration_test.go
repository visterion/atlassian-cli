//go:build integration

package auth

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/visterion/atlassian-cli/internal/auth/store"
	"github.com/visterion/atlassian-cli/internal/transport"
)

// V-1 (blocking for spec §4.4): do a real Atlassian 3LO refresh token, the
// access token it issues, and the OAuth client secret fit the Windows
// Credential Manager's 2560-byte blob limit (spec §2.5,
// CRED_MAX_CREDENTIAL_BLOB_SIZE = 5*512)?
//
// This cannot be answered without real credentials, and there are none in
// the build environment, so Task 9 ships with the question open. The code
// is correct under both answers: if the access token does not fit, the
// keyring rejects the Set in persist(), the token is kept in process
// memory, the recorded expiry is cleared and the cost is one rotation per
// invocation — see TestOAuthAccessTokenTooBigDegradesToMemoryOnly, which
// pins that behaviour without needing a real token.
//
// What settles V-1 is running this with a real 3LO app:
//
//	ATL_IT_OAUTH_CLIENT_ID=...      # from the Atlassian Developer Console
//	ATL_IT_OAUTH_CLIENT_SECRET=...
//	ATL_IT_OAUTH_REFRESH_TOKEN=...  # from a completed `atl login --oauth`
//	go test -tags integration ./internal/auth/ -run TestV1TokenSizes -v
//
// It performs one real refresh_token exchange — which, because Atlassian
// rotates refresh tokens, INVALIDATES the token passed in and prints
// nothing but the *sizes* of what came back. The new refresh token is
// deliberately not printed: this is a test log, not a credential store.
// Re-running needs a fresh token from a fresh login.
func TestV1TokenSizes(t *testing.T) {
	clientID := os.Getenv("ATL_IT_OAUTH_CLIENT_ID")
	clientSecret := os.Getenv("ATL_IT_OAUTH_CLIENT_SECRET")
	refresh := os.Getenv("ATL_IT_OAUTH_REFRESH_TOKEN")
	if clientID == "" || clientSecret == "" || refresh == "" {
		t.Skip("V-1 needs ATL_IT_OAUTH_CLIENT_ID, ATL_IT_OAUTH_CLIENT_SECRET and ATL_IT_OAUTH_REFRESH_TOKEN")
	}

	tokenURL := AtlassianTokenURL
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The fixed allowlist, i.e. what the shipped CLI uses: this measurement
	// only means something against the real endpoint.
	res, err := exchange(ctx, &http.Client{Timeout: 30 * time.Second}, tokenURL, transport.Allowlist{}, map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"client_secret": clientSecret,
		"refresh_token": refresh,
	})
	if err != nil {
		t.Fatalf("refresh exchange: %v", err)
	}

	// All three keyring entries are measured, not just the access token:
	// §4.4 stores refresh, access and client-secret separately and each one
	// is written with its own CredWrite call.
	sizes := []struct {
		name string
		n    int
	}{
		{"access token", len(res.AccessToken)},
		{"refresh token (new, rotated)", len(res.RefreshToken)},
		{"client secret", len(clientSecret)},
	}
	overLimit := false
	for _, s := range sizes {
		verdict := "fits"
		if s.n > store.MaxBlobBytes {
			verdict = "EXCEEDS the 2560-byte Windows credential blob limit"
			overLimit = true
		}
		t.Logf("V-1: %-30s %5d bytes — %s", s.name, s.n, verdict)
	}
	t.Logf("V-1: expires_in = %d seconds, scope = %q", res.ExpiresIn, res.Scope)

	if overLimit {
		t.Log("V-1 answered: at least one entry does not fit. §4.4's documented fallback applies " +
			"(memory-only access-token caching, one rotation per invocation) and the measured numbers " +
			"belong in spec §2.5.")
	} else {
		t.Log("V-1 answered: all three entries fit; the keyring-backed access-token cache stands as designed. " +
			"Record the measured numbers in spec §2.5 and close V-1.")
	}
}
