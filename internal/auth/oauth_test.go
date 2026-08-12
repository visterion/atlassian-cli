package auth

import (
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/transport"
)

// TestTokenEndpointResponseRegistersItsTokens is final review I-1 for the
// OAuth half: the access token, and the rotated refresh token that comes
// back with it, were registered nowhere, so any later message quoting them
// -- the token endpoint's own error_description among them -- printed them
// in full.
func TestTokenEndpointResponseRegistersItsTokens(t *testing.T) {
	const access = "ACCESS-TOKEN-abcdefghij"
	const refresh = "REFRESH-TOKEN-klmnopqrst"
	body := []byte(`{"access_token":"` + access + `","refresh_token":"` + refresh + `","expires_in":3600}`)

	for _, tok := range []string{access, refresh} {
		if !strings.Contains(transport.Redact("saw "+tok), tok) {
			t.Fatalf("%q is masked before the response was parsed; the test proves nothing", tok)
		}
	}
	if _, err := parseTokenExchangeResponse("https://auth.atlassian.com/oauth/token", 200, body, "atl login --oauth"); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{access, refresh} {
		if strings.Contains(transport.Redact("saw "+tok), tok) {
			t.Fatalf("%q must be registered for redaction once it has been parsed out of a token response", tok)
		}
	}
}
