//go:build integration

package auth

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// V-0 (blocking, spec §9): does a scoped API token work against the site URL
// (https://acme.atlassian.net), or only against the gateway
// (https://api.atlassian.com/ex/jira/{cloudId})? The entire two-candidate
// probe in probe.go exists because of this open question. If scoped tokens
// also work against the site URL, the probe always answers "classic" and
// could be deleted outright, along with the KindScopedToken branch of
// product.BaseURL's gateway path.
//
// Run with a real scoped token:
//
//	ATL_IT_SITE=acme.atlassian.net ATL_IT_EMAIL=you@example.com \
//	  ATL_IT_TOKEN=<scoped-token> ATL_IT_CLOUDID=<cloud-id> \
//	  go test -tags integration ./internal/auth/ -run TestV0 -v
//
// This test does not assert an answer either way -- it issues both requests
// and logs an explicit observation naming which hypothesis the result
// supports, so a single command run produces the evidence rather than
// requiring anyone to reissue the request by hand.
func TestV0ScopedTokenAgainstSiteURL(t *testing.T) {
	site := os.Getenv("ATL_IT_SITE")
	email := os.Getenv("ATL_IT_EMAIL")
	token := os.Getenv("ATL_IT_TOKEN")
	cloudID := os.Getenv("ATL_IT_CLOUDID")
	if site == "" || email == "" || token == "" || cloudID == "" {
		t.Skip("V-0: set ATL_IT_SITE, ATL_IT_EMAIL, ATL_IT_TOKEN and ATL_IT_CLOUDID to a real scoped API token to settle this; see this test's doc comment for the exact command")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	a := NewAPIToken(email, token)

	siteStatus, siteErr := probeStatus(t, client, a, "https://"+site+"/rest/api/3/myself")
	gatewayStatus, gatewayErr := probeStatus(t, client, a, "https://api.atlassian.com/ex/jira/"+cloudID+"/rest/api/3/myself")

	t.Logf("site URL (https://%s/rest/api/3/myself): status=%d err=%v", site, siteStatus, siteErr)
	t.Logf("gateway URL (https://api.atlassian.com/ex/jira/%s/rest/api/3/myself): status=%d err=%v", cloudID, gatewayStatus, gatewayErr)

	switch {
	case siteStatus == http.StatusOK && gatewayStatus == http.StatusOK:
		t.Log("V-0 OBSERVATION: both the site URL and the gateway accepted the scoped token. " +
			"The two-candidate probe is unnecessary: the classic candidate always wins first, " +
			"so probe.go's gateway candidate and product.BaseURL's KindScopedToken gateway branch could be deleted.")
	case siteStatus != http.StatusOK && gatewayStatus == http.StatusOK:
		t.Log("V-0 OBSERVATION: the scoped token was rejected at the site URL but accepted at the gateway. " +
			"The two-candidate probe is necessary as designed; V-0 is answered 'gateway-only'.")
	default:
		t.Logf("V-0 OBSERVATION: unexpected combination (site=%d, gateway=%d) -- investigate before drawing a conclusion, this does not cleanly support either hypothesis.", siteStatus, gatewayStatus)
	}
}

// probeStatus issues a single authenticated GET and returns the status code,
// or 0 and the error if the request never got a response at all.
func probeStatus(t *testing.T, c *http.Client, a Authenticator, url string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if err := a.Apply(req); err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
