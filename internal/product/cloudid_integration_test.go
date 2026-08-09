//go:build integration

package product

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// V-8 (blocking, spec §9): how does {site}/_edge/tenant_info behave on a
// custom domain or a site with enforced SSO? FetchCloudID is verified against
// exactly one host shape today; neighbouring Atlassian hosts answer 404 or
// redirect to id.atlassian.com, so anything that is not a 200 with JSON
// becomes its own error naming --cloud-id. Whether a custom-domain or
// SSO-enforced site returns a shape that check does not anticipate (e.g. a
// 200 with an HTML body served through a reverse proxy) is unverified.
//
// Run against a real custom-domain or SSO-enforced site:
//
//	ATL_IT_CUSTOM_DOMAIN_SITE=https://issues.example.com \
//	  go test -tags integration ./internal/product/ -run TestV8 -v
//
// This test does not assert an answer either way -- it fetches tenant_info,
// logs the raw status/Content-Type/body-derived observation, and then runs
// FetchCloudID itself so a single command run produces the evidence.
func TestV8TenantInfoOnCustomDomain(t *testing.T) {
	site := os.Getenv("ATL_IT_CUSTOM_DOMAIN_SITE")
	if site == "" {
		t.Skip("V-8: set ATL_IT_CUSTOM_DOMAIN_SITE to a real custom-domain or SSO-enforced site's base URL (e.g. https://issues.example.com) to settle this; see this test's doc comment for the exact command")
	}

	client := &http.Client{Timeout: 15 * time.Second}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, site+"/_edge/tenant_info", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Logf("V-8 OBSERVATION: request to %s/_edge/tenant_info failed outright: %v", site, err)
	} else {
		ct := resp.Header.Get("Content-Type")
		t.Logf("V-8 OBSERVATION: %s/_edge/tenant_info -> status=%d content-type=%q", site, resp.StatusCode, ct)
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK && strings.Contains(ct, "json") {
			t.Log("V-8 OBSERVATION: this host answers exactly like the verified host (200 + JSON). FetchCloudID's existing branch is sufficient.")
		} else {
			t.Log("V-8 OBSERVATION: this host answers differently from the verified host. Check whether FetchCloudID's non-200/non-JSON branch classifies it correctly, or whether it needs a dedicated case.")
		}
	}

	id, ferr := FetchCloudID(context.Background(), client, site)
	t.Logf("V-8 OBSERVATION: FetchCloudID(%s) -> cloudID=%q err=%v", site, id, ferr)
}
