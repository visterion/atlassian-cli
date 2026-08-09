package product

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// FetchCloudID reads the tenant id without credentials, which is what makes it
// usable during the very first atl login (spec §4.2). baseURL is the site's
// origin (e.g. "https://acme.atlassian.net"); it is also used, parsed down to
// its host, in every error message, so the message never names a host that
// was never contacted (M-2).
//
// It is unauthenticated. The shared transport (transport.New) deliberately
// follows no redirects for unauthenticated requests, so a site that redirects
// to a login page normally surfaces as a non-200/non-JSON response rather
// than being silently followed -- but that guarantee lives in a *caller's*
// http.Client, not here. Since callers may pass any *http.Client (tests pass
// a stock one), FetchCloudID enforces the same "never follow a redirect"
// policy itself on a shallow copy, so the invariant holds regardless of what
// client is passed in (I-2).
//
// V-8 (blocking, spec §9): this is verified against exactly one host today.
// Neighbouring Atlassian hosts answer 404 or redirect to id.atlassian.com;
// behaviour on a custom domain or a site with enforced SSO is unverified. See
// cloudid_integration_test.go for the command that would settle this.
func FetchCloudID(ctx context.Context, c *http.Client, baseURL string) (string, error) {
	host := baseURL
	if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
		host = u.Host
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/_edge/tenant_info", nil)
	if err != nil {
		return "", err
	}

	// Shallow-copy so this call never follows a redirect, independent of
	// whatever CheckRedirect the caller's client carries (I-2).
	guarded := *c
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := guarded.Do(req)
	if err != nil {
		return "", fmt.Errorf("could not reach %s to determine the cloud id: %w\nPass --cloud-id to set it manually", host, err)
	}
	defer resp.Body.Close()

	if err := checkTenantInfoResponse(resp); err != nil {
		return "", fmt.Errorf("%s/_edge/tenant_info %w; this site may use a custom domain or enforced SSO\nPass --cloud-id to set the cloud id manually", host, err)
	}

	var body struct {
		CloudID string `json:"cloudId"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(raw, &body); err != nil || body.CloudID == "" {
		return "", fmt.Errorf("could not read a cloud id from %s\nPass --cloud-id to set it manually", host)
	}
	return body.CloudID, nil
}

// checkTenantInfoResponse rejects anything that is not a clean 200 with a
// JSON content type. The two conditions are independent failure modes with
// independent real-world causes: a redirect to a login page is a non-200
// status with no JSON body at all, while a reverse proxy in front of a
// custom-domain site can return 200 with an HTML error page -- the exact
// shape V-8 is unverified against. Testing only the combined case would let
// either half of this check be deleted without a test noticing (I-1).
func checkTenantInfoResponse(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("answered %d (%s) instead of 200", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "json") {
		return fmt.Errorf("answered 200 with Content-Type %q instead of JSON", ct)
	}
	return nil
}
