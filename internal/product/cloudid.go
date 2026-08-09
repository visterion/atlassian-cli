package product

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// FetchCloudID reads the tenant id without credentials, which is what makes it
// usable during the very first atl login (spec §4.2). It is unauthenticated
// and the shared transport deliberately follows no redirects for
// unauthenticated requests (see transport.checkRedirect), so a site that
// redirects to a login page surfaces here as a non-200/non-JSON response
// rather than being silently followed.
//
// V-8 (blocking, spec §9): this is verified against exactly one host today.
// Neighbouring Atlassian hosts answer 404 or redirect to id.atlassian.com;
// behaviour on a custom domain or a site with enforced SSO is unverified. See
// cloudid_integration_test.go for the command that would settle this.
func FetchCloudID(ctx context.Context, c *http.Client, site, baseURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/_edge/tenant_info", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("could not reach %s to determine the cloud id: %w\nPass --cloud-id to set it manually", site, err)
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if resp.StatusCode != http.StatusOK || !strings.Contains(ct, "json") {
		// Anything that is not a 200 with JSON is its own error naming
		// --cloud-id as the manual way out -- never an auth error, because
		// this request never carried credentials in the first place.
		return "", fmt.Errorf("%s/_edge/tenant_info answered %d (%s) instead of JSON; this site may use a custom domain or enforced SSO\nPass --cloud-id to set the cloud id manually", site, resp.StatusCode, ct)
	}
	var body struct {
		CloudID string `json:"cloudId"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(raw, &body); err != nil || body.CloudID == "" {
		return "", fmt.Errorf("could not read a cloud id from %s\nPass --cloud-id to set it manually", site)
	}
	return body.CloudID, nil
}
