//go:build integration

package product

import "testing"

// V-8 (blocking, spec §9): how does {site}/_edge/tenant_info behave on a
// custom domain or a site with enforced SSO? FetchCloudID is verified against
// exactly one host today; neighbouring Atlassian hosts answer 404 or redirect
// to id.atlassian.com. Whether a custom-domain or SSO-enforced site returns a
// clean non-200/non-JSON response (handled by the existing error branch) or
// something FetchCloudID mishandles (e.g. a 200 with an HTML body, which
// would slip past the status check) is unverified.
//
// Run against a real custom-domain or SSO-enforced site:
//
//	ATL_IT_CUSTOM_DOMAIN_SITE=https://issues.example.com \
//	  go test -tags integration ./internal/product/ -run TestV8 -v
//
// Expected observation to settle this: call FetchCloudID with that site's
// base URL and inspect the raw HTTP response for /_edge/tenant_info -- status
// code, Content-Type, and body. If it is anything other than a clean non-200
// or a non-JSON Content-Type, FetchCloudID's classification logic needs a
// dedicated branch for it.
func TestV8TenantInfoOnCustomDomain(t *testing.T) {
	t.Skip("V-8: needs a real custom-domain or SSO-enforced site; record the result in spec §4.2 before closing this task")
}
