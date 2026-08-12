package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/visterion/atlassian-cli/internal/exitcode"
	"github.com/visterion/atlassian-cli/internal/transport"
)

func TestNormalizeStatusDecidesFirst(t *testing.T) {
	// Form 4: Bitbucket answers 401 with a completely empty body when Basic
	// auth fails. If the mapping waited for a parsed body this would surface
	// as a generic error and send agents into a retry loop (spec §3.4).
	e := NormalizeError("bitbucket", &http.Response{StatusCode: 401, Header: http.Header{}}, nil)
	if e.ExitCode() != exitcode.Auth {
		t.Fatalf("empty 401 body -> exit %d, want 4", e.ExitCode())
	}
}

func TestNormalizeHTMLBodyIsNeverEchoed(t *testing.T) {
	// Form 7: the site URL answers unauthenticated requests with text/html.
	h := http.Header{}
	h.Set("Content-Type", "text/html;charset=UTF-8")
	body := []byte("Client must be authenticated to access this resource.")
	e := NormalizeError("jira", &http.Response{StatusCode: 401, Header: h}, body)
	if e.ExitCode() != exitcode.Auth {
		t.Fatalf("html 401 -> exit %d, want 4", e.ExitCode())
	}
	if strings.Contains(e.Error(), "<") || strings.Contains(e.Error(), "Client must be") {
		t.Fatalf("raw non-JSON body leaked into the message: %q", e.Error())
	}
}

func TestNormalizeUnknownSite(t *testing.T) {
	// Spec §6, live-checked example: a misspelled site host answers 404
	// text/html, as opposed to a real site's 401 text/html when
	// unauthenticated (form 7). Only decidable when the request actually
	// went to a per-tenant site host, hence the Request/URL below.
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	req, err := http.NewRequest(http.MethodGet, "https://zzz-no-such-site-atl.atlassian.net/rest/api/3/myself", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	e := NormalizeError("jira", &http.Response{StatusCode: 404, Header: h, Request: req}, []byte("<html>...</html>"))
	if !strings.Contains(strings.ToLower(e.Error()), "site") {
		t.Fatalf("404 with a non-JSON body on the site host means the site does not exist: %q", e.Error())
	}
	if !strings.Contains(e.Error(), "zzz-no-such-site-atl.atlassian.net") {
		t.Fatalf("the message must name the configured host: %q", e.Error())
	}
	if !strings.Contains(e.Error(), "atl context show") {
		t.Fatalf("the message must point at `atl context show`: %q", e.Error())
	}
}

func TestNormalizeNonSiteHost404DoesNotClaimSiteMissing(t *testing.T) {
	// The "site does not exist" message is specific to a per-tenant site
	// host. A Bitbucket 404 with a non-JSON body must not get it (Bitbucket
	// has no per-tenant site), and neither must a gateway-host 404 with a
	// non-JSON body (the gateway shape, if JSON, is handled by its own
	// branch further down; a non-JSON gateway body is just a generic
	// failure).
	bbReq, err := http.NewRequest(http.MethodGet, "https://api.bitbucket.org/2.0/repositories/nope", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	bb := NormalizeError("bitbucket", &http.Response{StatusCode: 404, Header: h, Request: bbReq}, []byte("<html>not found</html>"))
	if strings.Contains(strings.ToLower(bb.Error()), "site") {
		t.Fatalf("bitbucket has no per-tenant site, must not claim one is missing: %q", bb.Error())
	}

	gwReq, err := http.NewRequest(http.MethodGet, "https://api.atlassian.com/ex/jira/000/rest/api/3/myself", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	gw := NormalizeError("jira", &http.Response{StatusCode: 404, Header: h, Request: gwReq}, []byte("<html>not found</html>"))
	if strings.Contains(strings.ToLower(gw.Error()), "site") {
		t.Fatalf("a non-JSON gateway-host 404 must not claim the site is missing: %q", gw.Error())
	}
}

func TestNormalizeJiraFieldErrors(t *testing.T) {
	body := []byte(`{"errorMessages":["boom"],"errors":{"summary":"Summary is required"}}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 400, Header: jsonHeader()}, body)
	if e.Fields["summary"] != "Summary is required" {
		t.Fatalf("field errors = %v", e.Fields)
	}
	// errorMessages must also reach Messages; deleting that assignment
	// would still leave the Fields assertion above green.
	found := false
	for _, m := range e.Messages {
		if m == "boom" {
			found = true
		}
	}
	if !found {
		t.Fatalf("errorMessages must reach Messages, got %v", e.Messages)
	}
}

func TestNormalizeGatewayShapeHintsRefreshCloudID(t *testing.T) {
	body := []byte(`{"timestamp":"2026-08-09T09:48:40Z","status":404,"error":"Not Found","message":"No message available","path":"/ex/jira/000/rest/api/3/myself"}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 404, Header: jsonHeader()}, body)
	if !strings.Contains(e.Hint, "refresh-cloudid") {
		t.Fatalf("gateway 404 must hint at a stale cloud id, got %q", e.Hint)
	}
}

func TestNormalizeConfluence404HintsScopesNotCloudID(t *testing.T) {
	// Confluence answers unauthorized requests with 404, not 401.
	body := []byte(`{"errors":[{"status":404,"code":"NOT_FOUND","title":"Not Found","detail":null}]}`)
	e := NormalizeError("confluence", &http.Response{StatusCode: 404, Header: jsonHeader()}, body)
	if strings.Contains(e.Hint, "refresh-cloudid") {
		t.Fatal("a Confluence-shaped 404 is a permission problem, not a stale cloud id")
	}
	if !strings.Contains(strings.ToLower(e.Hint), "scope") {
		t.Fatalf("hint = %q, want a scope hint", e.Hint)
	}
}

func TestNormalizeTokenEndpointErrorByErrorField(t *testing.T) {
	// Atlassian answers 400 or 403, Bitbucket 400 (RFC 6749 mandates 400).
	// The error field decides, never the status; nobody may hardcode 403.
	for _, status := range []int{400, 403} {
		body := []byte(`{"error":"invalid_grant","error_description":"refresh_token is invalid"}`)
		e := NormalizeError("jira", &http.Response{StatusCode: status, Header: jsonHeader()}, body)
		if e.ExitCode() != exitcode.Auth {
			t.Fatalf("status %d invalid_grant -> exit %d, want 4", status, e.ExitCode())
		}
	}
}

func TestNormalizeJira410HintsSearchJQL(t *testing.T) {
	// The old /rest/api/3/search endpoint was removed; a 410 there must
	// point callers at /rest/api/3/search/jql (spec §6 rule 8).
	body := []byte(`{"errorMessages":["The old search endpoint is gone"],"errors":{}}`)
	req, err := http.NewRequest(http.MethodGet, "https://example.atlassian.net/rest/api/3/search?jql=project=FOO", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: jsonHeader(), Request: req}, body)
	if !strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("410 on a Jira search path must hint at /rest/api/3/search/jql, got %q", e.Hint)
	}
}

func TestNormalizeJira410HintsSearchJQLThroughGateway(t *testing.T) {
	// C-1: OAuth and scoped-token callers go through the api.atlassian.com
	// gateway, whose base is https://api.atlassian.com/ex/jira/{cloudId}
	// (spec §2.2/§3.5, product.BaseURL). The real request path is therefore
	// "/ex/jira/{cloudId}/rest/api/3/search", not a bare
	// "/rest/api/3/search" prefix. Since OAuth is the preferred interactive
	// credential, a prefix-only match would miss the hint on the majority
	// path.
	body := []byte(`{"errorMessages":["The old search endpoint is gone"],"errors":{}}`)
	req, err := http.NewRequest(http.MethodGet, "https://api.atlassian.com/ex/jira/000aaa-bbb/rest/api/3/search?jql=project=FOO", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: jsonHeader(), Request: req}, body)
	if !strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("410 on the old search path behind the gateway must hint at /rest/api/3/search/jql, got %q", e.Hint)
	}
}

func TestNormalizeJira410SearchPathHintIndependentOfBodyShape(t *testing.T) {
	// I-1: the rule is status (410) plus path, not status plus a
	// successfully-parsed Jira body. An empty or non-JSON 410 body on the
	// old search path must still carry the hint.
	req, err := http.NewRequest(http.MethodGet, "https://example.atlassian.net/rest/api/3/search?jql=project=FOO", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: http.Header{}, Request: req}, nil)
	if !strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("410 with an empty body on the old search path must still hint at /rest/api/3/search/jql, got %q", e.Hint)
	}
}

func TestNormalizeJira410SearchSegmentBoundaryAnchored(t *testing.T) {
	// Minor-1: a path that merely starts with the old search path's bytes
	// but continues past a "/" boundary must not match.
	req, err := http.NewRequest(http.MethodGet, "https://example.atlassian.net/rest/api/3/search-suggestions", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	body := []byte(`{"errorMessages":["gone"],"errors":{}}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: jsonHeader(), Request: req}, body)
	if strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("a same-prefix but different path must not match, got hint %q", e.Hint)
	}
}

func TestNormalizeJira410OnReplacementPathHasNoSearchHint(t *testing.T) {
	// The replacement endpoint itself must be excluded from the hint that
	// points at it — a 410 there (however unlikely) must not tell the
	// caller to use the endpoint it is already using.
	req, err := http.NewRequest(http.MethodGet, "https://example.atlassian.net/rest/api/3/search/jql", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	body := []byte(`{"errorMessages":["gone"],"errors":{}}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: jsonHeader(), Request: req}, body)
	if strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("the replacement path itself must not get the search/jql hint, got %q", e.Hint)
	}
}

func TestNormalizeNilResponseRendersNoHTTPResponse(t *testing.T) {
	// Status 0 (no HTTP round trip at all) must render as an explicit "no
	// HTTP response", not the misleading "HTTP 0".
	e := NormalizeError("jira", nil, nil)
	if !strings.Contains(e.Error(), "no HTTP response") {
		t.Fatalf("expected an explicit no-HTTP-response message, got %q", e.Error())
	}
	if strings.Contains(e.Error(), "HTTP 0") {
		t.Fatalf("must not render the misleading \"HTTP 0\", got %q", e.Error())
	}
}

func TestNormalizeJira410OnNonSearchPathHasNoSearchHint(t *testing.T) {
	// The 410 -> search/jql hint is specific to the old search path; a 410
	// on an unrelated Jira endpoint must not carry that hint.
	body := []byte(`{"errorMessages":["gone"],"errors":{}}`)
	req, err := http.NewRequest(http.MethodGet, "https://example.atlassian.net/rest/api/3/issue/FOO-1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}
	e := NormalizeError("jira", &http.Response{StatusCode: 410, Header: jsonHeader(), Request: req}, body)
	if strings.Contains(e.Hint, "/rest/api/3/search/jql") {
		t.Fatalf("hint leaked onto an unrelated path: %q", e.Hint)
	}
}

func TestNormalizeBitbucketAnnouncementURL(t *testing.T) {
	body := []byte(`{"type":"error","error":{"message":"CHANGE-2770 - Functionality has been deprecated","detail":"d"},"data":{"announcement_url":"https://example/changelog#CHANGE-2770"}}`)
	e := NormalizeError("bitbucket", &http.Response{StatusCode: 410, Header: jsonHeader()}, body)
	joined := strings.Join(e.Messages, " ")
	if !strings.Contains(joined, "changelog#CHANGE-2770") {
		t.Fatalf("the top-level data.announcement_url is the useful part of a 410: %q", joined)
	}
}

func TestNormalizeBitbucketBearerToken401(t *testing.T) {
	// Form 5: Bitbucket 401 with a Bearer token carries a JSON body, unlike
	// the empty-body Basic-auth case (form 4).
	body := []byte(`{"type":"error","error":{"message":"Token is invalid, expired, or not supported for this endpoint."}}`)
	e := NormalizeError("bitbucket", &http.Response{StatusCode: 401, Header: jsonHeader()}, body)
	if e.ExitCode() != exitcode.Auth {
		t.Fatalf("bearer 401 -> exit %d, want 4", e.ExitCode())
	}
	joined := strings.Join(e.Messages, " ")
	if !strings.Contains(joined, "Token is invalid") {
		t.Fatalf("expected the bitbucket error message to be surfaced, got %v", e.Messages)
	}
}

func TestNormalizeAccessibleResourcesUnauthorized(t *testing.T) {
	// Form 8b: accessible-resources answers with {"code":401,"message":"Unauthorized"}.
	body := []byte(`{"code":401,"message":"Unauthorized"}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 401, Header: jsonHeader()}, body)
	if e.ExitCode() != exitcode.Auth {
		t.Fatalf("accessible-resources 401 -> exit %d, want 4", e.ExitCode())
	}
	// I-5: exit 4 here already comes from the 401 status rule alone, so
	// assert the shape-specific behaviour too — the message must actually
	// be surfaced, otherwise this branch is dead code.
	joined := strings.Join(e.Messages, " ")
	if !strings.Contains(joined, "Unauthorized") {
		t.Fatalf("expected the accessible-resources message to be surfaced, got %v", e.Messages)
	}
}

func TestNormalizeNo200ContentTypeMisclassifiedAsError(t *testing.T) {
	// I-2/I-3: isolate the content-type/non-JSON branch from the status
	// branch by asserting its real contract, not just "not Auth" (which is
	// true of every code path for a 200 and would still pass with rule 3
	// deleted entirely): the raw body must never be echoed, and Raw must
	// stay unset since the branch returns before it would be assigned.
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	body := []byte("<html>ok</html>")
	e := NormalizeError("jira", &http.Response{StatusCode: 200, Header: h}, body)
	if e.ExitCode() == exitcode.Auth {
		t.Fatalf("a 200 must never be classified as an auth failure, got exit %d", e.ExitCode())
	}
	if strings.Contains(e.Error(), string(body)) {
		t.Fatalf("raw non-JSON body leaked into the message: %q", e.Error())
	}
	if e.Raw != nil {
		t.Fatalf("Raw must stay unset for a non-JSON body, got %q", e.Raw)
	}
}

func TestNormalizeContentTypeHeaderOverridesJSONLookingBody(t *testing.T) {
	// I-3: a response can carry a validly-parseable JSON body under a
	// non-JSON Content-Type; the header must still route it into the
	// non-JSON branch (spec form 7 is identified by its Content-Type, not
	// merely by body shape).
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	e := NormalizeError("jira", &http.Response{StatusCode: 404, Header: h}, []byte(`"null"`))
	if e.Raw != nil {
		t.Fatalf("a text/html content type must route through the non-JSON branch even for a JSON-looking body, got Raw=%q", e.Raw)
	}
}

func TestNormalizeNilResponseIsNotAuth(t *testing.T) {
	// A network failure that produced no HTTP response at all must map to
	// exit 1, not 4 — Task 4 had exactly this bug for a related check.
	e := NormalizeError("jira", nil, nil)
	if e.ExitCode() == exitcode.Auth {
		t.Fatalf("nil response (no HTTP round trip) must not be classified as an auth failure, got exit %d", e.ExitCode())
	}
	if e.ExitCode() != exitcode.Error {
		t.Fatalf("nil response -> exit %d, want 1", e.ExitCode())
	}
}

func TestNormalizeRawIsRedacted(t *testing.T) {
	// I-6: Raw is exported on an error type; the first caller that prints
	// it for a debug flag must not be able to leak a token the server
	// echoed back.
	transport.RegisterSecret("super-secret-token-12345")
	body := []byte(`{"errorMessages":["token super-secret-token-12345 rejected"],"errors":{}}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 400, Header: jsonHeader()}, body)
	if strings.Contains(string(e.Raw), "super-secret-token-12345") {
		t.Fatalf("Raw must be redacted, got %q", e.Raw)
	}
	if !strings.Contains(string(e.Raw), "[REDACTED]") {
		t.Fatalf("expected the redacted marker in Raw, got %q", e.Raw)
	}
}

func jsonHeader() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return h
}
