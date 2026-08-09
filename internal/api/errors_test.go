package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ufelmann/atlassian-cli/internal/exitcode"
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
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	e := NormalizeError("jira", &http.Response{StatusCode: 404, Header: h}, []byte("<html>...</html>"))
	if !strings.Contains(strings.ToLower(e.Error()), "site") {
		t.Fatalf("404 with a non-JSON body on the site host means the site does not exist: %q", e.Error())
	}
}

func TestNormalizeJiraFieldErrors(t *testing.T) {
	body := []byte(`{"errorMessages":["boom"],"errors":{"summary":"Summary is required"}}`)
	e := NormalizeError("jira", &http.Response{StatusCode: 400, Header: jsonHeader()}, body)
	if e.Fields["summary"] != "Summary is required" {
		t.Fatalf("field errors = %v", e.Fields)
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
}

func TestNormalizeNo200ContentTypeMisclassifiedAsError(t *testing.T) {
	// Isolate the content-type/JSON-validity branch from the status branch:
	// a 200 with a bad content type and non-JSON body must not blow up or
	// be treated as an auth failure.
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	e := NormalizeError("jira", &http.Response{StatusCode: 200, Header: h}, []byte("<html>ok</html>")) //nolint:staticcheck // exercising a malformed 200
	if e.ExitCode() == exitcode.Auth {
		t.Fatalf("a 200 must never be classified as an auth failure, got exit %d", e.ExitCode())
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

func jsonHeader() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return h
}
